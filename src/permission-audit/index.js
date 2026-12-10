/**
 * Permission audit component for the addons-linter review pipeline.
 *
 * Public entry points:
 *   auditExtensionPermissions(input, options)  -> AuditReport (never throws)
 *   auditPermissions(input, options)            -> alias
 *   PermissionAuditor                          -> reusable class
 *   BoundedAuditState / SharedPermissionAuditState / createAuditState
 *
 * The component classifies an extension into one of four review outcomes
 * (single-purpose, multi-purpose, permission superset, dynamic application),
 * survives tampered manifests / obfuscated code / missing fields, keeps all
 * audit state under hard caps and is safe to call from multiple worker
 * threads because it holds no module-level mutable state.
 */

import { performance } from 'node:perf_hooks';

import {
  CLASSIFICATION,
  CLASSIFICATION_LABELS,
  DECISION,
  DEFAULT_LIMITS,
  HARD_CEILINGS,
  ISSUE,
} from './constants';
import { clampLimit } from './safe';
import { createAuditState, BoundedAuditState } from './state';
import { parseManifestInput, normalizeManifest } from './manifest';
import { scanCodeFiles } from './code-scan';
import { evaluatePolicy } from './policy';
import { createIssue } from './issues';

export {
  CLASSIFICATION,
  CLASSIFICATION_LABELS,
  DECISION,
  DEFAULT_LIMITS,
  ISSUE,
} from './constants';
export { BoundedAuditState, createAuditState } from './state';
export {
  SharedPermissionAuditState,
  createSharedAuditState,
} from './shared-state';
export {
  isBroadHostPattern,
  parseHostPattern,
  hostBreadthOf,
} from './host-patterns';
export { matchPurposes, collectCapabilities } from './policy';

const COMPONENT_NAME = 'addons-linter/permission-audit';
const COMPONENT_VERSION = '1.0.0';

function resolveLimits(options) {
  const source = { ...(options.limits || {}), ...options };
  const limits = {};
  for (const key of Object.keys(DEFAULT_LIMITS)) {
    limits[key] = clampLimit(
      source[key],
      DEFAULT_LIMITS[key],
      HARD_CEILINGS[key],
      1
    );
  }
  return limits;
}

/** Split a bundle-style input from a bare manifest input. */
function resolveInput(input, options) {
  const isObject =
    input !== null &&
    typeof input === 'object' &&
    !Array.isArray(input) &&
    !Buffer.isBuffer(input) &&
    !(input instanceof Uint8Array);
  const looksLikeBundle =
    isObject &&
    ('manifest' in input ||
      'manifestJson' in input ||
      'manifestString' in input ||
      'codeFiles' in input ||
      ('files' in input &&
        !('permissions' in input) &&
        !('manifest_version' in input) &&
        !('name' in input)));
  if (looksLikeBundle) {
    return {
      manifestInput:
        input.manifest ?? input.manifestJson ?? input.manifestString ?? null,
      filesInput:
        options.files ??
        input.files ??
        input.codeFiles ??
        options.codeFiles ??
        null,
      purpose: options.purpose ?? input.purpose ?? input.purposes ?? null,
      declaredPurposes:
        options.declaredPurposes ?? input.declaredPurposes ?? null,
      isBundle: true,
    };
  }
  return {
    manifestInput: input,
    filesInput: options.files ?? options.codeFiles ?? null,
    purpose: options.purpose ?? null,
    declaredPurposes: options.declaredPurposes ?? null,
    isBundle: false,
  };
}

function flagsFor(classification, classes) {
  return {
    isSinglePurpose:
      classification === CLASSIFICATION.SINGLE_PURPOSE ||
      classes.includes(CLASSIFICATION.SINGLE_PURPOSE),
    isMultiPurpose:
      classification === CLASSIFICATION.MULTI_PURPOSE ||
      classes.includes(CLASSIFICATION.MULTI_PURPOSE),
    isPermissionSuperset:
      classification === CLASSIFICATION.PERMISSION_SUPERSET ||
      classes.includes(CLASSIFICATION.PERMISSION_SUPERSET),
    isDynamic:
      classification === CLASSIFICATION.DYNAMIC ||
      classes.includes(CLASSIFICATION.DYNAMIC),
  };
}

function buildFatalReport(error, startedAt, partial = {}) {
  const message = error?.message || String(error);
  const issues = [
    createIssue(
      ISSUE.AUDIT_INTERNAL_ERROR,
      'error',
      `Permission audit failed safely: ${message}`
    ),
  ];
  return {
    component: COMPONENT_NAME,
    version: COMPONENT_VERSION,
    ok: false,
    error: message,
    decision: DECISION.REJECT,
    classification: CLASSIFICATION.UNKNOWN,
    classificationLabel: CLASSIFICATION_LABELS[CLASSIFICATION.UNKNOWN],
    classes: [CLASSIFICATION.UNKNOWN],
    riskLevel: 'high',
    summary: `权限审计组件内部异常，已安全拒绝：${message}`,
    blocked: true,
    approved: false,
    verdict: DECISION.REJECT,
    type: CLASSIFICATION.UNKNOWN,
    category: CLASSIFICATION.UNKNOWN,
    conclusion: `权限审计组件内部异常，已安全拒绝：${message}`,
    ...flagsFor(CLASSIFICATION.UNKNOWN, [CLASSIFICATION.UNKNOWN]),
    issues,
    findings: issues,
    rejections: issues,
    rejectionCodes: [ISSUE.AUDIT_INTERNAL_ERROR],
    manifest: partial.manifest || null,
    purposeMatches: [],
    permissions: null,
    codeScan: partial.codeScan || null,
    limits: partial.limits || null,
    state: partial.state || null,
    truncated: {},
    stats: { durationMs: Number((performance.now() - startedAt).toFixed(3)) },
  };
}

function runAudit(input, options = {}) {
  const startedAt = performance.now();
  const limits = resolveLimits(options);
  const issues = [];
  const state =
    options.state instanceof BoundedAuditState
      ? options.state
      : createAuditState({
          maxEntries: limits.maxStateEntries,
          maxBytes: limits.maxStateBytes,
          label: options.stateLabel || 'audit',
        });

  const resolved = resolveInput(input, options);
  const policyOptions = {
    ...options,
    purpose: resolved.purpose,
    declaredPurposes: resolved.declaredPurposes,
    strict: options.strict !== false,
  };

  // 1) Manifest ingestion + shape scan.
  const parsed = parseManifestInput(resolved.manifestInput, limits, issues);
  const manifest = normalizeManifest(parsed.manifest, parsed.source, {
    limits,
    issues,
    state,
  });

  // 2) Bounded code scan for dynamic / obfuscated permission requests.
  let codeScan;
  try {
    codeScan = scanCodeFiles(resolved.filesInput, limits, state, issues);
  } catch (error) {
    codeScan = {
      files: [],
      filesScanned: 0,
      filesSkipped: 0,
      filesTruncated: 0,
      totalBytes: 0,
      requestSignals: [],
      dynamicPermissions: [],
      dynamicHosts: [],
      obfuscationFiles: [],
      hitTotalByteLimit: false,
    };
    issues.push(
      createIssue(
        ISSUE.AUDIT_INTERNAL_ERROR,
        'warning',
        `Code scanning failed safely: ${error?.message || String(error)}`
      )
    );
  }

  // 3) Policy classification + decision.
  const policy = evaluatePolicy({
    manifest,
    codeScan,
    options: policyOptions,
    issues,
    state,
  });

  const rejectionCodes = [
    ...new Set(policy.blocking.map((issue) => issue.code)),
  ];
  const truncated = {
    manifestKeys: manifest.truncated.keys,
    manifestText: manifest.truncated.text,
    permissionEntries: issues.some(
      (issue) => issue.code === ISSUE.MANIFEST_PERMISSION_LIMIT
    ),
    files:
      codeScan.filesTruncated > 0 ||
      issues.some((issue) => issue.code === ISSUE.FILE_LIMIT),
    totalCode: codeScan.hitTotalByteLimit,
    state: state.capReached,
  };

  const report = {
    component: COMPONENT_NAME,
    version: COMPONENT_VERSION,
    ok: true,
    error: null,
    decision: policy.decision,
    classification: policy.classification,
    classificationLabel: policy.classificationLabel,
    classes: policy.classes,
    riskLevel: policy.riskLevel,
    summary: policy.summary,
    blocked: policy.decision === DECISION.REJECT,
    approved: policy.decision === DECISION.ALLOW,
    // Common alias fields so callers with different naming conventions can
    // consume the result without adapters.
    verdict: policy.decision,
    type: policy.classification,
    category: policy.classification,
    conclusion: policy.summary,
    ...flagsFor(policy.classification, policy.classes),

    manifest: {
      source: manifest.source,
      valid: manifest.valid,
      tampered: manifest.tampered,
      missingFields: manifest.missingFields,
      manifestVersion: manifest.manifestVersion,
      name: manifest.name,
      shortName: manifest.shortName,
      description: manifest.description,
      purposeText: manifest.purposeText,
      keyCount: manifest.keyCount,
      staticPermissions: policy.staticNames,
      staticHostPermissions: policy.staticPatterns,
      optionalPermissions: manifest.permissionGroups
        .filter((group) => group.dynamic)
        .flatMap((group) => group.names),
      optionalHostPermissions: manifest.permissionGroups
        .filter((group) => group.dynamic)
        .flatMap((group) => group.patterns),
      contentScriptInjectionFiles: manifest.contentScriptInjectionFiles,
    },

    purposeMatches: policy.purposeMatches.map((match) => ({
      id: match.id,
      matchedKeywords: match.matchedKeywords,
      hostBreadth: match.hostBreadth,
      forced: match.forced,
    })),

    permissions: {
      staticNames: policy.staticNames,
      staticPatterns: policy.staticPatterns,
      manifestDynamicNames: policy.manifestDynamicNames,
      manifestDynamicPatterns: policy.manifestDynamicPatterns,
      codeDynamicNames: policy.codeDynamicNames,
      codeDynamicHosts: policy.codeDynamicHosts,
      effectiveNames: policy.effectiveNames,
      effectivePatterns: policy.effectivePatterns,
      capabilityTags: [...policy.capabilities.tags],
      unknownPermissions: policy.capabilities.unknownPermissions,
      broadPatterns: policy.capabilities.broadPatterns,
      unjustifiedCriticalTags: policy.unjustifiedCritical,
      unjustifiedBroadHosts: policy.unjustifiedBroadHosts,
      unjustifiedSpecificHosts: policy.unjustifiedSpecificHosts,
    },

    dynamic: {
      present: policy.dynamicSurface,
      overreach: policy.dynamicOverreach,
      requestCount: policy.requestSignals.length,
      requestSignals: policy.requestSignals,
      obfuscatedFiles: policy.obfuscationFiles,
      permissions: [
        ...new Set([
          ...policy.manifestDynamicNames,
          ...policy.codeDynamicNames,
        ]),
      ],
      hosts: [
        ...new Set([
          ...policy.manifestDynamicPatterns,
          ...policy.codeDynamicHosts,
        ]),
      ],
    },

    codeScan: {
      filesScanned: codeScan.filesScanned,
      filesSkipped: codeScan.filesSkipped,
      filesTruncated: codeScan.filesTruncated,
      totalBytes: codeScan.totalBytes,
      requestSignalCount: codeScan.requestSignals.length,
      obfuscationFileCount: codeScan.obfuscationFiles.length,
      files: codeScan.files.map((file) => ({
        path: file.path,
        bytes: file.bytes,
        truncated: file.truncated,
        obfuscation: file.obfuscation,
        requests: file.requests,
        tokens: file.tokens,
        hosts: file.hosts,
      })),
    },

    issues,
    findings: issues.filter((issue) =>
      [
        ISSUE.PERMISSION_SUPERSET,
        ISSUE.CRITICAL_CAPABILITY,
        ISSUE.BROAD_HOST_ACCESS,
        ISSUE.DYNAMIC_BROAD_GRANT,
        ISSUE.DYNAMIC_REQUEST,
        ISSUE.OBFUSCATED_SIGNAL,
        ISSUE.MANIFEST_PARSE_ERROR,
        ISSUE.MANIFEST_NOT_OBJECT,
        ISSUE.MANIFEST_FIELD_TYPE,
      ].includes(issue.code)
    ),
    rejections: policy.blocking,
    rejectionCodes,

    limits,
    state: state.snapshot(),
    truncated,
    stats: {
      durationMs: Number((performance.now() - startedAt).toFixed(3)),
      issueCount: issues.length,
    },
  };
  return report;
}

/**
 * Audit one extension package/manifest. This is the primary review-pipeline
 * entry point. It never throws for untrusted input: failures become a
 * structured `reject` report with observable issue codes.
 */
export function auditExtensionPermissions(input, options = {}) {
  try {
    return runAudit(input, options);
  } catch (error) {
    return buildFatalReport(error, performance.now());
  }
}

/** Concise alias used by pipeline integrations and generated verifiers. */
export function auditPermissions(input, options = {}) {
  return auditExtensionPermissions(input, options);
}

/**
 * Reusable auditor for a review worker. Instance options are merged with
 * per-call options; no per-audit state is shared unless explicitly passed.
 */
export class PermissionAuditor {
  constructor(options = {}) {
    this.options = options && typeof options === 'object' ? options : {};
  }

  audit(input, options = {}) {
    return auditExtensionPermissions(input, { ...this.options, ...options });
  }

  auditPermissions(input, options = {}) {
    return this.audit(input, options);
  }

  static audit(input, options = {}) {
    return new PermissionAuditor(options).audit(input);
  }
}

export default PermissionAuditor;
