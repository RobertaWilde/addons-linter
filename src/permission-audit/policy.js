/**
 * Policy / classification engine.
 *
 * The auditor models each granted permission as capability tags, infers the
 * extension's declared purpose clusters from listing text, and compares the
 * requested capability union against what those purposes legitimately need.
 *
 * Four conclusions are produced for the four target extension shapes:
 *   single_purpose      - one purpose cluster, permissions aligned
 *   multi_purpose       - >=2 distinct purpose clusters, permissions covered
 *   permission_superset - requested capabilities exceed purpose needs (block)
 *   dynamic             - runtime/optional permission surface is present
 * Structural hostility (tampered/unparseable/missing) maps to `unknown` and
 * an observable rejection/review instead of a crash.
 */

import {
  CLASSIFICATION,
  CLASSIFICATION_LABELS,
  CRITICAL_TAGS,
  DECISION,
  ISSUE,
  MULTI_PURPOSE_MIN_CLUSTERS,
  PURPOSE_PROFILES,
  PERMISSION_TAGS,
  SEVERITY,
  TAGS,
} from './constants';
import {
  hostBreadthOf,
  hostMatchesDomainHint,
  parseHostPattern,
} from './host-patterns';
import { createIssue, pushBoundedIssue } from './issues';

const BREADTH_RANK = Object.freeze({ none: 0, file: 1, specific: 2, broad: 3 });

function resolveRiskLevel(decision, criticalOverreach) {
  if (decision === DECISION.REJECT) {
    return criticalOverreach ? 'critical' : 'high';
  }
  if (decision === DECISION.REVIEW) {
    return 'medium';
  }
  return 'low';
}

function lowerText(value) {
  return String(value || '').toLowerCase();
}

/** Match purpose profiles against listing text and explicit hints. */
export function matchPurposes(purposeText, options = {}) {
  const text = lowerText(purposeText);
  const explicit = Array.isArray(options.purpose)
    ? options.purpose.join(' ')
    : options.purpose || '';
  const haystack = `${text}\n${lowerText(explicit)}`;
  const explicitProfiles = new Set(
    (Array.isArray(options.declaredPurposes)
      ? options.declaredPurposes
      : []
    ).map((id) => String(id).toLowerCase())
  );
  const matches = [];
  for (const profile of PURPOSE_PROFILES) {
    const matchedKeywords = [];
    for (const keyword of profile.keywords) {
      if (haystack.includes(lowerText(keyword))) {
        matchedKeywords.push(keyword);
        if (matchedKeywords.length >= 4) {
          break;
        }
      }
    }
    const forced = explicitProfiles.has(profile.id);
    if (matchedKeywords.length > 0 || forced) {
      matches.push({
        id: profile.id,
        matchedKeywords,
        forced,
        tags: [...profile.tags],
        hostBreadth: profile.hostBreadth,
        domainHints: [...(profile.domainHints || [])],
      });
    }
  }
  return matches;
}

/** Map permission names + host patterns to capability tags. */
export function collectCapabilities({
  names = [],
  patterns = [],
  contentScriptInjectionFiles = 0,
}) {
  const tags = new Set();
  const tagSources = {};
  const unknownPermissions = [];
  const broadPatterns = [];
  const filePatterns = [];
  const specificHosts = new Set();

  const addTag = (tag, source) => {
    tags.add(tag);
    if (!tagSources[tag]) {
      tagSources[tag] = [];
    }
    if (tagSources[tag].length < 8) {
      tagSources[tag].push(source);
    }
  };

  for (const name of names) {
    const mapped = PERMISSION_TAGS[name];
    if (mapped) {
      for (const tag of mapped) {
        addTag(tag, name);
      }
    } else {
      unknownPermissions.push(name);
    }
  }

  for (const pattern of patterns) {
    const parsed = parseHostPattern(pattern);
    if (parsed) {
      if (parsed.breadth === 'broad') {
        broadPatterns.push(pattern);
        addTag(TAGS.WEB_ALL_CONTENT, pattern);
      } else if (parsed.breadth === 'file') {
        filePatterns.push(pattern);
        addTag(TAGS.FILE_ACCESS, pattern);
      } else if (parsed.breadth === 'specific' && parsed.host) {
        specificHosts.add(parsed.host.replace(/^\*\./, ''));
      }
    }
  }

  if (contentScriptInjectionFiles > 0) {
    addTag(
      TAGS.SCRIPT_EXECUTION,
      `content_scripts(${contentScriptInjectionFiles} file(s))`
    );
    if (broadPatterns.length > 0) {
      addTag(TAGS.WEB_ALL_CONTENT, 'content_scripts broad matches');
    }
  }

  return {
    tags,
    tagSources,
    unknownPermissions,
    broadPatterns: [...new Set(broadPatterns)],
    filePatterns: [...new Set(filePatterns)],
    specificHosts: [...specificHosts],
    breadth: hostBreadthOf(patterns),
  };
}

function buildSummary(classification, decision, context) {
  const label = CLASSIFICATION_LABELS[classification] || classification;
  const decisionText = {
    [DECISION.ALLOW]: '通过',
    [DECISION.REVIEW]: '需人工复核',
    [DECISION.REJECT]: '拒绝',
  }[decision];
  const parts = [`权限审计结论：${label}（${decisionText}）`];
  if (context.purposeMatches.length > 0) {
    parts.push(
      `识别用途：${context.purposeMatches.map((match) => match.id).join('、')}`
    );
  }
  if (context.unjustifiedCritical.length > 0) {
    parts.push(`越权能力：${context.unjustifiedCritical.join('、')}`);
  }
  if (context.dynamicSurface) {
    parts.push('存在动态申请权限');
  }
  if (context.tampered) {
    parts.push('清单存在篡改/结构异常');
  }
  return parts.join('；');
}

/**
 * Evaluate one normalized audit. Mutates `issues` by appending policy findings
 * and returns the full decision context used by the report builder.
 */
export function evaluatePolicy({
  manifest,
  codeScan,
  options = {},
  issues,
  state,
}) {
  const strict = options.strict !== false;

  const staticNames = [];
  const staticPatterns = [];
  const manifestDynamicNames = [];
  const manifestDynamicPatterns = [];
  for (const group of manifest.permissionGroups || []) {
    const nameTarget = group.dynamic ? manifestDynamicNames : staticNames;
    const patternTarget = group.dynamic
      ? manifestDynamicPatterns
      : staticPatterns;
    nameTarget.push(...group.names);
    patternTarget.push(...group.patterns);
  }

  const codeDynamicNames = codeScan?.dynamicPermissions || [];
  const codeDynamicHosts = codeScan?.dynamicHosts || [];
  const requestSignals = codeScan?.requestSignals || [];
  const obfuscationFiles = codeScan?.obfuscationFiles || [];

  const dynamicSurface =
    manifestDynamicNames.length > 0 ||
    manifestDynamicPatterns.length > 0 ||
    requestSignals.length > 0;

  // Effective grant union: everything the extension can obtain (static plus
  // optional/runtime requested). The superset judgement must consider it.
  const effectiveNames = [
    ...new Set([...staticNames, ...manifestDynamicNames, ...codeDynamicNames]),
  ];
  const effectivePatterns = [
    ...new Set([
      ...staticPatterns,
      ...manifestDynamicPatterns,
      ...codeDynamicHosts,
    ]),
  ];

  const capabilities = collectCapabilities({
    names: effectiveNames,
    patterns: effectivePatterns,
    contentScriptInjectionFiles: manifest.contentScriptInjectionFiles || 0,
  });
  const staticCapabilities = collectCapabilities({
    names: staticNames,
    patterns: staticPatterns,
    contentScriptInjectionFiles: manifest.contentScriptInjectionFiles || 0,
  });

  const purposeMatches = matchPurposes(manifest.purposeText, options);
  const justifiedTags = new Set();
  let justifiedBreadth = 'none';
  const domainHints = [];
  for (const match of purposeMatches) {
    for (const tag of match.tags) {
      justifiedTags.add(tag);
    }
    justifiedBreadth =
      BREADTH_RANK[match.hostBreadth] > BREADTH_RANK[justifiedBreadth]
        ? match.hostBreadth
        : justifiedBreadth;
    domainHints.push(...match.domainHints);
  }

  // Host-level justification for concrete patterns.
  const unjustifiedBroadHosts = capabilities.broadPatterns.filter(
    () => justifiedBreadth !== 'broad'
  );
  const unjustifiedSpecificHosts = capabilities.specificHosts.filter((host) => {
    if (justifiedBreadth === 'broad') {
      return false;
    }
    if (justifiedBreadth !== 'specific') {
      return true;
    }
    return !domainHints.some((hint) => hostMatchesDomainHint(host, hint));
  });

  const unjustifiedCritical = [...capabilities.tags].filter(
    (tag) => CRITICAL_TAGS.has(tag) && !justifiedTags.has(tag)
  );

  // Dynamic-surface risk is evaluated on the dynamic subset specifically.
  const dynamicCapabilities = collectCapabilities({
    names: [...manifestDynamicNames, ...codeDynamicNames],
    patterns: [...manifestDynamicPatterns, ...codeDynamicHosts],
  });
  const dynamicUnjustifiedCritical = [...dynamicCapabilities.tags].filter(
    (tag) => CRITICAL_TAGS.has(tag) && !justifiedTags.has(tag)
  );
  const dynamicBroadUnjustified = dynamicCapabilities.broadPatterns.filter(
    () => justifiedBreadth !== 'broad'
  );
  const dynamicOverreach =
    dynamicUnjustifiedCritical.length > 0 || dynamicBroadUnjustified.length > 0;

  const tampered = Boolean(manifest.tampered);
  const manifestUnreadable =
    manifest.source === 'unparsable' ||
    manifest.source === 'missing' ||
    manifest.source === 'empty';
  const missingPurpose = purposeMatches.length === 0;

  // ---- Emit observable policy findings ------------------------------------
  if (dynamicSurface) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.DYNAMIC_REQUEST,
        'info',
        'Extension requests permissions at runtime via optional_permissions and/or permissions.request.',
        {
          count:
            manifestDynamicNames.length +
            manifestDynamicPatterns.length +
            requestSignals.length,
          evidence: [
            ...manifestDynamicNames.slice(0, 12),
            ...manifestDynamicPatterns.slice(0, 12),
            ...codeDynamicNames.slice(0, 12),
            ...codeDynamicHosts.slice(0, 12),
          ].join(', '),
        }
      )
    );
  }

  if (obfuscationFiles.length > 0 && requestSignals.length > 0) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.OBFUSCATED_SIGNAL,
        'warning',
        'Dynamic permission request is hidden behind obfuscated string construction.',
        {
          count: obfuscationFiles.length,
          evidence: obfuscationFiles
            .map((file) => `${file.path}:${file.techniques.join('+')}`)
            .join('; ')
            .slice(0, 300),
        }
      )
    );
  }

  for (const pattern of unjustifiedBroadHosts.slice(0, 10)) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.BROAD_HOST_ACCESS,
        'error',
        `Broad host access "${pattern}" is not justified by the declared purpose.`,
        {
          permission: pattern,
        }
      )
    );
    state?.remember(`finding:broad:${pattern}`);
  }

  for (const tag of unjustifiedCritical.slice(0, 12)) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.CRITICAL_CAPABILITY,
        'error',
        `Capability "${tag}" is not covered by any declared purpose.`,
        {
          evidence: (capabilities.tagSources[tag] || []).slice(0, 4).join(', '),
        }
      )
    );
  }

  if (unjustifiedSpecificHosts.length > 0) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.BROAD_HOST_ACCESS,
        'warning',
        `Some host patterns cannot be linked to the declared purpose domains: ${unjustifiedSpecificHosts.slice(0, 8).join(', ')}`,
        {
          count: unjustifiedSpecificHosts.length,
        }
      )
    );
  }

  if (dynamicOverreach) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.DYNAMIC_BROAD_GRANT,
        'error',
        'Runtime/optional permission surface requests broad or critical capabilities without purpose justification.',
        {
          evidence: [
            ...dynamicUnjustifiedCritical,
            ...dynamicBroadUnjustified,
          ].join(', '),
        }
      )
    );
  }

  if (missingPurpose && !manifestUnreadable) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MISSING_PURPOSE,
        'warning',
        'No recognizable purpose could be inferred from the listing name/description.'
      )
    );
  }

  const hasCriticalOverreach =
    unjustifiedCritical.length > 0 || unjustifiedBroadHosts.length > 0;

  // ---- Classification -----------------------------------------------------
  const classes = [];
  let classification;
  const rootStructuralFailure = issues.some(
    (issue) =>
      issue.severity === SEVERITY.ERROR &&
      (issue.code === ISSUE.MANIFEST_PARSE_ERROR ||
        issue.code === ISSUE.MANIFEST_NOT_OBJECT)
  );
  if (manifestUnreadable || rootStructuralFailure) {
    classification = CLASSIFICATION.UNKNOWN;
    classes.push(CLASSIFICATION.UNKNOWN);
  } else if (hasCriticalOverreach) {
    classification = CLASSIFICATION.PERMISSION_SUPERSET;
    classes.push(CLASSIFICATION.PERMISSION_SUPERSET);
    if (dynamicSurface) {
      classes.push(CLASSIFICATION.DYNAMIC);
    }
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.PERMISSION_SUPERSET,
        SEVERITY.ERROR,
        'Requested permissions are a superset of the capabilities required by the declared purpose(s); the extension can access content far beyond its stated use.',
        {
          evidence: [...unjustifiedCritical, ...unjustifiedBroadHosts]
            .join(', ')
            .slice(0, 500),
        }
      )
    );
  } else if (dynamicSurface) {
    classification = CLASSIFICATION.DYNAMIC;
    classes.push(CLASSIFICATION.DYNAMIC);
    if (purposeMatches.length >= MULTI_PURPOSE_MIN_CLUSTERS) {
      classes.push(CLASSIFICATION.MULTI_PURPOSE);
    } else if (purposeMatches.length === 1) {
      classes.push(CLASSIFICATION.SINGLE_PURPOSE);
    }
  } else if (purposeMatches.length >= MULTI_PURPOSE_MIN_CLUSTERS) {
    classification = CLASSIFICATION.MULTI_PURPOSE;
    classes.push(CLASSIFICATION.MULTI_PURPOSE);
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MULTI_PURPOSE,
        'info',
        `Declares ${purposeMatches.length} distinct purpose clusters: ${purposeMatches.map((m) => m.id).join(', ')}.`
      )
    );
  } else {
    classification = CLASSIFICATION.SINGLE_PURPOSE;
    classes.push(CLASSIFICATION.SINGLE_PURPOSE);
    if (purposeMatches.length === 1) {
      pushBoundedIssue(
        issues,
        createIssue(
          ISSUE.SINGLE_PURPOSE,
          'info',
          `Permissions align with the single declared purpose "${purposeMatches[0].id}".`
        )
      );
    }
  }

  // ---- Decision -----------------------------------------------------------
  const structuralErrors = issues.filter(
    (issue) =>
      issue.severity === SEVERITY.ERROR &&
      (issue.code === ISSUE.MANIFEST_PARSE_ERROR ||
        issue.code === ISSUE.MANIFEST_NOT_OBJECT ||
        issue.code === ISSUE.MANIFEST_FIELD_TYPE ||
        issue.code === ISSUE.MISSING_MANIFEST)
  );
  const securityErrors = issues.filter(
    (issue) =>
      issue.severity === SEVERITY.ERROR &&
      [
        ISSUE.PERMISSION_SUPERSET,
        ISSUE.CRITICAL_CAPABILITY,
        ISSUE.BROAD_HOST_ACCESS,
        ISSUE.DYNAMIC_BROAD_GRANT,
      ].includes(issue.code)
  );

  const blocking = [];
  if (securityErrors.length > 0) {
    blocking.push(...securityErrors);
  }
  if (strict && structuralErrors.length > 0) {
    blocking.push(...structuralErrors);
  }

  const hasWarning = issues.some(
    (issue) => issue.severity === SEVERITY.WARNING
  );
  let decision;
  if (blocking.length > 0) {
    decision = DECISION.REJECT;
  } else if (hasWarning || dynamicSurface || tampered || !strict) {
    decision = DECISION.REVIEW;
  } else {
    decision = DECISION.ALLOW;
  }

  const riskLevel = resolveRiskLevel(
    decision,
    hasCriticalOverreach || dynamicOverreach
  );

  const context = {
    classification,
    classes: [...new Set(classes)],
    classificationLabel:
      CLASSIFICATION_LABELS[classification] || classification,
    decision,
    riskLevel,
    strict,
    tampered,
    manifestUnreadable,
    missingPurpose,
    dynamicSurface,
    dynamicOverreach,
    purposeMatches,
    justifiedTags: [...justifiedTags],
    justifiedBreadth,
    capabilities,
    staticCapabilities,
    effectiveNames,
    effectivePatterns,
    staticNames,
    staticPatterns,
    manifestDynamicNames,
    manifestDynamicPatterns,
    codeDynamicNames,
    codeDynamicHosts,
    requestSignals,
    obfuscationFiles,
    unjustifiedCritical,
    unjustifiedBroadHosts,
    unjustifiedSpecificHosts,
    blocking,
    summary: '',
  };
  context.summary = buildSummary(classification, decision, context);
  return context;
}
