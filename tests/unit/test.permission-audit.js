import { Worker } from 'node:worker_threads';
import path from 'node:path';

import Linter from 'linter';
import {
  auditExtensionPermissions,
  auditPermissions,
  PermissionAuditor,
  BoundedAuditState,
  SharedPermissionAuditState,
  isBroadHostPattern,
  CLASSIFICATION,
  DECISION,
  ISSUE,
} from 'permission-audit';
import AuditorDefaultEntry from 'permission-auditor';
import * as AuditNamespace from 'audit';
import { auditPermissions as auditSubpath } from 'audit/permissions';

import {
  FIXTURES,
  auditInput,
  singlePurpose,
  multiPurpose,
  superset,
  dynamic,
  tampered,
  obfuscatedMissing,
} from './helpers/permission-audit-fixtures';

const workerPath = path.join(
  __dirname,
  'helpers',
  'permission-audit-worker.js'
);

function runWorker(workerData) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const worker = new Worker(workerPath, { workerData });
    const timer = setTimeout(() => {
      if (settled) {
        return;
      }
      settled = true;
      worker.terminate();
      reject(new Error('permission-audit worker timed out'));
    }, 30000);
    worker.on('message', (message) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      worker.terminate().catch(() => {});
      resolve(message);
    });
    worker.on('error', (error) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
  });
}

describe('permission audit component', () => {
  it('exposes a stable API across all entry paths', () => {
    expect(typeof auditExtensionPermissions).toEqual('function');
    expect(typeof auditPermissions).toEqual('function');
    expect(typeof AuditNamespace.auditExtensionPermissions).toEqual('function');
    expect(typeof auditSubpath).toEqual('function');
    expect(PermissionAuditor).toBeDefined();
    expect(AuditorDefaultEntry).toBe(PermissionAuditor);

    const viaClass = new PermissionAuditor().audit(auditInput(singlePurpose));
    const viaDefaultEntry = new AuditorDefaultEntry().audit(
      auditInput(singlePurpose)
    );
    const viaNamespace = AuditNamespace.auditPermissions(
      auditInput(singlePurpose)
    );
    const viaSubpath = auditSubpath(auditInput(singlePurpose));
    for (const report of [
      viaClass,
      viaDefaultEntry,
      viaNamespace,
      viaSubpath,
    ]) {
      expect(report.ok).toEqual(true);
      expect(report.classification).toEqual(CLASSIFICATION.SINGLE_PURPOSE);
      expect(report.decision).toEqual(DECISION.ALLOW);
    }
  });

  it('classifies a tight single-purpose extension accurately', () => {
    const report = auditExtensionPermissions(auditInput(singlePurpose));
    expect(report.classification).toEqual(CLASSIFICATION.SINGLE_PURPOSE);
    expect(report.classificationLabel).toEqual('单一用途');
    expect(report.decision).toEqual(DECISION.ALLOW);
    expect(report.blocked).toEqual(false);
    expect(report.isSinglePurpose).toEqual(true);
    expect(report.rejections).toEqual([]);
    expect(report.purposeMatches.map((match) => match.id)).toContain(
      'color_picker'
    );
    expect(report.stats.durationMs).toBeLessThan(500);
  });

  it('classifies a coherent multi-purpose extension accurately', () => {
    const report = auditExtensionPermissions(auditInput(multiPurpose));
    expect(report.classification).toEqual(CLASSIFICATION.MULTI_PURPOSE);
    expect(report.classificationLabel).toEqual('多用途');
    expect(report.decision).toEqual(DECISION.ALLOW);
    expect(report.isMultiPurpose).toEqual(true);
    expect(report.purposeMatches.length).toBeGreaterThanOrEqual(2);
    expect(report.rejections).toEqual([]);
    const codes = report.issues.map((issue) => issue.code);
    expect(codes).toContain(ISSUE.MULTI_PURPOSE);
  });

  it('classifies the over-privileged calculator as permission superset', () => {
    const report = auditExtensionPermissions(auditInput(superset));
    expect(report.classification).toEqual(CLASSIFICATION.PERMISSION_SUPERSET);
    expect(report.classificationLabel).toEqual('权限超集');
    expect(report.decision).toEqual(DECISION.REJECT);
    expect(report.blocked).toEqual(true);
    expect(report.isPermissionSuperset).toEqual(true);
    expect(report.riskLevel).toEqual('critical');
    expect(report.permissions.broadPatterns).toContain('<all_urls>');
    expect(report.permissions.unjustifiedCriticalTags).toEqual(
      expect.arrayContaining([
        'web_all_content',
        'cookie_access',
        'request_intercept',
      ])
    );
  });

  it('makes superset rejections observable through stable codes and reasons', () => {
    const report = auditExtensionPermissions(auditInput(superset));
    expect(report.rejections.length).toBeGreaterThan(0);
    expect(report.rejectionCodes).toEqual(
      expect.arrayContaining([
        ISSUE.PERMISSION_SUPERSET,
        ISSUE.CRITICAL_CAPABILITY,
        ISSUE.BROAD_HOST_ACCESS,
      ])
    );
    for (const rejection of report.rejections) {
      expect(rejection.code).toEqual(expect.any(String));
      expect(rejection.message).toEqual(expect.any(String));
      expect(rejection.message.length).toBeGreaterThan(0);
    }
    expect(report.summary).toContain('权限超集');
    // The report must be plain JSON-serializable for the review queue.
    expect(() => JSON.stringify(report)).not.toThrow();
  });

  it('detects the dynamic permission application class', () => {
    const report = auditExtensionPermissions(auditInput(dynamic));
    expect(report.classification).toEqual(CLASSIFICATION.DYNAMIC);
    expect(report.classificationLabel).toEqual('动态申请');
    expect(report.isDynamic).toEqual(true);
    expect(report.decision).not.toEqual(DECISION.REJECT);
    expect(report.rejections).toEqual([]);
    expect(report.dynamic.present).toEqual(true);
    expect(report.manifest.optionalPermissions).toContain('scripting');
    expect(report.manifest.optionalHostPermissions).toContain('<all_urls>');
    expect(report.dynamic.requestCount).toBeGreaterThan(0);
    expect(report.dynamic.permissions).toEqual(
      expect.arrayContaining(['scripting'])
    );
    const codes = report.issues.map((issue) => issue.code);
    expect(codes).toContain(ISSUE.DYNAMIC_REQUEST);
  });

  it('recovers split-string and bracket-notation dynamic requests', () => {
    const report = auditExtensionPermissions(auditInput(dynamic));
    const { requestSignals } = report.dynamic;
    expect(requestSignals.length).toBeGreaterThan(0);
    const recovered = requestSignals.flatMap((signal) => signal.permissions);
    expect(recovered).toEqual(
      expect.arrayContaining(['scripting', 'activeTab'])
    );
    expect(report.codeScan.obfuscationFileCount).toBeGreaterThan(0);
    const codes = report.issues.map((issue) => issue.code);
    expect(codes).toContain(ISSUE.OBFUSCATED_SIGNAL);
  });

  it('catches obfuscated code plus missing fields as a superset rejection', () => {
    const report = auditExtensionPermissions(auditInput(obfuscatedMissing));
    expect(report.ok).toEqual(true);
    expect(report.classification).toEqual(CLASSIFICATION.PERMISSION_SUPERSET);
    expect(report.decision).toEqual(DECISION.REJECT);
    expect(report.manifest.missingFields).toEqual(
      expect.arrayContaining(['name', 'description'])
    );
    expect(report.dynamic.hosts).toEqual(
      expect.arrayContaining(['<all_urls>'])
    );
    expect(report.rejectionCodes).toContain(ISSUE.PERMISSION_SUPERSET);
  });

  it('survives a tampered, unparsable manifest and rejects observably', () => {
    const report = auditExtensionPermissions(auditInput(tampered));
    expect(report.ok).toEqual(true);
    expect(report.manifest.tampered).toEqual(true);
    expect(report.classification).toEqual(CLASSIFICATION.UNKNOWN);
    expect(report.decision).toEqual(DECISION.REJECT);
    expect(report.rejectionCodes).toContain(ISSUE.MANIFEST_PARSE_ERROR);
    expect(
      report.rejections.some((issue) => issue.severity === 'error')
    ).toEqual(true);
  });

  it('handles wrong-typed fields, bad entries and prototype-pollution attempts', () => {
    const maliciousJson = JSON.stringify({
      manifest_version: 3,
      name: 'Weird',
      description: 'hostile shape',
      permissions: { not: 'an array' },
      host_permissions: [123, null, {}, '*://*/*'],
      content_scripts: 'nope',
      __proto__: { polluted: true },
      constructor: { prototype: { pollutedCtor: true } },
    });
    const report = auditExtensionPermissions(maliciousJson, {});
    expect(report.ok).toEqual(true);
    expect(report.manifest.tampered).toEqual(true);
    const codes = report.issues.map((issue) => issue.code);
    expect(codes).toContain(ISSUE.MANIFEST_FIELD_TYPE);
    expect(codes).toContain(ISSUE.MANIFEST_PERMISSION_ENTRY);
    expect({}.polluted).toBeUndefined();
    expect({}.pollutedCtor).toBeUndefined();
    expect(report.decision).toEqual(DECISION.REJECT);
  });

  it('never throws on missing, null or empty inputs', () => {
    for (const input of [
      undefined,
      null,
      {},
      '',
      '   ',
      'not json at all',
      42,
      true,
    ]) {
      const report = auditExtensionPermissions(input);
      expect(report.ok).toEqual(true);
      expect(['allow', 'review', 'reject']).toContain(report.decision);
      expect(Array.isArray(report.issues)).toEqual(true);
      expect(Array.isArray(report.rejections)).toEqual(true);
      expect(report.state).toBeDefined();
    }
  });

  it('enforces input caps and reports truncation observably', () => {
    const bigManifest = {
      manifest_version: 3,
      name: 'Cap Test',
      description: 'cap',
      alpha: 1,
      beta: 2,
      gamma: 3,
      delta: 4,
      permissions: ['a', 'b', 'c', 'd', 'e'],
    };
    const report = auditExtensionPermissions(
      {
        manifest: bigManifest,
        files: [{ path: 'a.js', source: 'x'.repeat(100) }],
      },
      {
        maxManifestKeys: 2,
        maxPermissionEntries: 2,
        maxFiles: 1,
        maxFileBytes: 8,
        maxStateEntries: 3,
      }
    );
    expect(report.ok).toEqual(true);
    expect(report.state.entries).toBeLessThanOrEqual(4);
    expect(report.state.capReached).toEqual(true);
    expect(report.truncated.state).toEqual(true);
    const codes = report.issues.map((issue) => issue.code);
    expect(codes).toContain(ISSUE.MANIFEST_KEY_LIMIT);
    expect(codes).toContain(ISSUE.MANIFEST_PERMISSION_LIMIT);
    expect(codes).toContain(ISSUE.FILE_SIZE_TRUNCATED);
  });

  it('hard-caps BoundedAuditState occupancy by entries and bytes', () => {
    const byEntries = new BoundedAuditState({
      maxEntries: 3,
      maxBytes: 1024 * 1024,
    });
    expect(byEntries.remember('one')).toEqual('new');
    expect(byEntries.remember('two')).toEqual('new');
    expect(byEntries.remember('three')).toEqual('new');
    expect(byEntries.remember('four')).toEqual('cap');
    expect(byEntries.size).toEqual(3);
    expect(byEntries.capReached).toEqual(true);

    const byBytes = new BoundedAuditState({ maxEntries: 100, maxBytes: 20 });
    expect(byBytes.remember('x'.repeat(10))).toEqual('new');
    expect(byBytes.remember('y'.repeat(15))).toEqual('cap');
    expect(byBytes.bytes).toBeLessThanOrEqual(20);
  });

  it('keeps SharedPermissionAuditState bounded under repeated concurrent reuse', async () => {
    const shared = new SharedPermissionAuditState({
      maxEntries: 5,
      maxBytes: 1024 * 1024,
    });
    await Promise.all(
      Array.from({ length: 200 }, (_unused, index) =>
        Promise.resolve(shared.remember(`shared-key-${index}`))
      )
    );
    expect(shared.size).toBeLessThanOrEqual(5);

    const reports = await Promise.all(
      FIXTURES.map((fixture) =>
        Promise.resolve(
          auditExtensionPermissions(auditInput(fixture), { state: shared })
        )
      )
    );
    expect(reports.every((report) => report.ok)).toEqual(true);
    expect(shared.size).toBeLessThanOrEqual(5);
    expect(shared.snapshot().maxEntries).toEqual(5);
  });

  it('clamps caller limits to absolute hard ceilings', () => {
    const report = auditExtensionPermissions(
      {},
      { maxStateEntries: 999_999_999 }
    );
    expect(report.limits.maxStateEntries).toBeLessThanOrEqual(65536);
    const auditor = new PermissionAuditor({ maxFiles: 999_999_999 });
    const audited = auditor.audit({ manifest: {}, files: [] });
    expect(audited.limits.maxFiles).toBeLessThanOrEqual(2000);
  });

  it('distinguishes broad host patterns from domain-scoped patterns', () => {
    expect(isBroadHostPattern('<all_urls>')).toEqual(true);
    expect(isBroadHostPattern('*://*/*')).toEqual(true);
    expect(isBroadHostPattern('https://*/*')).toEqual(true);
    expect(isBroadHostPattern('*://*.com/*')).toEqual(true);
    expect(isBroadHostPattern('*://*.example.com/*')).toEqual(false);
    expect(isBroadHostPattern('https://example.com/path')).toEqual(false);
    expect(isBroadHostPattern('not-a-pattern')).toEqual(false);
  });

  it('does not treat permission-name mentions without a request call as dynamic grants', () => {
    const report = auditExtensionPermissions({
      manifest: {
        manifest_version: 3,
        name: 'Tiny Note',
        description: 'A tiny sticky note widget.',
        permissions: ['storage'],
      },
      files: [
        {
          path: 'background.js',
          source: [
            '// This old build notes that cookies and webRequest were considered.',
            "const label = 'cookies are mentioned in a string';",
            'chrome.storage.local.set({ note: 1 });',
          ].join('\n'),
        },
      ],
    });
    expect(report.ok).toEqual(true);
    expect(report.dynamic.present).toEqual(false);
    expect(report.codeScan.requestSignalCount).toEqual(0);
    expect(report.classification).toEqual(CLASSIFICATION.SINGLE_PURPOSE);
    expect(report.decision).toEqual(DECISION.ALLOW);
  });

  it('audits consistently across multiple worker threads without races', async () => {
    const workers = await Promise.all(
      Array.from({ length: 4 }, () => runWorker({ rounds: 20 }))
    );
    for (const message of workers) {
      expect(message.error).toBeNull();
      expect(Array.isArray(message.summary)).toEqual(true);
      expect(message.summary.length).toEqual(FIXTURES.length * 20);
    }
    const byFixture = new Map();
    for (const message of workers) {
      for (const entry of message.summary) {
        expect(entry.ok).toEqual(true);
        if (!byFixture.has(entry.id)) {
          byFixture.set(entry.id, new Set());
        }
        byFixture
          .get(entry.id)
          .add(`${entry.classification}:${entry.decision}`);
      }
    }
    for (const fixture of FIXTURES) {
      const outcomes = byFixture.get(fixture.id);
      expect(outcomes).toBeDefined();
      // Every worker and every round must reach the same conclusion.
      expect(outcomes.size).toEqual(1);
      const [outcome] = [...outcomes];
      expect(outcome).toEqual(
        `${fixture.expect.classification}:${fixture.expect.decision}`
      );
    }
  }, 45000);

  it('is callable directly from the Linter review pipeline', async () => {
    const linter = new Linter({ _: [] });
    expect(typeof linter.auditPermissions).toEqual('function');
    const report = await linter.auditPermissions({
      ...auditInput(superset),
    });
    expect(report.ok).toEqual(true);
    expect(report.classification).toEqual(CLASSIFICATION.PERMISSION_SUPERSET);
    expect(report.decision).toEqual(DECISION.REJECT);

    const benign = await linter.auditPermissions({
      ...auditInput(singlePurpose),
    });
    expect(benign.classification).toEqual(CLASSIFICATION.SINGLE_PURPOSE);
    expect(benign.decision).toEqual(DECISION.ALLOW);
  });
});
