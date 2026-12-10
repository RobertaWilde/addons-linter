# Permission Audit Component

`src/permission-audit/` is a standalone, review-pipeline-ready permission audit
component for browser extensions. It answers one question that the ordinary
manifest schema validation does not: **do the requested permissions match the
extension's declared purpose?**

It was built for the failure mode where a listed extension applies for far
more power than its single feature needs (for example a calculator requesting
`<all_urls>`, `cookies`, `webRequest` and script injection), so that after
installation the extension can read content from every web page.

The component is dependency-free at runtime (only Node built-ins) and is safe
to call from the review queue, from the `Linter` API and from Node worker
threads.

## Quick start

```js
import { auditExtensionPermissions } from 'permission-audit';

const report = auditExtensionPermissions({
  manifest: {
    manifest_version: 3,
    name: 'Calculator Plus',
    description: 'A simple calculator.',
    permissions: ['storage', 'tabs', 'cookies', 'webRequest', 'scripting'],
    host_permissions: ['<all_urls>'],
  },
  files: [{ path: 'content.js', source: '/* obfuscated or plain JS */' }],
});

report.classification; // 'permission_superset'
report.decision; // 'reject'
report.rejectionCodes; // ['PERMISSION_SUPERSET', 'CRITICAL_CAPABILITY', ...]
```

`auditExtensionPermissions` **never throws** on untrusted input. Any internal
failure becomes a structured `reject` report with code
`PERMISSION_AUDIT_INTERNAL_ERROR`, so the review pipeline can always emit an
observable verdict instead of crashing.

Alternative entry points (same implementation):

- `permission-audit` → `src/permission-audit.js` (main barrel)
- `permission-auditor` → `src/permission-auditor.js` (reusable `PermissionAuditor` class)
- `audit` and `audit/permissions` → `src/audit/` namespace entries

The Linter class exposes the same component for the existing pipeline:

```js
import Linter from 'linter';

const linter = new Linter({ _: ['/path/to/extension'] });
const report = await linter.auditPermissions(); // reads manifest.json + code via linter.io
// or pass explicit input:
const explicit = await linter.auditPermissions({ manifest, files });
```

## The four required conclusions

`report.classification` is one of:

| Classification        | Label    | Meaning                                                                                                                                                              | Typical decision           |
| --------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `single_purpose`      | 单一用途 | One purpose cluster detected and the permission set is aligned with it                                                                                               | `allow`                    |
| `multi_purpose`       | 多用途   | Two or more distinct purpose clusters (e.g. notes + tab manager) and the grants cover the union                                                                      | `allow`                    |
| `permission_superset` | 权限超集 | Requested capabilities exceed what the declared purpose(s) need; broad content-reading power is unjustified                                                          | `reject`                   |
| `dynamic`             | 动态申请 | `optional_permissions` / `optional_host_permissions` and/or a runtime `permissions.request` call (including obfuscated ones) is present without a superset violation | `review`                   |
| `unknown`             | 无法判定 | Manifest is missing/unparseable/structurally hostile                                                                                                                 | `reject` (strict, default) |

The primary classification is security-first: a dynamic extension that also
requests unjustified broad powers is classified `permission_superset`, while
`report.classes` and the boolean flags (`isDynamic`, `isPermissionSuperset`,
...) retain the additional applicable labels.

`report.decision` is `allow`, `review` or `reject`. `report.blocked` is true
for `reject`; `report.rejections` is the list of blocking issue objects and
`report.rejectionCodes` is the stable string list for automation.

### How the judgement is made

1. Every permission/host pattern is mapped to capability tags (web-wide content
   access, script execution, request interception, cookie access, debugger,
   native messaging, …).
2. Listing text (`name`, `short_name`, `description`, action titles, plus an
   explicit `options.purpose` override) is matched against multilingual
   purpose profiles (ad blocking, translation, screenshot, password manager,
   web clipper, tab manager, notes/todo, calculator, …). Each profile declares
   the tags and host breadth its purpose legitimately requires.
3. Host patterns are classified with match-pattern semantics:
   `<all_urls>`, `*://*/*` and `https://*/*` are **broad**;
   `*://*.example.com/*` is domain-scoped and **not** broad; `*.com`/`*.cn`
   style TLD wildcards are treated as broad.
4. Capability tags and broad hosts present in the effective grant union
   (static + optional + code-requested) but not covered by any matched
   purpose produce `PERMISSION_SUPERSET` / `CRITICAL_CAPABILITY` /
   `BROAD_HOST_ACCESS` findings and a `reject`.

## Hostile inputs

| Condition                                                            | Behaviour                                                                                                                                                                                                                                                                                   |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tampered/invalid manifest JSON                                       | Strict parse first, then a string-aware relaxed recovery (comments/trailing commas); failure emits `MANIFEST_PARSE_ERROR` and a `unknown`/`reject` report                                                                                                                                   |
| Wrong field types (e.g. `permissions: "all"`, `content_scripts: {}`) | `MANIFEST_FIELD_TYPE` error, field treated as empty, audit continues                                                                                                                                                                                                                        |
| Non-string / oversized permission entries                            | `MANIFEST_PERMISSION_ENTRY` / `MANIFEST_PERMISSION_LIMIT` / `MANIFEST_TEXT_TRUNCATED`, bounded counts                                                                                                                                                                                       |
| Prototype-pollution keys (`__proto__`, `constructor`)                | Read via own-property/safe access only; no merging into prototypes                                                                                                                                                                                                                          |
| Missing manifest / name / description                                | Structured `missingFields` and `MISSING_PURPOSE`; no crash                                                                                                                                                                                                                                  |
| Obfuscated code                                                      | Literal unescaping (`\xNN`, `\uXXXX`, `\u{…}`), adjacent string-literal concatenation, `atob`/`Buffer.from(..., 'base64')`, `String.fromCharCode(...)`, bracket notation (`chrome['permissions']['request']`); detected request windows are scanned for permission tokens and host patterns |
| Huge files / arrays / keys                                           | Hard caps with observable `*_LIMIT` / `*_TRUNCATED` issues                                                                                                                                                                                                                                  |

The code scanner is regex/literal based — it never `eval`s source and never
parses a full AST, which keeps it fast and safe to run on untrusted code.

## Resource caps (hard upper bounds)

All limits have defaults and are clamped to absolute ceilings; callers can
only tighten them. The resolved values are returned in `report.limits` and the
state occupancy in `report.state`.

| Option                 | Default | Absolute ceiling |
| ---------------------- | ------- | ---------------- |
| `maxManifestBytes`     | 4 MiB   | 64 MiB           |
| `maxManifestKeys`      | 1024    | 10000            |
| `maxPermissionEntries` | 256     | 4096             |
| `maxTextLength`        | 4096    | 65536            |
| `maxFiles`             | 256     | 2000             |
| `maxFileBytes`         | 512 KiB | 16 MiB           |
| `maxTotalCodeBytes`    | 8 MiB   | 64 MiB           |
| `maxStateEntries`      | 4096    | 65536            |
| `maxStateBytes`        | 4 MiB   | 32 MiB           |

Audit bookkeeping goes through `BoundedAuditState` (entry-count **and** byte
budget; overflow sets `capReached` and emits `AUDIT_STATE_CAP`). A reusable
`SharedPermissionAuditState` (default capacity `SHARED_KEY_CAPACITY = 1024`)
evicts oldest keys when full and is intended for long-lived review processes
that audit many extensions.

## Concurrency

The core audit is a pure function of its input plus the explicitly supplied
state: every audit creates its own local structures, catalogs are frozen and
there is no module-level mutable cache. Node `worker_threads` therefore get
independent heaps and cannot race. `tests/unit/test.permission-audit.js`
spawns four workers each running 20 rounds over all fixtures and asserts every
worker/round reaches the identical classification/decision.

Within one process the audit is fully synchronous; sharing one
`SharedPermissionAuditState` across `Promise.all` audits is safe because no
mutation spans an `await`.

## Report shape

```js
{
  ok: true,                       // false only if the component itself hit an unexpected error
  decision: 'allow' | 'review' | 'reject',
  classification: 'single_purpose' | 'multi_purpose' | 'permission_superset' | 'dynamic' | 'unknown',
  classificationLabel: '单一用途' | '多用途' | '权限超集' | '动态申请' | '无法判定',
  classes: ['permission_superset', 'dynamic'],
  riskLevel: 'low' | 'medium' | 'high' | 'critical',
  summary: '权限审计结论：权限超集（拒绝）；…',
  blocked: true, approved: false,
  // compatibility aliases: verdict, type, category, conclusion
  isSinglePurpose, isMultiPurpose, isPermissionSuperset, isDynamic,
  manifest: { source, valid, tampered, missingFields, name, description,
              staticPermissions, staticHostPermissions,
              optionalPermissions, optionalHostPermissions, … },
  purposeMatches: [{ id, matchedKeywords, hostBreadth }],
  permissions: { effectiveNames, effectivePatterns, capabilityTags,
                  broadPatterns, unjustifiedCriticalTags, … },
  dynamic: { present, overreach, requestCount, requestSignals,
             obfuscatedFiles, permissions, hosts },
  codeScan: { filesScanned, filesSkipped, filesTruncated, totalBytes,
              requestSignalCount, obfuscationFileCount, files: […] },
  issues: [{ code, severity, message, path?, evidence?, permission?, file? }],
  findings: [/* security-relevant issue subset */],
  rejections: [/* blocking issues */],
  rejectionCodes: ['PERMISSION_SUPERSET', …],
  limits: { …resolved caps… },
  state: { entries, maxEntries, bytes, maxBytes, capReached },
  truncated: { manifestKeys, manifestText, permissionEntries, files,
               totalCode, state },
  stats: { durationMs, issueCount },
}
```

## Performance budget

`npm run bench:permission-audit` runs 1000 rounds over six fixtures (one per
required class plus tampered/obfuscated samples) and compares the audit cost
against the existing `ManifestJSONParser` parse+validate path over the same
manifests:

```json
{
  "iterations": 1000,
  "fixtures": 6,
  "auditMs": 211.503,
  "legacyManifestParseMs": 293.107,
  "ratio": 0.7216,
  "limit": 1.1,
  "pass": true
}
```

The gate is `ratio <= 1.1`; the component stays well under it because it uses
bounded regex/literal scans instead of schema validation or AST parsing.
Numbers vary with machine load; the benchmark prints the measured values and
exits non-zero if the budget is exceeded.

## Tests

```sh
# 19 focused tests (four classes, hostile inputs, caps, worker concurrency, Linter hook)
npx jest tests/unit/test.permission-audit.js --runInBand

# Lint the new code
npx eslint src/permission-audit src/permission-audit.js src/permission-auditor.js \
  src/audit scripts/bench-permission-audit.js
npx eslint --config tests/eslint.config.mjs \
  tests/unit/test.permission-audit.js \
  tests/unit/helpers/permission-audit-fixtures.js \
  tests/unit/helpers/permission-audit-worker.js

# Bundle (the Jest setup requires dist/ to exist)
npm run build
```

The shared fixtures live in
`tests/unit/helpers/permission-audit-fixtures.js` and are reused by the unit
tests, the worker concurrency helper and the benchmark.
