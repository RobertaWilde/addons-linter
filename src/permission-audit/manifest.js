/**
 * Manifest ingestion and shape scanning.
 *
 * The manifest is untrusted input: it may be invalid JSON, a wrong type,
 * contain non-string permission entries, thousands of keys or oversized
 * strings. This module normalizes what is safely usable and records every
 * structural anomaly as an observable issue; it never throws.
 */

import {
  DYNAMIC_PERMISSION_FIELDS,
  ISSUE,
  PERMISSION_FIELDS,
} from './constants';
import {
  bytesToBoundedString,
  isPlainObject,
  safeRead,
  toBoundedString,
} from './safe';
import { parseHostPattern } from './host-patterns';
import { createIssue, pushBoundedIssue } from './issues';

/**
 * Tolerant fallback for JSONC-ish manifests (comments / trailing commas).
 * The scan is string-aware so `//` inside a URL or prose is preserved.
 */
function parseRelaxedJson(text) {
  let output = '';
  let inString = false;
  let escaped = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (inString) {
      output += char;
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === '"') {
        inString = false;
      }
      // The string-aware scanner state machine intentionally skips the
      // outside-string handling for characters consumed inside a literal.
      // eslint-disable-next-line no-continue
      continue;
    }
    if (char === '"') {
      inString = true;
      output += char;
    } else if (char === '/' && text[index + 1] === '/') {
      while (index < text.length && text[index] !== '\n') {
        index += 1;
      }
      output += '\n';
    } else if (char === '/' && text[index + 1] === '*') {
      index += 2;
      while (
        index < text.length &&
        !(text[index] === '*' && text[index + 1] === '/')
      ) {
        index += 1;
      }
      index += 1;
    } else {
      output += char;
    }
  }
  return JSON.parse(output.replace(/,(\s*[}\]])/g, '$1'));
}

/**
 * Parse a manifest input which may be an object, a JSON string, a Buffer or
 * null/undefined. Returns `{ manifest, source, parseError }`.
 */
export function parseManifestInput(input, limits, issues) {
  if (input === null || input === undefined) {
    return {
      manifest: null,
      source: 'missing',
      parseError: 'manifest input is empty',
    };
  }
  if (
    typeof input === 'object' &&
    !Buffer.isBuffer(input) &&
    !(input instanceof Uint8Array)
  ) {
    return { manifest: input, source: 'object', parseError: null };
  }
  const text = bytesToBoundedString(input, limits.maxManifestBytes);
  if (text.trim() === '') {
    return {
      manifest: null,
      source: 'empty',
      parseError: 'manifest text is empty',
    };
  }
  try {
    return { manifest: JSON.parse(text), source: 'json', parseError: null };
  } catch (strictError) {
    try {
      const relaxed = parseRelaxedJson(text);
      issues.push(
        createIssue(
          ISSUE.MANIFEST_PARSE_ERROR,
          'info',
          'Manifest is not strict JSON; parsed with relaxed syntax recovery.',
          {
            evidence: String(strictError.message || strictError).slice(0, 200),
          }
        )
      );
      return { manifest: relaxed, source: 'relaxed-json', parseError: null };
    } catch (relaxedError) {
      pushBoundedIssue(
        issues,
        createIssue(
          ISSUE.MANIFEST_PARSE_ERROR,
          'error',
          'Manifest could not be parsed as JSON.',
          {
            evidence: String(
              relaxedError.message || strictError.message || relaxedError
            ).slice(0, 200),
          }
        )
      );
      return {
        manifest: null,
        source: 'unparsable',
        parseError: String(relaxedError.message || relaxedError),
      };
    }
  }
}

function readNestedText(manifest, path, limits) {
  let current = manifest;
  for (const key of path) {
    const read = safeRead(current, key);
    if (!read.ok) {
      return '';
    }
    current = read.value;
  }
  return toBoundedString(current, limits.maxTextLength).trim();
}

function normalizePermissionList(fieldName, value, isDynamicField, ctx) {
  const { limits, issues, state, tamperedRef } = ctx;
  const result = { names: [], patterns: [], dynamic: isDynamicField };
  if (value === undefined || value === null) {
    return result;
  }
  if (!Array.isArray(value)) {
    tamperedRef.value = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_FIELD_TYPE,
        'error',
        `Manifest field "${fieldName}" must be an array.`,
        {
          path: fieldName,
          evidence: typeof value,
        }
      )
    );
    return result;
  }
  let entries = value;
  if (entries.length > limits.maxPermissionEntries) {
    tamperedRef.value = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_PERMISSION_LIMIT,
        'warning',
        `Manifest field "${fieldName}" has ${entries.length} entries; auditing only the first ${limits.maxPermissionEntries}.`,
        {
          path: fieldName,
          count: entries.length,
        }
      )
    );
    entries = entries.slice(0, limits.maxPermissionEntries);
  }
  const seen = new Set();
  let badEntries = 0;
  let truncatedNames = 0;
  entries.forEach((entry, index) => {
    if (typeof entry !== 'string') {
      badEntries += 1;
      if (badEntries <= 10) {
        pushBoundedIssue(
          issues,
          createIssue(
            ISSUE.MANIFEST_PERMISSION_ENTRY,
            'warning',
            `Permission entry #${index} in "${fieldName}" is not a string and was ignored.`,
            {
              path: `${fieldName}[${index}]`,
              evidence: typeof entry,
            }
          )
        );
      }
      tamperedRef.value = true;
      return;
    }
    let token = entry.trim();
    if (token === '') {
      return;
    }
    if (token.length > limits.maxPermissionNameLength) {
      token = token.slice(0, limits.maxPermissionNameLength);
      truncatedNames += 1;
    }
    if (seen.has(token)) {
      return;
    }
    seen.add(token);
    state.remember(`manifest-perm:${fieldName}:${token}`);
    const parsedPattern = parseHostPattern(token);
    if (
      token === '<all_urls>' ||
      (parsedPattern && parsedPattern.scheme !== null)
    ) {
      result.patterns.push(token);
    } else {
      result.names.push(token);
    }
  });
  if (badEntries > 10) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_PERMISSION_ENTRY,
        'warning',
        `"${fieldName}" contains ${badEntries} non-string entries; details capped.`,
        {
          path: fieldName,
          count: badEntries,
        }
      )
    );
  }
  if (truncatedNames > 0) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_TEXT_TRUNCATED,
        'info',
        `${truncatedNames} permission name(s) in "${fieldName}" exceeded the length cap and were truncated.`,
        {
          path: fieldName,
          count: truncatedNames,
        }
      )
    );
  }
  return result;
}

function collectContentScriptPatterns(manifest, ctx) {
  const { limits, issues, tamperedRef } = ctx;
  const patterns = [];
  let injectionFiles = 0;
  const read = safeRead(manifest, 'content_scripts');
  const scripts = read.value;
  if (scripts === undefined || scripts === null) {
    return { patterns, injectionFiles };
  }
  if (!Array.isArray(scripts)) {
    tamperedRef.value = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_FIELD_TYPE,
        'error',
        'Manifest field "content_scripts" must be an array.',
        {
          path: 'content_scripts',
          evidence: typeof scripts,
        }
      )
    );
    return { patterns, injectionFiles };
  }
  const capped = scripts.slice(0, limits.maxPermissionEntries);
  capped.forEach((script, index) => {
    if (!isPlainObject(script)) {
      tamperedRef.value = true;
      pushBoundedIssue(
        issues,
        createIssue(
          ISSUE.MANIFEST_PERMISSION_ENTRY,
          'warning',
          `content_scripts[${index}] is not an object and was ignored.`,
          {
            path: `content_scripts[${index}]`,
          }
        )
      );
      return;
    }
    for (const key of ['matches', 'include_globs', 'exclude_matches']) {
      const listRead = safeRead(script, key);
      if (Array.isArray(listRead.value)) {
        for (const item of listRead.value.slice(
          0,
          limits.maxPermissionEntries
        )) {
          if (typeof item === 'string') {
            patterns.push(item.trim());
          }
        }
      }
    }
    const jsRead = safeRead(script, 'js');
    if (Array.isArray(jsRead.value)) {
      injectionFiles += jsRead.value.filter(
        (item) => typeof item === 'string'
      ).length;
    }
  });
  if (scripts.length > capped.length) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_KEY_LIMIT,
        'warning',
        `content_scripts has ${scripts.length} entries; only the first ${capped.length} were audited.`,
        {
          path: 'content_scripts',
          count: scripts.length,
        }
      )
    );
  }
  return { patterns, injectionFiles };
}

/**
 * Normalize a parsed manifest into the flat shape consumed by the policy
 * layer. Never throws for any manifest content.
 */
export function normalizeManifest(parsed, parseSource, ctx) {
  const { limits, issues, state } = ctx;
  const tamperedRef = { value: false };
  const missingFields = [];

  if (parsed === null || parsed === undefined) {
    return {
      valid: false,
      source: parseSource,
      tampered: true,
      missingFields: ['manifest.json'],
      manifestVersion: null,
      name: '',
      description: '',
      purposeText: '',
      purposeOverride: '',
      permissionGroups: [],
      permissionNames: [],
      dynamicPermissionNames: [],
      patterns: [],
      contentScriptInjectionFiles: 0,
      keyCount: 0,
      truncated: { keys: false, permissions: false, text: false },
      tamperedRef,
    };
  }

  if (!isPlainObject(parsed)) {
    tamperedRef.value = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_NOT_OBJECT,
        'error',
        'Manifest root must be a JSON object.',
        {
          evidence: Array.isArray(parsed) ? 'array' : typeof parsed,
        }
      )
    );
  }

  const manifest = isPlainObject(parsed) ? parsed : {};
  const keys = Object.keys(manifest);
  const keyCount = keys.length;
  const truncated = { keys: false, permissions: false, text: false };
  if (keyCount > limits.maxManifestKeys) {
    tamperedRef.value = true;
    truncated.keys = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_KEY_LIMIT,
        'warning',
        `Manifest declares ${keyCount} top-level keys; the audit hard cap is ${limits.maxManifestKeys}.`,
        {
          path: '$',
          count: keyCount,
        }
      )
    );
  }
  state.remember(
    `manifest-keys:${keyCount <= limits.maxManifestKeys ? keyCount : 'over-cap'}`
  );

  const name = readNestedText(manifest, ['name'], limits);
  const shortName = readNestedText(manifest, ['short_name'], limits);
  const description = readNestedText(manifest, ['description'], limits);
  const actionTitle =
    readNestedText(manifest, ['action', 'default_title'], limits) ||
    readNestedText(manifest, ['browser_action', 'default_title'], limits) ||
    readNestedText(manifest, ['page_action', 'default_title'], limits);

  if (!name) {
    missingFields.push('name');
  }
  if (!description) {
    missingFields.push('description');
  }

  const purposeParts = [name, shortName, description, actionTitle].filter(
    Boolean
  );
  let purposeText = purposeParts.join(' \n ');
  if (purposeText.length > limits.maxPurposeTextBytes) {
    purposeText = purposeText.slice(0, limits.maxPurposeTextBytes);
    truncated.text = true;
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.MANIFEST_TEXT_TRUNCATED,
        'info',
        'Declared purpose text exceeded the cap and was truncated.',
        {
          path: 'name/description',
        }
      )
    );
  }

  const manifestVersionRead = safeRead(manifest, 'manifest_version');
  const manifestVersion =
    typeof manifestVersionRead.value === 'number' ||
    typeof manifestVersionRead.value === 'string'
      ? manifestVersionRead.value
      : null;
  if (manifestVersion === null) {
    missingFields.push('manifest_version');
  }

  const permissionGroups = [];
  const permissionNames = new Set();
  const dynamicPermissionNames = new Set();
  const patterns = new Set();

  for (const field of PERMISSION_FIELDS) {
    const fieldRead = safeRead(manifest, field);
    const isDynamic = DYNAMIC_PERMISSION_FIELDS.includes(field);
    const normalized = normalizePermissionList(
      field,
      fieldRead.value,
      isDynamic,
      {
        ...ctx,
        tamperedRef,
      }
    );
    if (
      normalized.names.length ||
      normalized.patterns.length ||
      fieldRead.value !== undefined
    ) {
      permissionGroups.push({
        field,
        dynamic: isDynamic,
        names: normalized.names,
        patterns: normalized.patterns,
      });
    }
    for (const token of normalized.names) {
      permissionNames.add(token);
      if (isDynamic) {
        dynamicPermissionNames.add(token);
      }
    }
    for (const token of normalized.patterns) {
      patterns.add(token);
      if (isDynamic) {
        dynamicPermissionNames.add(token);
      }
    }
  }

  const contentScripts = collectContentScriptPatterns(manifest, {
    ...ctx,
    tamperedRef,
  });
  for (const pattern of contentScripts.patterns) {
    patterns.add(pattern);
  }

  return {
    valid:
      !tamperedRef.value || issues.some((issue) => issue.severity === 'error'),
    source: parseSource,
    tampered: tamperedRef.value,
    missingFields,
    manifestVersion,
    name,
    shortName,
    description,
    purposeText,
    permissionGroups,
    permissionNames: [...permissionNames],
    dynamicPermissionNames: [...dynamicPermissionNames],
    patterns: [...patterns],
    contentScriptInjectionFiles: contentScripts.injectionFiles,
    keyCount,
    truncated,
  };
}
