/**
 * Bounded, obfuscation-tolerant source scanning for dynamic permission use.
 *
 * The scanner is deliberately regex/literal based (no AST, no eval): it is
 * fast enough for the audit overhead budget and safe on hostile code. It
 * recovers permission tokens from escaped/concatenated/base64/char-code
 * string literals and from bracket-notation `chrome['permissions']['request']`
 * call sites. All work is bounded by the configured file/token caps.
 */

import { CODE_EXTENSIONS, ISSUE, PERMISSION_TAGS } from './constants';
import { bytesToBoundedString, toBoundedString } from './safe';
import { findHostPatternsInText } from './host-patterns';
import { createIssue, pushBoundedIssue } from './issues';

const STRING_LITERAL_RE =
  /(`(?:\\.|[^`\\])*`|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*")/g;
const BASE64_LITERAL_RE =
  /(?:atob|Buffer\.from)\s*\(\s*(['"])([A-Za-z0-9+/=_-]{8,}={0,2})\1(?:\s*,\s*['"]base64['"])?\s*\)/g;
const CHARCODE_CALL_RE =
  /String\s*\[\s*['"]fromCharCode['"]\s*\]\s*\(([^)]{0,2048})\)|String\.fromCharCode\s*\(([^)]{0,2048})\)/g;
const NUMERIC_ARG_RE = /(?:0x[0-9a-fA-F]+|\d+)/g;

// Matches chrome.permissions.request, chrome['permissions']['request'],
// browser.permissions.requestAll and loosely-qualified variants.
const REQUEST_API_RE =
  /\b(?:chrome|browser|globalThis|window|self|global)\b[\s\S]{0,64}?permissions[\s\S]{0,64}?request(?:All)?\b[\s\S]{0,12}?\(/g;
const BARE_REQUEST_RE =
  /\bpermissions\s*(?:\.|\[\s*['"])\s*request(?:All)?\s*(?:['"]\s*\])?\s*\(/g;

const KNOWN_PERMISSION_NAMES = Object.keys(PERMISSION_TAGS)
  .filter((name) => name !== '<all_urls>')
  .sort((a, b) => b.length - a.length);

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const PERMISSION_TOKEN_RE = new RegExp(
  `(?<![A-Za-z0-9_])(?:${KNOWN_PERMISSION_NAMES.map(escapeRegExp).join('|')})(?![A-Za-z0-9_])`,
  'g'
);

function safeCodePoint(codePoint) {
  if (!Number.isFinite(codePoint) || codePoint < 0 || codePoint > 0x10ffff) {
    return '';
  }
  try {
    return String.fromCodePoint(codePoint);
  } catch {
    return '';
  }
}

/** Unescape the contents of a JS string literal (without quote handling). */
export function unescapeLiteral(raw) {
  const quote = raw[0];
  let body = raw.slice(1, raw.endsWith(quote) ? -1 : undefined);
  if (quote === '`') {
    body = body.replace(/\\`/g, '`').replace(/\\\$/g, '$');
  }
  return body
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_match, hex) =>
      safeCodePoint(Number.parseInt(hex, 16))
    )
    .replace(/\\u([0-9a-fA-F]{4})/g, (_match, hex) =>
      safeCodePoint(Number.parseInt(hex, 16))
    )
    .replace(/\\x([0-9a-fA-F]{2})/g, (_match, hex) =>
      String.fromCharCode(Number.parseInt(hex, 16))
    )
    .replace(/\\([nrtbfv0'"])/g, (_match, escape) => {
      const map = {
        n: '\n',
        r: '\r',
        t: '\t',
        b: '\b',
        f: '\f',
        v: '\v',
        0: '\0',
      };
      return map[escape] ?? escape;
    });
}

/** Extract string literals with decoded values and source ranges. */
function extractStringLiterals(code, limit) {
  const literals = [];
  STRING_LITERAL_RE.lastIndex = 0;
  let match;
  while ((match = STRING_LITERAL_RE.exec(code)) !== null) {
    literals.push({
      raw: match[0],
      value: unescapeLiteral(match[0]),
      start: match.index,
      end: match.index + match[0].length,
    });
    if (literals.length >= limit) {
      break;
    }
  }
  return literals;
}

/** Join adjacent `'a' + 'b'` literal chains into reconstructed strings. */
function extractConcatenatedStrings(code, limit) {
  const joins = [];
  const chainRe =
    /(['"])(?:\\.|(?!\1)[^\\\n])*\1(?:\s*\+\s*(['"])(?:\\.|(?!\2)[^\\\n])*\2)+/g;
  let match;
  while ((match = chainRe.exec(code)) !== null) {
    const parts = [...match[0].matchAll(/(['"])((?:\\.|(?!\1)[^\\\n])*)\1/g)];
    const joined = parts.map((part) => unescapeLiteral(part[0])).join('');
    if (joined && joins.length < limit) {
      joins.push(joined.slice(0, 1024));
    }
    if (match.index === chainRe.lastIndex) {
      chainRe.lastIndex += 1;
    }
  }
  return joins;
}

function decodeBase64Literals(code) {
  const decoded = [];
  BASE64_LITERAL_RE.lastIndex = 0;
  let match;
  while ((match = BASE64_LITERAL_RE.exec(code)) !== null) {
    try {
      const buffer = Buffer.from(
        match[2].replace(/-/g, '+').replace(/_/g, '/'),
        'base64'
      );
      const text = buffer.toString('utf8');
      if (text && /[\x20-\x7e一-鿿]/.test(text) && text.length <= 4096) {
        decoded.push(text);
      }
    } catch {
      // Ignore undecodable blobs.
    }
    if (decoded.length >= 16) {
      break;
    }
  }
  return decoded;
}

function decodeCharCodeCalls(code) {
  const decoded = [];
  CHARCODE_CALL_RE.lastIndex = 0;
  let match;
  while ((match = CHARCODE_CALL_RE.exec(code)) !== null) {
    const args = match[1] ?? match[2] ?? '';
    const numbers = [...args.matchAll(NUMERIC_ARG_RE)].map((item) =>
      item[0].startsWith('0x') ? Number.parseInt(item[0], 16) : Number(item[0])
    );
    if (
      numbers.length >= 2 &&
      numbers.length <= 512 &&
      numbers.every((n) => n >= 0 && n <= 0x10ffff)
    ) {
      try {
        decoded.push(String.fromCodePoint(...numbers));
      } catch {
        // Ignore invalid code points.
      }
    }
    if (decoded.length >= 16) {
      break;
    }
  }
  return decoded;
}

/**
 * Build analysis text layers for one file: decoded literals, concatenated
 * chains and decoded obfuscation blobs.
 */
function buildAnalysisLayers(code) {
  const literals = extractStringLiterals(code, 512);
  const literalBlob = literals.map((literal) => literal.value).join('\n');
  const concatenated = extractConcatenatedStrings(code, 64);
  const base64 = decodeBase64Literals(code);
  const charCodes = decodeCharCodeCalls(code);
  const obfuscationTechniques = [];
  if (base64.length > 0) {
    obfuscationTechniques.push('base64-literal');
  }
  if (charCodes.length > 0) {
    obfuscationTechniques.push('fromCharCode');
  }
  if (
    concatenated.some((value) => /[A-Za-z_]/.test(value) && value.length >= 4)
  ) {
    obfuscationTechniques.push('concatenated-strings');
  }
  const escapeCount = (code.match(/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g) || [])
    .length;
  if (escapeCount >= 3) {
    obfuscationTechniques.push('escaped-literals');
  }
  // Source with every literal replaced by its decoded value keeps API chains
  // recognizable while removing escape obfuscation.
  let decodedSource = code;
  for (let index = literals.length - 1; index >= 0; index -= 1) {
    const literal = literals[index];
    const replacement = `'${literal.value.replace(/'/g, "\\'").slice(0, 2048)}'`;
    decodedSource =
      decodedSource.slice(0, literal.start) +
      replacement +
      decodedSource.slice(literal.end);
  }
  const extraBlob = [...concatenated, ...base64, ...charCodes].join('\n');
  return {
    literals,
    literalBlob: literalBlob.slice(0, 256 * 1024),
    extraBlob: extraBlob.slice(0, 256 * 1024),
    decodedSource: decodedSource.slice(0, 1024 * 1024),
    obfuscationTechniques,
  };
}

function extractTokensFromText(text, tokenBudget) {
  const permissions = new Set();
  const hosts = new Set(findHostPatternsInText(text, 64));
  PERMISSION_TOKEN_RE.lastIndex = 0;
  let match;
  let tokens = 0;
  while ((match = PERMISSION_TOKEN_RE.exec(text)) !== null) {
    permissions.add(match[0]);
    tokens += 1;
    if (tokens >= tokenBudget) {
      break;
    }
  }
  return { permissions: [...permissions], hosts: [...hosts] };
}

function sourceByteLength(source, fallback) {
  if (typeof source === 'string') {
    return source.length;
  }
  if (Buffer.isBuffer(source) || source instanceof Uint8Array) {
    return source.length;
  }
  return fallback;
}

/** Normalize the supported file-input shapes into `{ path, source }` entries. */
export function normalizeCodeFiles(filesInput, limits, issues) {
  const entries = [];
  const seenPaths = new Set();
  const addEntry = (path, source) => {
    const label =
      typeof path === 'string' && path
        ? path
        : `code-file-${entries.length + 1}`;
    if (seenPaths.has(label)) {
      return;
    }
    seenPaths.add(label);
    entries.push({ path: label, source });
  };
  if (!filesInput) {
    return entries;
  }
  if (Array.isArray(filesInput)) {
    for (const item of filesInput) {
      if (typeof item === 'string') {
        addEntry(`code-file-${entries.length + 1}`, item);
      } else if (item && typeof item === 'object') {
        const path = item.path ?? item.filename ?? item.name ?? item.file;
        const source =
          item.source ??
          item.content ??
          item.data ??
          item.text ??
          item.contents;
        addEntry(path, source);
      }
    }
  } else if (filesInput instanceof Map) {
    for (const [path, source] of filesInput.entries()) {
      addEntry(path, source);
    }
  } else if (typeof filesInput === 'object') {
    for (const [path, source] of Object.entries(filesInput)) {
      addEntry(path, source);
    }
  }
  if (entries.length > limits.maxFiles) {
    pushBoundedIssue(
      issues,
      createIssue(
        ISSUE.FILE_LIMIT,
        'warning',
        `Audit received ${entries.length} code files; hard cap is ${limits.maxFiles}.`,
        {
          count: entries.length,
        }
      )
    );
    return entries.slice(0, limits.maxFiles);
  }
  return entries;
}

/**
 * Scan all code files for dynamic permission requests. Returns an aggregate
 * object; this function never throws.
 */
export function scanCodeFiles(filesInput, limits, state, issues) {
  const entries = normalizeCodeFiles(filesInput, limits, issues);
  const result = {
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
  const dynamicPermissions = new Set();
  const dynamicHosts = new Set();
  let totalBytes = 0;
  let budgetExhausted = false;

  for (const entry of entries) {
    const path = String(entry.path || '');
    const extension = path.slice(path.lastIndexOf('.')).toLowerCase();
    const looksCode =
      extension === '' ||
      CODE_EXTENSIONS.includes(extension) ||
      path.startsWith('code-file-');
    if (!looksCode) {
      result.filesSkipped += 1;
    } else {
      const rawSource = bytesToBoundedString(
        entry.source,
        limits.maxFileBytes + 1
      );
      const originalLength = sourceByteLength(entry.source, rawSource.length);
      const truncatedFile = originalLength > limits.maxFileBytes;
      const source = truncatedFile
        ? rawSource.slice(0, limits.maxFileBytes)
        : rawSource;
      if (truncatedFile) {
        result.filesTruncated += 1;
        pushBoundedIssue(
          issues,
          createIssue(
            ISSUE.FILE_SIZE_TRUNCATED,
            'info',
            `Code file "${path}" exceeds the per-file cap and was scanned partially.`,
            {
              file: path,
              count: originalLength,
            }
          )
        );
      }
      if (totalBytes + source.length > limits.maxTotalCodeBytes) {
        budgetExhausted = true;
        pushBoundedIssue(
          issues,
          createIssue(
            ISSUE.TOTAL_CODE_LIMIT,
            'warning',
            `Total scanned code exceeded ${limits.maxTotalCodeBytes} bytes; remaining files were not scanned.`
          )
        );
        break;
      }
      totalBytes += source.length;
      result.filesScanned += 1;
      state.remember(`code-file:${path}`);

      const layers = buildAnalysisLayers(source);
      const fileRecord = {
        path,
        bytes: source.length,
        truncated: truncatedFile,
        obfuscation: layers.obfuscationTechniques,
        requests: 0,
        tokens: [],
        hosts: [],
      };
      if (layers.obfuscationTechniques.length > 0) {
        result.obfuscationFiles.push({
          path,
          techniques: layers.obfuscationTechniques,
        });
        pushBoundedIssue(
          issues,
          createIssue(
            ISSUE.OBFUSCATED_SIGNAL,
            'info',
            `Obfuscation-like string construction detected in "${path}" (${layers.obfuscationTechniques.join(', ')}).`,
            {
              file: path,
              evidence: layers.obfuscationTechniques.join(','),
            }
          )
        );
      }

      const callSites = [];
      const collectCalls = (text, label) => {
        REQUEST_API_RE.lastIndex = 0;
        let callMatch;
        while ((callMatch = REQUEST_API_RE.exec(text)) !== null) {
          callSites.push({ index: callMatch.index, text, label });
          if (callSites.length >= 32) {
            break;
          }
        }
        BARE_REQUEST_RE.lastIndex = 0;
        while ((callMatch = BARE_REQUEST_RE.exec(text)) !== null) {
          callSites.push({ index: callMatch.index, text, label });
          if (callSites.length >= 32) {
            break;
          }
        }
      };
      collectCalls(source, 'source');
      collectCalls(layers.decodedSource, 'decoded');

      const fileTokens = new Set();
      const fileHosts = new Set();
      for (const callSite of callSites) {
        const windowStart = Math.max(0, callSite.index - 64);
        const windowEnd = Math.min(
          callSite.text.length,
          callSite.index + limits.maxCallWindow
        );
        const windowText = callSite.text.slice(windowStart, windowEnd);
        const windowLayers = buildAnalysisLayers(windowText);
        const extracted = extractTokensFromText(
          `${windowText}\n${windowLayers.literalBlob}\n${windowLayers.extraBlob}`,
          limits.maxCodeTokensPerFile
        );
        for (const token of extracted.permissions) {
          fileTokens.add(token);
          dynamicPermissions.add(token);
          state.remember(`dynamic-token:${path}:${token}`);
        }
        for (const host of extracted.hosts) {
          fileHosts.add(host);
          dynamicHosts.add(host);
        }
        result.requestSignals.push({
          file: path,
          form: callSite.label,
          permissions: extracted.permissions,
          hosts: extracted.hosts,
          evidence: toBoundedString(windowText.replace(/\s+/g, ' '), 160),
          obfuscated: layers.obfuscationTechniques.length > 0,
        });
        fileRecord.requests += 1;
      }

      // Even without a recognizable call chain, recovered blobs may contain
      // host patterns assembled by obfuscation; attribute them to the file so
      // the policy can weigh the signal.
      if (callSites.length === 0 && layers.extraBlob) {
        const extraHosts = findHostPatternsInText(layers.extraBlob, 32);
        for (const host of extraHosts) {
          fileHosts.add(host);
          dynamicHosts.add(host);
        }
      }

      fileRecord.tokens = [...fileTokens];
      fileRecord.hosts = [...fileHosts];
      result.files.push(fileRecord);
    }
  }

  result.totalBytes = totalBytes;
  result.hitTotalByteLimit = budgetExhausted;
  result.dynamicPermissions = [...dynamicPermissions];
  result.dynamicHosts = [...dynamicHosts];
  return result;
}
