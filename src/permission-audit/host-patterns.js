/**
 * Match-pattern analysis for host permissions and content-script matches.
 *
 * The security-critical distinction is between a pattern scoped to concrete
 * domains (for example the wildcard subdomain pattern for example.com) and a
 * pattern that grants access to every origin (the `<all_urls>` token or a
 * pattern with a wildcard host, such as https-colon-slash-slash-star-slash-star).
 */

export const ALL_URLS = '<all_urls>';

const MATCH_PATTERN_RE = /^(\*|[a-z][a-z0-9+.-]*):\/\/([^/]*)(\/.*)?$/i;
const HOST_PATTERN_IN_TEXT_RE =
  /<all_urls>|\b(?:\*|[a-z][a-z0-9+.-]{0,20}):\/\/[^\s'"`)<>]+/gi;

/**
 * Parse one match pattern. Returns null for malformed patterns (callers turn
 * those into observable manifest issues instead of throwing).
 */
export function parseHostPattern(pattern) {
  if (typeof pattern !== 'string') {
    return null;
  }
  const raw = pattern.trim();
  if (raw === ALL_URLS) {
    return {
      raw,
      scheme: '*',
      host: '*',
      path: '/*',
      breadth: 'broad',
      allUrls: true,
    };
  }
  if (raw === '') {
    return null;
  }
  const match = MATCH_PATTERN_RE.exec(raw);
  if (!match) {
    return {
      raw,
      scheme: null,
      host: null,
      path: null,
      breadth: 'invalid',
      allUrls: false,
    };
  }
  const scheme = match[1].toLowerCase();
  const host = match[2].toLowerCase();
  const pathPart = match[3] || '/';

  if (scheme === 'file') {
    return {
      raw,
      scheme,
      host,
      path: pathPart,
      breadth: 'file',
      allUrls: false,
    };
  }

  let breadth = 'specific';
  if (host === '*' || host === '') {
    breadth = 'broad';
  } else if (host.startsWith('*.')) {
    const suffix = host.slice(2);
    // `*.example.com` is scoped to one registrable domain; `*.com` / `*.cn`
    // effectively covers an entire TLD and is treated as web-wide.
    if (!suffix.includes('.')) {
      breadth = 'broad';
    }
  }

  return { raw, scheme, host, path: pathPart, breadth, allUrls: false };
}

/** True when the pattern grants access to (nearly) every web origin. */
export function isBroadHostPattern(pattern) {
  const parsed = parseHostPattern(pattern);
  return parsed !== null && parsed.breadth === 'broad';
}

/**
 * Aggregate host breadth across patterns:
 * `none` (no host grants), `specific` (concrete domains only),
 * `file` (local file access), `broad` (at least one web-wide pattern).
 */
export function hostBreadthOf(patterns) {
  let breadth = 'none';
  for (const pattern of patterns || []) {
    const parsed = parseHostPattern(pattern);
    if (parsed) {
      if (parsed.breadth === 'broad') {
        return 'broad';
      }
      if (parsed.breadth === 'file' && breadth === 'none') {
        breadth = 'file';
      } else if (parsed.breadth === 'specific') {
        breadth = 'specific';
      }
    }
  }
  return breadth;
}

/** Extract bounded host-pattern-like tokens from arbitrary (possibly obfuscated) text. */
export function findHostPatternsInText(text, limit = 64) {
  if (typeof text !== 'string' || text.length === 0) {
    return [];
  }
  const found = [];
  HOST_PATTERN_IN_TEXT_RE.lastIndex = 0;
  let match;
  while ((match = HOST_PATTERN_IN_TEXT_RE.exec(text)) !== null) {
    const token = match[0];
    if (!found.includes(token)) {
      found.push(token);
    }
    if (found.length >= limit) {
      break;
    }
    if (match.index === HOST_PATTERN_IN_TEXT_RE.lastIndex) {
      HOST_PATTERN_IN_TEXT_RE.lastIndex += 1;
    }
  }
  return found;
}

/**
 * Whether a concrete host is covered by a purpose domain hint. Hints are
 * either exact domains (`example.com`), parent-domain suffixes
 * (`.example.com` semantics via `example.com`), or prefix fragments ending
 * with a dot (`amazon.` matches `amazon.com`).
 */
export function hostMatchesDomainHint(host, hint) {
  if (!host || !hint) {
    return false;
  }
  const normalizedHost = String(host).toLowerCase().replace(/^\*\./, '');
  const normalizedHint = String(hint).toLowerCase().trim();
  if (!normalizedHint) {
    return false;
  }
  if (normalizedHint.endsWith('.')) {
    const prefix = normalizedHint;
    return (
      normalizedHost.startsWith(prefix) ||
      normalizedHost === prefix.slice(0, -1)
    );
  }
  if (normalizedHint.includes('.')) {
    return (
      normalizedHost === normalizedHint ||
      normalizedHost.endsWith(`.${normalizedHint}`)
    );
  }
  return normalizedHost.includes(normalizedHint);
}

/** Collect concrete registrable-ish hosts from a list of patterns. */
export function concreteHosts(patterns) {
  const hosts = new Set();
  for (const pattern of patterns || []) {
    const parsed = parseHostPattern(pattern);
    if (
      parsed &&
      (parsed.breadth === 'specific' || parsed.breadth === 'file') &&
      parsed.host
    ) {
      hosts.add(parsed.host.replace(/^\*\./, ''));
    }
  }
  return [...hosts];
}
