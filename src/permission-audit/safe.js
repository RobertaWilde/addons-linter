/**
 * Defensive coercion helpers. The auditor processes manifests and code that
 * may be tampered with, half-missing, Proxy-wrapped or contain accessors that
 * throw. Every boundary read goes through these helpers so a hostile field
 * can produce a structured issue instead of crashing the audit.
 */

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Read an own property without ever throwing (Proxy getters and accessors can
 * throw). Returns `{ ok, value }`.
 */
export function safeRead(target, key) {
  try {
    if (
      target === null ||
      (typeof target !== 'object' && typeof target !== 'function')
    ) {
      return { ok: false, value: undefined };
    }
    return { ok: true, value: target[key] };
  } catch {
    return { ok: false, value: undefined };
  }
}

/**
 * Coerce any value to a bounded string. Objects are stringified defensively;
 * output is never longer than `maxLength` (code points are cut safely enough
 * for analysis purposes).
 */
export function toBoundedString(value, maxLength = 4096) {
  if (typeof value === 'string') {
    return value.length > maxLength ? value.slice(0, maxLength) : value;
  }
  if (
    typeof value === 'number' ||
    typeof value === 'boolean' ||
    typeof value === 'bigint'
  ) {
    return String(value);
  }
  if (value === null || value === undefined) {
    return '';
  }
  if (Buffer.isBuffer(value)) {
    return value.toString('utf8').slice(0, maxLength);
  }
  if (value instanceof Uint8Array) {
    return Buffer.from(value).toString('utf8').slice(0, maxLength);
  }
  try {
    const rendered = JSON.stringify(value);
    return typeof rendered === 'string' ? rendered.slice(0, maxLength) : '';
  } catch {
    return '';
  }
}

/** Decode a possibly-Buffer input into a bounded utf8 string. */
export function bytesToBoundedString(value, maxBytes) {
  if (typeof value === 'string') {
    return value.length > maxBytes ? value.slice(0, maxBytes) : value;
  }
  if (Buffer.isBuffer(value)) {
    return value.toString('utf8', 0, Math.min(value.length, maxBytes));
  }
  if (value instanceof Uint8Array) {
    return Buffer.from(value).toString(
      'utf8',
      0,
      Math.min(value.length, maxBytes)
    );
  }
  return toBoundedString(value, maxBytes);
}

/** Clamp a numeric option into an integer within [floor, ceiling]. */
export function clampLimit(value, fallback, ceiling, floor = 1) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return fallback;
  }
  const integer = Math.trunc(numeric);
  return Math.max(floor, Math.min(integer, ceiling));
}
