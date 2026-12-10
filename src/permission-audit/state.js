/**
 * Bounded audit state.
 *
 * Every piece of deduplication / bookkeeping inside an audit goes through a
 * BoundedAuditState. Occupancy is capped on BOTH the number of keys and the
 * total encoded bytes; option values are clamped to absolute ceilings, so no
 * caller (or hostile manifest) can make audit state grow without bound.
 *
 * The state is plain synchronous JavaScript. Node worker threads each get
 * their own heap and therefore their own state; there is no module-level
 * mutable cache, so multithreaded audits cannot race.
 */

import { DEFAULT_LIMITS, HARD_CEILINGS } from './constants';
import { clampLimit } from './safe';

const encoder = new TextEncoder();

export function keyByteLength(key) {
  try {
    return encoder.encode(String(key)).length;
  } catch {
    return String(key).length;
  }
}

export class BoundedAuditState {
  constructor(options = {}) {
    const source = options && typeof options === 'object' ? options : {};
    this.maxEntries = clampLimit(
      source.maxEntries ?? source.maxStateEntries,
      DEFAULT_LIMITS.maxStateEntries,
      HARD_CEILINGS.maxStateEntries
    );
    this.maxBytes = clampLimit(
      source.maxBytes ?? source.maxStateBytes,
      DEFAULT_LIMITS.maxStateBytes,
      HARD_CEILINGS.maxStateBytes,
      1
    );
    this.label = typeof source.label === 'string' ? source.label : 'audit';
    /** @type {Map<string, number>} key -> accounted bytes */
    this._keys = new Map();
    this.totalBytes = 0;
    this.capReached = false;
    this.capReason = '';
    this.capNotifications = 0;
  }

  get size() {
    return this._keys.size;
  }

  get bytes() {
    return this.totalBytes;
  }

  has(key) {
    return this._keys.has(String(key));
  }

  /**
   * Record a key.
   * @returns {'new'|'duplicate'|'cap'}
   */
  remember(key, weight = 0) {
    const normalizedKey = String(key);
    if (this._keys.has(normalizedKey)) {
      return 'duplicate';
    }
    const accounted =
      keyByteLength(normalizedKey) + Math.max(0, Number(weight) || 0);
    if (
      this._keys.size >= this.maxEntries ||
      this.totalBytes + accounted > this.maxBytes
    ) {
      this.capReached = true;
      this.capReason =
        this._keys.size >= this.maxEntries ? 'max_entries' : 'max_bytes';
      this.capNotifications += 1;
      return 'cap';
    }
    this._keys.set(normalizedKey, accounted);
    this.totalBytes += accounted;
    return 'new';
  }

  delete(key) {
    const normalizedKey = String(key);
    const accounted = this._keys.get(normalizedKey);
    if (accounted === undefined) {
      return false;
    }
    this._keys.delete(normalizedKey);
    this.totalBytes -= accounted;
    return true;
  }

  clear() {
    this._keys.clear();
    this.totalBytes = 0;
    this.capReached = false;
    this.capReason = '';
    this.capNotifications = 0;
  }

  snapshot() {
    return {
      label: this.label,
      entries: this._keys.size,
      maxEntries: this.maxEntries,
      bytes: this.totalBytes,
      maxBytes: this.maxBytes,
      capReached: this.capReached,
      capReason: this.capReason,
    };
  }
}

export function createAuditState(options) {
  return new BoundedAuditState(options);
}
