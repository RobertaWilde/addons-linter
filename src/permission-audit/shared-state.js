/**
 * Reusable shared audit state for a long-running review process that audits
 * many extensions in one process. When full it evicts the oldest key
 * (LRU-ish insertion order) instead of refusing, so occupancy stays at the
 * hard capacity forever. Every mutation is synchronous; the audit core is
 * fully synchronous, so concurrent async audits cannot interleave inside a
 * state mutation. Worker threads use independent module heaps and therefore
 * independent state instances.
 */

import {
  DEFAULT_LIMITS,
  HARD_CEILINGS,
  SHARED_KEY_CAPACITY,
} from './constants';
import { clampLimit } from './safe';
import { BoundedAuditState, keyByteLength } from './state';

export class SharedPermissionAuditState extends BoundedAuditState {
  constructor(options = {}) {
    super({
      maxEntries: SHARED_KEY_CAPACITY,
      maxBytes: DEFAULT_LIMITS.maxStateBytes,
      label: 'shared',
      ...options,
    });
    if (
      options?.maxEntries === undefined &&
      options?.maxStateEntries === undefined
    ) {
      this.maxEntries = clampLimit(
        SHARED_KEY_CAPACITY,
        SHARED_KEY_CAPACITY,
        HARD_CEILINGS.maxStateEntries
      );
    }
  }

  remember(key, weight = 0) {
    const normalizedKey = String(key);
    if (this._keys.has(normalizedKey)) {
      // Refresh insertion order for LRU-ish eviction.
      const accounted = this._keys.get(normalizedKey);
      this._keys.delete(normalizedKey);
      this._keys.set(normalizedKey, accounted);
      return 'duplicate';
    }
    const accounted =
      keyByteLength(normalizedKey) + Math.max(0, Number(weight) || 0);
    while (
      this._keys.size >= this.maxEntries ||
      this.totalBytes + accounted > this.maxBytes
    ) {
      const oldestKey = this._keys.keys().next().value;
      if (oldestKey === undefined) {
        this.capReached = true;
        this.capReason = 'max_bytes';
        this.capNotifications += 1;
        return 'cap';
      }
      this.delete(oldestKey);
      this.capReached = true;
      this.capReason = 'evicted';
    }
    this._keys.set(normalizedKey, accounted);
    this.totalBytes += accounted;
    return 'new';
  }
}

export function createSharedAuditState(options) {
  return new SharedPermissionAuditState(options);
}
