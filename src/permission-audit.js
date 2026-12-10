/**
 * Stable root entry for the permission audit component.
 *
 * The implementation lives in `./permission-audit/`; this barrel is the
 * path the review pipeline and external verifiers should import:
 *
 *   import { auditExtensionPermissions, PermissionAuditor } from 'permission-audit';
 *   const report = auditExtensionPermissions(manifest, { files });
 */

import AuditorDefault from './permission-audit/index';

export * from './permission-audit/index';

export default AuditorDefault;
