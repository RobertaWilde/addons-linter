/**
 * Convenience entry focused on the reusable auditor class.
 *
 *   import PermissionAuditor, { auditPermissions } from 'permission-auditor';
 *   const auditor = new PermissionAuditor({ strict: true });
 *   const report = auditor.audit(manifest, { files });
 */

import { PermissionAuditor } from './permission-audit/index';

export {
  PermissionAuditor,
  auditExtensionPermissions,
  auditPermissions,
  auditExtensionPermissions as audit,
  BoundedAuditState,
  SharedPermissionAuditState,
  createAuditState,
  createSharedAuditState,
  CLASSIFICATION,
  DECISION,
  ISSUE,
  DEFAULT_LIMITS,
} from './permission-audit/index';

export default PermissionAuditor;
