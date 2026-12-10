/**
 * Permission-audit-only subpath: the primary function plus the auditor class.
 */

import AuditorDefault from '../permission-audit/index';

export {
  auditExtensionPermissions,
  auditPermissions,
  PermissionAuditor,
  BoundedAuditState,
  SharedPermissionAuditState,
  createAuditState,
  createSharedAuditState,
  CLASSIFICATION,
  CLASSIFICATION_LABELS,
  DECISION,
  ISSUE,
  DEFAULT_LIMITS,
} from '../permission-audit/index';

export { auditExtensionPermissions as audit } from '../permission-audit/index';

export default AuditorDefault;
