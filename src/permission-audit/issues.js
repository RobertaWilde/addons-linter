/** Issue construction and bounded deduplication for audit findings. */

export function createIssue(code, severity, message, extra = {}) {
  const issue = { code, severity, message };
  if (extra.path !== undefined) {
    issue.path = extra.path;
  }
  if (extra.evidence !== undefined) {
    issue.evidence = extra.evidence;
  }
  if (extra.permission !== undefined) {
    issue.permission = extra.permission;
  }
  if (extra.file !== undefined) {
    issue.file = extra.file;
  }
  if (extra.count !== undefined) {
    issue.count = extra.count;
  }
  return issue;
}

/**
 * Push an issue while bounding the total number of structurally identical
 * findings (hostile manifests can otherwise emit one issue per bad entry).
 */
export function pushBoundedIssue(
  issues,
  issue,
  { maxPerCode = 25, maxTotal = 500 } = {}
) {
  const sameCode = issues.filter(
    (existing) => existing.code === issue.code
  ).length;
  if (sameCode >= maxPerCode || issues.length >= maxTotal) {
    return false;
  }
  issues.push(issue);
  return true;
}

/** Stable serialization used to deduplicate issue arrays. */
export function issueFingerprint(issue) {
  return `${issue.code}|${issue.path || ''}|${issue.permission || ''}|${issue.message}`;
}
