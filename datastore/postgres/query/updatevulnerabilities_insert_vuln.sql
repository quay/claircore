-- Preserve input order when assigning IDs: update-operation diffs expose that ordering.
INSERT INTO vuln (
  hash_kind, hash, name, updater, description, issued, links, severity, normalized_severity,
  package_name, package_version, package_module, package_arch, package_kind,
  dist_id, dist_name, dist_version, dist_version_code_name, dist_version_id, dist_arch,
  dist_cpe, dist_pretty_name, repo_name, repo_key, repo_uri, fixed_in_version,
  arch_operation, version_kind, vulnerable_range, not_vulnerable
)
SELECT
  hash_kind, hash, name, updater, description, issued, links, severity, normalized_severity,
  package_name, package_version, package_module, package_arch, package_kind,
  dist_id, dist_name, dist_version, dist_version_code_name, dist_version_id, dist_arch,
  dist_cpe, dist_pretty_name, repo_name, repo_key, repo_uri, fixed_in_version,
  arch_operation, version_kind,
  COALESCE(vulnerable_range, VersionRange ('{}', '{}', '()')),
  not_vulnerable
FROM _claircore_vuln_stage
ORDER BY ordinal
ON CONFLICT (hash_kind, hash) DO NOTHING;
