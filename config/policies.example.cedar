// Default JOONS Gateway Cedar policy (Uniform-Admin Model).
// All owner-approved AI clients receive the "admin" role with equal access
// to read-only, admin-read, and approval-required tools.
// High-risk ("approval-required") tools still require single-use owner password approval.
// Unapproved, non-admin, or revoked clients are denied by default.
permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  principal.role == "admin" &&
  (
    resource.profile == "read-only" ||
    resource.profile == "admin-read" ||
    resource.profile == "approval-required"
  )
};