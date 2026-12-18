// Default JOONS Gateway Cedar policy example.
// Read-only tools are permitted for authenticated clients.
permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  resource.profile == "read-only"
};

// Administrative clients may inspect gateway clients and audit logs.
permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  principal.role == "admin" &&
  resource.profile == "admin-read"
};

// High-risk tools require explicit passkey approval (enforced by the approval engine).
permit(
  principal,
  action == Action::"invoke",
  resource
) when {
  principal.role == "admin" &&
  resource.profile == "approval-required"
};
