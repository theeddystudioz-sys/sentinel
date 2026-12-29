"""Shared exception types (kept in a dependency-free module to avoid import cycles)."""


class ScopeError(PermissionError):
    """Raised when a requested target or action is outside the authorized scope."""
