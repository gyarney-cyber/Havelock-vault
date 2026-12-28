"""Plan feature gates. Ciphertext is never inspected here."""

from __future__ import annotations

import os

try:
    from billing import canonical_plan
except ImportError:  # imported as api.features from the repository root
    from api.billing import canonical_plan

COMMUNITY = {"vault", "totp_unlock"}
PERSONAL = COMMUNITY | {"totp_items", "attachments", "emergency_access", "health", "aliases", "cloud_sync"}
FAMILIES = PERSONAL | {"shared_collections", "family_admin"}
TEAMS = FAMILIES | {"rbac", "audit_log", "developer_api"}
ENTERPRISE = TEAMS | {"sso", "scim", "password_policy", "enterprise_license"}

FEATURES_BY_PLAN = {
    "community": COMMUNITY,
    "personal": PERSONAL,
    "families": FAMILIES,
    "teams": TEAMS,
    "enterprise": ENTERPRISE,
}


def deployment_mode() -> str:
    """Return self_hosted or cloud from the process environment."""
    if os.environ.get("SELF_HOSTED", "").strip().lower() in {"1", "true", "yes"}:
        return "self_hosted"
    mode = os.environ.get("DEPLOYMENT_MODE", "cloud").strip().lower()
    return "self_hosted" if mode == "self_hosted" else "cloud"


def features_for(plan: str | None) -> set[str]:
    """Return the feature set for a plan code, including legacy names."""
    if deployment_mode() == "self_hosted":
        return set(ENTERPRISE)
    code = canonical_plan(plan)
    return set(FEATURES_BY_PLAN.get(code, COMMUNITY))


def allows(plan: str | None, feature: str) -> bool:
    """Return whether the plan includes a named feature."""
    return feature in features_for(plan)
