"""Merge vault items without silently dropping a password."""

from __future__ import annotations

from typing import Any
from uuid import uuid4


class SyncRollbackError(Exception):
    """Raised when a remote envelope is older than the last trusted revision."""


def merge_vaults(local: dict[str, Any], remote: dict[str, Any]) -> dict[str, Any]:
    tombstones = _merge_tombstones(
        list(local.get("tombstones") or []),
        list(remote.get("tombstones") or []),
    )
    deleted = {str(stone.get("id") or "") for stone in tombstones}
    accounts = _merge_accounts(
        list(remote.get("accounts") or []),
        list(local.get("accounts") or []),
        deleted,
    )
    merged = dict(remote)
    merged.update(local)
    merged["accounts"] = accounts
    merged["tombstones"] = tombstones
    merged["totpSecret"] = ""
    merged["unlockCredentialId"] = ""
    return merged


def reject_rollback(remote_revision: int, last_seen: int) -> None:
    if last_seen and remote_revision < last_seen:
        raise SyncRollbackError(
            "The server sent an older vault revision. Sync stopped."
        )


def _merge_tombstones(
    left: list[dict[str, Any]], right: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    chosen: dict[str, dict[str, Any]] = {}
    for stone in [*left, *right]:
        item_id = str(stone.get("id") or "")
        if item_id:
            chosen[item_id] = {
                "id": item_id,
                "deleted": True,
                "revision": stone.get("revision") or 0,
            }
    return list(chosen.values())


def _merge_accounts(
    left: list[dict[str, Any]],
    right: list[dict[str, Any]],
    deleted: set[str],
) -> list[dict[str, Any]]:
    chosen: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for account in [*left, *right]:
        item_id = str(account.get("id") or "")
        if not item_id or item_id in deleted:
            continue
        current = chosen.get(item_id)
        if current is None:
            order.append(item_id)
            chosen[item_id] = account
            continue
        if _same_secret(current, account):
            if _stamp(account.get("updatedAt")) >= _stamp(current.get("updatedAt")):
                chosen[item_id] = account
            continue
        conflict = dict(account)
        conflict["id"] = uuid4().hex
        conflict["service"] = f"{account.get('service') or 'Login'} (conflict)"
        order.append(conflict["id"])
        chosen[conflict["id"]] = conflict
    return [chosen[item_id] for item_id in order]


def _same_secret(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return (
        str(left.get("password") or "") == str(right.get("password") or "")
        and str(left.get("username") or "") == str(right.get("username") or "")
        and str(left.get("service") or "") == str(right.get("service") or "")
    )


def _stamp(value: Any) -> str:
    return str(value or "")
