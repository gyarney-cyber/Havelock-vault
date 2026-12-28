"""Push and pull the encrypted vault shared with the browser."""

from __future__ import annotations

import json
import os
import secrets
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from device_crypto import sign_request
from device_store import load_or_create_device
from hv1 import Hv1Error, bump_revision, create_envelope, is_hv1, open_with_password
from migrate_vault import MigrationError, migrate_to_hv1
from recovery_key import generate_recovery_codes
from sync_envelope import SyncCryptoError, desktop_to_shared, shared_to_desktop
from tls_client import open_url
from vault_merge import SyncRollbackError, merge_vaults, reject_rollback
from vault_store import VaultStore


class VaultSyncError(Exception):
    """Raised when the shared vault cannot be reached or saved."""


def browser_session(store: VaultStore, master_password: str) -> dict:
    """Seal the open Mac vault for the browser on this computer."""
    import base64

    email = store.data.billing_email.strip().lower() or "this-mac@havelock.local"
    local_shared = desktop_to_shared(store.data)
    remote = None
    try:
        remote, _offline = _pull(email)
    except VaultSyncError:
        remote = None

    envelope = None
    vault_key = None
    if remote is not None:
        try:
            if is_hv1(remote):
                remote_shared, vault_key = open_with_password(remote, master_password)
            else:
                remote, _codes, _conflicts = migrate_to_hv1(
                    master_password, email, shared_envelope=remote
                )
                remote_shared, vault_key = open_with_password(remote, master_password)
        except (Hv1Error, MigrationError):
            remote_shared, vault_key = {}, None
        if vault_key is not None:
            merged = dict(remote_shared)
            merged = merge_vaults(local_shared, remote_shared)
            envelope = bump_revision(remote, vault_key, merged)
            try:
                _push(email, envelope)
            except VaultSyncError:
                pass
            store.data = shared_to_desktop(merged, store.data)

    if envelope is None or vault_key is None:
        envelope, vault_key = create_envelope(
            local_shared, master_password, generate_recovery_codes(), email
        )
        try:
            _push(email, envelope)
        except VaultSyncError:
            pass

    if not store.data.billing_email:
        store.data.billing_email = email
    try:
        store.save()
    except OSError:
        pass
    return {
        "userId": email,
        "vaultKey": base64.b64encode(vault_key).decode("ascii"),
        "envelope": envelope,
    }


def _sync_state_path():
    from device_store import device_key_path

    return device_key_path().with_name("sync-state.json")


def _last_seen_revision(email: str) -> int:
    path = _sync_state_path()
    if not path.exists():
        return 0
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    return int((payload.get(email) or {}).get("revision") or 0)


def _remember_revision(email: str, revision: int) -> None:
    path = _sync_state_path()
    payload = {}
    if path.exists():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
    payload[email] = {"revision": revision}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    path.chmod(0o600)


def api_base_url() -> str:
    """Return the sync API on this computer."""
    configured = os.environ.get("HAVELOCK_API_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    try:
        from server_setup import public_url, tls_enabled

        if tls_enabled():
            return public_url()
    except (OSError, ImportError, ValueError):
        return "http://127.0.0.1:8000"
    return "http://127.0.0.1:8000"


def sync_desktop_vault(store: VaultStore, email: str, master_password: str) -> str:
    """Merge the Mac vault with the shared envelope and write both copies."""
    if not master_password:
        raise VaultSyncError("Unlock the vault before syncing.")
    user_id = email.strip().lower()
    if not user_id:
        raise VaultSyncError("Enter the email this vault uses in the browser.")

    remote, offline = _pull(user_id)
    local_shared = desktop_to_shared(store.data)
    if remote is None:
        envelope, _uvk = create_envelope(
            local_shared,
            master_password,
            generate_recovery_codes(),
            user_id,
        )
        _push(user_id, envelope)
        store.data.billing_email = user_id
        store.save()
        _remember_revision(user_id, int(envelope.get("revision") or 1))
        note = " Used the offline vault copy." if offline else ""
        return f"Shared this vault with {user_id} in the hv1 format.{note}"

    try:
        reject_rollback(int(remote.get("revision") or 0), _last_seen_revision(user_id))
        if is_hv1(remote):
            remote_shared, vault_key = open_with_password(remote, master_password)
        else:
            migrated, _codes, _conflicts = migrate_to_hv1(
                master_password,
                user_id,
                shared_envelope=remote,
            )
            remote = migrated
            remote_shared, vault_key = open_with_password(remote, master_password)
    except (Hv1Error, MigrationError, SyncCryptoError, SyncRollbackError) as exc:
        raise VaultSyncError(str(exc)) from exc

    merged = merge_vaults(local_shared, remote_shared)
    if (
        merged.get("accounts") == list(remote_shared.get("accounts") or [])
        and merged.get("accounts") == list(local_shared.get("accounts") or [])
        and merged.get("tombstones") == list(remote_shared.get("tombstones") or [])
    ):
        store.data.billing_email = user_id
        store.save()
        _remember_revision(user_id, int(remote.get("revision") or 0))
        count = len(store.data.accounts)
        note = " Offline vault copy." if offline else ""
        return (
            f"This Mac already matches the shared vault ({count} login{'s' if count != 1 else ''})."
            f"{note}"
        )

    if not merged.get("totpSecret"):
        merged["totpSecret"] = local_shared.get("totpSecret") or ""
    envelope = bump_revision(remote, vault_key, merged)
    _push(user_id, envelope)
    store.data = shared_to_desktop(merged, store.data)
    store.data.billing_email = user_id
    store.save()
    _remember_revision(user_id, int(envelope.get("revision") or 0))
    count = len(store.data.accounts)
    conflicts = [
        account
        for account in store.data.accounts
        if account.service.endswith("(conflict)")
    ]
    offline_note = " Sync used the offline vault copy." if offline else ""
    if conflicts:
        return (
            f"Synced {count} login{'s' if count != 1 else ''}. "
            f"{len(conflicts)} conflict{'s' if len(conflicts) != 1 else ''} kept both passwords."
            f"{offline_note}"
        )
    return (
        f"Synced {count} login{'s' if count != 1 else ''} with the shared vault."
        f"{offline_note}"
    )


def _setup_token() -> str:
    configured = os.environ.get("HAVELOCK_SETUP_TOKEN", "").strip()
    if configured:
        return configured
    try:
        from server_setup import (
            discover_server_data_dir,
            load_or_create_secrets,
            secrets_path,
            setup_token_marker,
        )

        marker = setup_token_marker()
        if marker.is_file():
            saved = marker.read_text(encoding="utf-8").strip()
            if saved:
                return saved
        discover_server_data_dir()
        if secrets_path().exists():
            return str(load_or_create_secrets().get("setupToken") or "")
    except (OSError, ImportError, ValueError, json.JSONDecodeError):
        return ""
    return ""


def register_desktop_device(email: str) -> dict:
    """Trust this desktop with the sync server. Uses the setup token when needed."""
    return _device_for(email)


def _device_for(email: str) -> dict:
    device = load_or_create_device()
    if device.get("deviceId") and device.get("email") == email:
        return device
    setup_token = _setup_token()
    if not setup_token:
        raise VaultSyncError(
            "The first device needs the setup token from data/server-secrets.json."
        )
    payload = json.dumps(
        {
            "email": email,
            "deviceName": device.get("deviceName") or "Desktop",
            "platform": device.get("platform") or "desktop",
            "signPublicKey": device["signPublicKey"],
            "hpkePublicKey": device["hpkePublicKey"],
            "setupToken": setup_token,
        }
    ).encode("utf-8")
    request = Request(
        f"{api_base_url()}/devices/bootstrap",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with open_url(request, timeout=8) as response:
            created = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    device["deviceId"] = created["deviceId"]
    device["email"] = email
    from device_store import save_device

    save_device(device)
    return device


def _signed(
    method: str,
    path: str,
    email: str,
    body: bytes = b"",
    content_type: str | None = None,
    url_path: str | None = None,
) -> Request:
    device = _device_for(email)
    timestamp = str(time.time())
    nonce = secrets.token_hex(16)
    headers = {
        "X-Havelock-Device": device["deviceId"],
        "X-Havelock-Timestamp": timestamp,
        "X-Havelock-Nonce": nonce,
        "X-Havelock-Signature": sign_request(
            device["signPrivateKey"], method, path, timestamp, nonce, body
        ),
    }
    if content_type:
        headers["Content-Type"] = content_type
    return Request(
        f"{api_base_url()}{url_path or path}",
        data=body or None,
        method=method,
        headers=headers,
    )


def fetch_session_command(email: str) -> dict | None:
    """Read the latest lock or close shared by this account. None if unreachable."""
    path = f"/session/{email}"
    try:
        request = _signed("GET", path, email, url_path=f"/session/{quote(email)}")
    except VaultSyncError:
        return None
    try:
        with open_url(request, timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    if not isinstance(payload, dict):
        return None
    return payload


def publish_session_command(email: str, action: str) -> dict | None:
    """Tell every open HAVELOCK app for this account to lock or close."""
    payload = json.dumps({"action": action}).encode("utf-8")
    try:
        request = _signed(
            "POST",
            f"/session/{email}",
            email,
            payload,
            "application/json",
            url_path=f"/session/{quote(email)}",
        )
    except VaultSyncError:
        return None
    try:
        with open_url(request, timeout=3) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    if not isinstance(body, dict):
        return None
    return body


def _pull(email: str) -> tuple[dict | None, bool]:
    """Return (envelope, used_offline_cache)."""
    from vault_cache import load_envelope, save_envelope

    request = _signed(
        "GET",
        f"/vaults/{email}",
        email,
        url_path=f"/vaults/{quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            envelope = json.loads(response.read().decode("utf-8"))
            if isinstance(envelope, dict):
                save_envelope(email, envelope)
            return envelope, False
    except HTTPError as exc:
        if exc.code == 404:
            return None, False
        detail = _error_detail(exc)
        raise VaultSyncError(detail) from exc
    except URLError as exc:
        cached = load_envelope(email)
        if cached is not None:
            return cached, True
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc


def _push(email: str, envelope: dict) -> None:
    from vault_cache import save_envelope

    payload = json.dumps(envelope).encode("utf-8")
    request = _signed(
        "PUT",
        f"/vaults/{email}",
        email,
        payload,
        "application/json",
        url_path=f"/vaults/{quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            response.read()
        save_envelope(email, envelope)
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        save_envelope(email, envelope)
        raise VaultSyncError(
            "The sync service is offline. The merged vault was saved on this Mac for the next sync."
        ) from exc


def _error_detail(exc: HTTPError) -> str:
    try:
        body = json.loads(exc.read().decode("utf-8"))
        detail = body.get("detail")
        if isinstance(detail, str) and detail:
            return detail
    except (OSError, ValueError, json.JSONDecodeError):
        pass
    if exc.code == 402:
        return "Cloud sync is not turned on for this account yet."
    return "The sync service could not save the vault."


def start_pairing(email: str) -> dict:
    request = _signed(
        "POST",
        "/pair/start",
        email,
        b"{}",
        "application/json",
        url_path=f"/pair/start?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            ticket = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    ticket["api"] = api_base_url()
    return ticket


def pairing_status(ticket_id: str, secret: str) -> dict:
    request = Request(
        f"{api_base_url()}/pair/{quote(ticket_id)}?secret={quote(secret)}",
        method="GET",
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(payload, dict):
        raise VaultSyncError("The pairing status was not valid.")
    return payload


def approve_pairing(email: str, ticket: dict, phone_device_id: str) -> dict:
    from device_crypto import sign_approval

    device = _device_for(email)
    challenge = {
        "server": api_base_url(),
        "sessionId": ticket["ticketId"],
        "requestDevice": phone_device_id,
        "action": "pair",
        "expiresAt": ticket["expiresAt"],
        "nonce": ticket["ticketId"],
        "matchCode": ticket["matchCode"],
    }
    body = json.dumps(
        {
            "ticketId": ticket["ticketId"],
            "signature": sign_approval(device["signPrivateKey"], challenge),
            **challenge,
        }
    ).encode("utf-8")
    request = _signed(
        "POST",
        "/pair/approve",
        email,
        body,
        "application/json",
        url_path=f"/pair/approve?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(payload, dict):
        raise VaultSyncError("The pairing approval was not valid.")
    return payload


def lookup_share_keys(actor: str, email: str) -> dict:
    request = _signed(
        "GET",
        f"/share/directory/{email}",
        actor,
        url_path=f"/share/directory/{quote(email)}?actor={quote(actor)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(payload, dict):
        raise VaultSyncError("The share directory response was not valid.")
    return payload


def create_share(email: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = _signed(
        "POST",
        "/shares",
        email,
        body,
        "application/json",
        url_path=f"/shares?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            created = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(created, dict):
        raise VaultSyncError("The share could not be created.")
    return created


def add_share_member(email: str, share_id: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = _signed(
        "POST",
        f"/shares/{share_id}/members",
        email,
        body,
        "application/json",
        url_path=f"/shares/{quote(share_id)}/members?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            added = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(added, dict):
        raise VaultSyncError("The member could not be added.")
    return added


def put_share_item(email: str, share_id: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    request = _signed(
        "PUT",
        f"/shares/{share_id}/items",
        email,
        body,
        "application/json",
        url_path=f"/shares/{quote(share_id)}/items?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            saved = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(saved, dict):
        raise VaultSyncError("The shared item could not be saved.")
    return saved


def list_trusted_devices(email: str) -> list[dict]:
    request = _signed(
        "GET",
        "/devices",
        email,
        url_path=f"/devices?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    devices = payload.get("devices") if isinstance(payload, dict) else None
    if not isinstance(devices, list):
        raise VaultSyncError("The device list was not valid.")
    return devices


def revoke_trusted_device(email: str, device_id: str) -> dict:
    request = _signed(
        "POST",
        f"/devices/{device_id}/revoke",
        email,
        b"{}",
        "application/json",
        url_path=f"/devices/{quote(device_id)}/revoke?email={quote(email)}",
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(payload, dict):
        raise VaultSyncError("The revoke response was not valid.")
    return payload


def _json_request(
    method: str, path: str, email: str, url_path: str, body: bytes = b""
) -> dict:
    request = _signed(
        method,
        path,
        email,
        body,
        "application/json" if body else None,
        url_path=url_path,
    )
    try:
        with open_url(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise VaultSyncError(_error_detail(exc)) from exc
    except URLError as exc:
        raise VaultSyncError(
            "The sync service is not running on this computer."
        ) from exc
    if not isinstance(payload, dict):
        raise VaultSyncError("The sync service returned an unexpected response.")
    return payload


def list_shares(email: str) -> list[dict]:
    payload = _json_request("GET", "/shares", email, f"/shares?email={quote(email)}")
    shares = payload.get("shares")
    if not isinstance(shares, list):
        raise VaultSyncError("The share list was not valid.")
    return shares


def get_share(email: str, share_id: str) -> dict:
    return _json_request(
        "GET",
        f"/shares/{share_id}",
        email,
        f"/shares/{quote(share_id)}?email={quote(email)}",
    )


def remove_share_member(email: str, share_id: str, member_email: str) -> dict:
    path = f"/shares/{share_id}/members/{member_email}"
    return _json_request(
        "DELETE",
        path,
        email,
        f"/shares/{quote(share_id)}/members/{quote(member_email)}?email={quote(email)}",
    )


def rotate_share(email: str, share_id: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    return _json_request(
        "PUT",
        f"/shares/{share_id}/rotate",
        email,
        f"/shares/{quote(share_id)}/rotate?email={quote(email)}",
        body,
    )


def remember_share(
    share_id: str, collection_key: bytes, item_ids: list[str], name: str
) -> None:
    from device_crypto import b64encode
    from device_store import load_share_state, save_share_state

    state = load_share_state()
    state[share_id] = {
        "collectionKey": b64encode(collection_key),
        "itemIds": item_ids,
        "name": name,
    }
    save_share_state(state)


def rotate_owned_share(store: VaultStore, email: str, share_id: str) -> dict:
    """Replace collection and item keys after a member is removed."""
    from device_crypto import b64decode
    from device_store import load_or_create_device, load_share_state
    from share_crypto import (
        new_collection_key,
        new_item_key,
        open_item,
        seal_item,
        sign_write,
        unwrap_collection_key,
        unwrap_item_key,
        wrap_collection_key,
        wrap_item_key,
    )

    share = get_share(email, share_id)
    device = load_or_create_device()
    stored = load_share_state().get(share_id) or {}
    old_ck = None
    if stored.get("collectionKey"):
        old_ck = b64decode(stored["collectionKey"])
    elif share.get("wrappedKey"):
        old_ck = unwrap_collection_key(share["wrappedKey"], device["hpkePrivateKey"])
    new_ck = new_collection_key()
    keys = {
        member["email"]: wrap_collection_key(new_ck, member["hpkePublicKey"])
        for member in share.get("members") or []
    }
    items = []
    item_ids = []
    for item in share.get("items") or []:
        item_id = item["id"]
        item_ids.append(item_id)
        account = store.get(item_id)
        if account is not None:
            payload = {
                "service": account.service,
                "username": account.username,
                "password": account.password,
                "url": account.url,
            }
        elif old_ck is not None:
            old_ik = unwrap_item_key(json.loads(item["wrappedItemKey"]), old_ck)
            payload = open_item(
                old_ik,
                {"nonce": item["nonce"], "ciphertext": item["ciphertext"]},
                item_id,
                int(item["revision"]),
            )
        else:
            raise VaultSyncError(
                "This share cannot be rotated because the local item is missing."
            )
        revision = int(item["revision"]) + 1
        item_key = new_item_key()
        sealed = seal_item(item_key, payload, item_id, revision)
        items.append(
            {
                "id": item_id,
                "revision": revision,
                "ciphertext": sealed["ciphertext"],
                "nonce": sealed["nonce"],
                "wrappedItemKey": json.dumps(wrap_item_key(item_key, new_ck)),
                "signature": sign_write(
                    device["signPrivateKey"],
                    {
                        "shareId": share_id,
                        "itemId": item_id,
                        "revision": revision,
                        "ciphertext": sealed["ciphertext"],
                    },
                ),
            }
        )
    result = rotate_share(
        email,
        share_id,
        {
            "revision": int(share.get("revision") or 1) + 1,
            "keys": keys,
            "items": items,
        },
    )
    remember_share(share_id, new_ck, item_ids, str(share.get("name") or share_id))
    return result
