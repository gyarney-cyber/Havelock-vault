"""First-run server setup: data directory, TLS, backup key, and admin token."""

from __future__ import annotations

import json
import os
import secrets
import socket
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def desktop_config_dir() -> Path:
    from platformdirs import user_data_path

    return user_data_path("HAVELOCKVault", "HAVELOCK")


def server_data_marker() -> Path:
    return desktop_config_dir() / "server-data-dir"


def setup_token_marker() -> Path:
    return desktop_config_dir() / "setup-token"


def sync_email_marker() -> Path:
    return desktop_config_dir() / "sync-email"


def remember_sync_email(email: str) -> None:
    cleaned = email.strip().lower()
    if not cleaned:
        raise ValueError("Sync email cannot be empty.")
    marker = sync_email_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(cleaned + "\n", encoding="utf-8")
    marker.chmod(0o600)


def load_sync_email() -> str:
    marker = sync_email_marker()
    if not marker.is_file():
        return ""
    try:
        return marker.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return ""


def remember_server_data_dir(path: Path) -> Path:
    """Remember the folder that holds server-secrets.json for the desktop .app."""
    directory = path.resolve()
    if directory.name == "server-secrets.json":
        directory = directory.parent
    secrets_file = directory / "server-secrets.json"
    if not secrets_file.is_file():
        raise ValueError("server-secrets.json was not found in that folder.")
    marker = server_data_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(f"{directory}\n", encoding="utf-8")
    marker.chmod(0o600)
    os.environ["HAVELOCK_DATA_DIR"] = str(directory)
    return directory


def remember_setup_token(token: str) -> None:
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("The setup token cannot be empty.")
    marker = setup_token_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(cleaned + "\n", encoding="utf-8")
    marker.chmod(0o600)


def discover_server_data_dir() -> Path | None:
    """Find self-hosted server data for a packaged desktop build."""
    marker = server_data_marker()
    if marker.is_file():
        try:
            saved = Path(marker.read_text(encoding="utf-8").strip())
        except OSError:
            saved = None
        if saved and (saved / "server-secrets.json").is_file():
            os.environ.setdefault("HAVELOCK_DATA_DIR", str(saved))
            return saved

    candidates: list[Path] = []
    cwd = Path.cwd()
    candidates.extend(
        (
            cwd / "data",
            cwd / "python-password-manager" / "data",
            cwd.parent / "data",
        )
    )
    home = Path.home()
    candidates.append(
        home
        / "Documents"
        / "GENAI-ENGINEERING"
        / "python-development"
        / "python-password-manager"
        / "data"
    )
    module_root = Path(__file__).resolve().parent
    candidates.extend((module_root / "data", module_root / "api" / "data"))
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.expanduser().resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if (resolved / "server-secrets.json").is_file():
            remember_server_data_dir(resolved)
            return resolved
    return None


def data_dir() -> Path:
    configured = os.environ.get("HAVELOCK_DATA_DIR", "").strip()
    if configured:
        return Path(configured)
    if os.environ.get("HAVELOCK_IN_DOCKER") == "1":
        return Path("/app/api/data")
    if getattr(sys, "frozen", False):
        discovered = discover_server_data_dir()
        if discovered is not None:
            return discovered
    mounted = Path(__file__).resolve().parent.joinpath("api", "data")
    if mounted.exists():
        return mounted
    return Path(__file__).resolve().parent.joinpath("data")


def database_path() -> Path:
    configured = os.environ.get("HAVELOCK_DATABASE", "").strip()
    if configured:
        return Path(configured)
    return data_dir() / "havelock_sync.sqlite3"


def tls_dir() -> Path:
    return data_dir() / "tls"


def backup_dir() -> Path:
    return data_dir() / "backups"


def secrets_path() -> Path:
    return data_dir() / "server-secrets.json"


def public_url() -> str:
    configured = os.environ.get("HAVELOCK_PUBLIC_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    if tls_enabled():
        return "https://127.0.0.1:8443"
    return "http://127.0.0.1:8000"


def tls_enabled() -> bool:
    flag = os.environ.get("HAVELOCK_TLS", "").strip().lower()
    if flag in {"0", "false", "off", "no"}:
        return False
    if flag in {"1", "true", "on", "yes"}:
        return True
    return (tls_dir() / "server.crt").exists() and (tls_dir() / "server.key").exists()


def _write_secret_file(path: Path, payload: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    path.chmod(0o600)


def load_or_create_secrets() -> dict[str, str]:
    path = secrets_path()
    if path.exists():
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("backupKey") and payload.get("adminToken"):
            if not payload.get("setupToken"):
                payload["setupToken"] = secrets.token_urlsafe(24)
                _write_secret_file(path, payload)
            return payload
    payload = {
        "backupKey": secrets.token_urlsafe(32),
        "adminToken": secrets.token_urlsafe(24),
        "setupToken": secrets.token_urlsafe(24),
        "createdAt": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    _write_secret_file(path, payload)
    return payload


def _san_names() -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ip_address("127.0.0.1")),
    ]
    hostname = socket.gethostname().strip()
    if hostname and hostname not in {"localhost"}:
        names.append(x509.DNSName(hostname))
    extra = os.environ.get("HAVELOCK_TLS_HOSTS", "")
    for item in extra.split(","):
        host = item.strip()
        if not host:
            continue
        try:
            names.append(x509.IPAddress(ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    return names


def ensure_tls_certificates() -> dict[str, Path]:
    directory = tls_dir()
    directory.mkdir(parents=True, exist_ok=True)
    ca_key_path = directory / "ca.key"
    ca_cert_path = directory / "ca.crt"
    server_key_path = directory / "server.key"
    server_cert_path = directory / "server.crt"
    if all(
        path.exists()
        for path in (ca_key_path, ca_cert_path, server_key_path, server_cert_path)
    ):
        return {
            "caCert": ca_cert_path,
            "serverCert": server_cert_path,
            "serverKey": server_key_path,
        }

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Havelock Vault Local CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Havelock Vault")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(_san_names()), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_key_path.write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    server_key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    for path in (ca_key_path, server_key_path):
        path.chmod(0o600)
    return {
        "caCert": ca_cert_path,
        "serverCert": server_cert_path,
        "serverKey": server_key_path,
    }


def prepare_server() -> dict[str, str]:
    data_dir().mkdir(parents=True, exist_ok=True)
    backup_dir().mkdir(parents=True, exist_ok=True)
    secrets_payload = load_or_create_secrets()
    tls_paths = ensure_tls_certificates()
    os.environ.setdefault("HAVELOCK_DATABASE", str(database_path()))
    os.environ.setdefault("HAVELOCK_TLS", "true")
    return {
        "dataDir": str(data_dir()),
        "database": str(database_path()),
        "publicUrl": public_url()
        if public_url().startswith("https://")
        else "https://127.0.0.1:8443",
        "caCert": str(tls_paths["caCert"]),
        "backupKey": secrets_payload["backupKey"],
        "adminToken": secrets_payload["adminToken"],
    }
