"""Start the sync API with TLS by default."""

from __future__ import annotations

import os

import uvicorn

from server_setup import ensure_tls_certificates, prepare_server, tls_enabled


def main() -> None:
    status = prepare_server()
    host = os.environ.get("HAVELOCK_HOST", "0.0.0.0")
    if tls_enabled():
        certs = ensure_tls_certificates()
        port = int(os.environ.get("HAVELOCK_PORT", "8443"))
        print(f"Havelock Vault API listening on https://{host}:{port}")
        print(f"Trust this CA on clients: {certs['caCert']}")
        print(f"Admin page: {status['publicUrl']}/admin")
        uvicorn.run(
            "main:app",
            host=host,
            port=port,
            ssl_certfile=str(certs["serverCert"]),
            ssl_keyfile=str(certs["serverKey"]),
        )
        return
    port = int(os.environ.get("HAVELOCK_PORT", "8000"))
    print(f"Havelock Vault API listening on http://{host}:{port}")
    uvicorn.run("main:app", host=host, port=port)


if __name__ == "__main__":
    main()
