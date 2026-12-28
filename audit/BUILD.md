# Build, run, and test

No real secrets are required.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r api/requirements.txt
pytest -q
cd web && npm ci && npx vitest run
```

Desktop: `python app.py`

Server: `./up.sh` then trust `data/tls/ca.crt`

Test accounts: create your own local vault. Do not use production passwords.

Extension: build `extension/` and load `extension/dist`.

iOS: `./scripts/build_ios.sh` or open `ios/HavelockVault.xcodeproj`.
