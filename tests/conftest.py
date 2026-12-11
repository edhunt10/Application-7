#Test set-up creates THROWAWAY secrets for CI. Real secrets are never used in the pipeline.
import hashlib, json, os, secrets, sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

SECRETS_DIR = Path(os.environ.get("CI_SECRETS_DIR", "/run/secrets"))
TOKENS = {u: f"v7_{u}_{secrets.token_urlsafe(32)}" for u in ("admin", "user1", "user2")}
ROLES = {"admin": "admin", "user1": "writer", "user2": "reader"}

SECRETS_DIR.mkdir(parents=True, exist_ok=True)
(SECRETS_DIR / "vault_master_key").write_text(Fernet.generate_key().decode())
(SECRETS_DIR / "flask_session_key").write_text(secrets.token_hex(32))
(SECRETS_DIR / "vault_seed.json").write_text(json.dumps({"db_password": "ci-test-value"}))
(SECRETS_DIR / "vault_tokens.json").write_text(json.dumps(
    {u: {"sha256": hashlib.sha256(t.encode()).hexdigest(), "role": ROLES[u]} for u, t in TOKENS.items()}))
os.environ.setdefault("LOG_FILE", "/tmp/ci_audit.log")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import flask_app  # noqa: E402  (imported after the secrets exist)


@pytest.fixture
def client():
    return flask_app.app.test_client()


@pytest.fixture
def auth():
    """auth("user2") -> Authorization header for that user's throwaway token."""
    return lambda user: {"Authorization": f"Bearer {TOKENS[user]}"}
