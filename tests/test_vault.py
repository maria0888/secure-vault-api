import json

import pytest
from fastapi.testclient import TestClient

from vault import crypto
from vault.api import create_app
from vault.store import BadPassword, Vault, VaultLocked

PASSWORD = "correct horse battery staple"


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "v")
    v.setup(PASSWORD)
    return v


def test_seal_roundtrip_and_tamper_detection():
    key = crypto.new_key()
    blob = crypto.seal(key, b"segredo", b"ctx")
    assert crypto.open_sealed(key, blob, b"ctx") == b"segredo"
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(crypto.DecryptionError):
        crypto.open_sealed(key, tampered, b"ctx")
    with pytest.raises(crypto.DecryptionError):
        crypto.open_sealed(key, blob, b"outro-contexto")      # AAD amarra o dado ao contexto


def test_files_are_encrypted_at_rest(vault):
    kek = vault.unlock(PASSWORD)
    info = vault.put(kek, "relatorio.pdf", b"CPF 000.000.000-00")
    raw = (vault.root / "blobs" / f"{info.id}.bin").read_bytes()
    assert b"CPF" not in raw
    assert b"relatorio" not in (vault.root / "index.json").read_bytes()   # nem o nome vaza
    assert vault.get(kek, info.id)[1] == b"CPF 000.000.000-00"


def test_wrong_password_counts_down_then_shreds(vault):
    kek = vault.unlock(PASSWORD)
    info = vault.put(kek, "a.txt", b"dados sensiveis")
    for remaining in (2, 1):
        with pytest.raises(BadPassword) as e:
            vault.unlock("senha errada")
        assert e.value.remaining == remaining
    with pytest.raises(VaultLocked):
        vault.unlock("senha errada")
    assert not list((vault.root / "keys").glob("*.key"))
    assert (vault.root / "blobs" / f"{info.id}.bin").exists()          # o blob fica, mas sem chave
    with pytest.raises(VaultLocked):
        vault.unlock(PASSWORD)                                          # nem a senha certa abre mais


def test_success_resets_failed_counter(vault):
    with pytest.raises(BadPassword):
        vault.unlock("x" * 12)
    vault.unlock(PASSWORD)
    assert vault.status()["failed_attempts"] == 0


def test_audit_chain_detects_tampering(vault):
    vault.unlock(PASSWORD)
    assert vault.audit.verify()["ok"]
    lines = vault.audit.path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["event"] = "editado"
    lines[0] = json.dumps(entry)
    vault.audit.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert vault.audit.verify() == {"ok": False, "broken_at": 0, "event": "editado"}


def test_short_password_rejected(tmp_path):
    with pytest.raises(Exception):
        Vault(tmp_path / "x").setup("curta")


def test_api_flow(tmp_path):
    client = TestClient(create_app(tmp_path / "api"))
    assert client.post("/setup", json={"password": PASSWORD}).status_code == 201
    assert client.get("/files").status_code == 401
    token = client.post("/session", json={"password": PASSWORD}).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    fid = client.post("/files", headers=h, files={"file": ("nota.txt", b"ola")}).json()["id"]
    assert client.get(f"/files/{fid}", headers=h).content == b"ola"
    assert client.get("/files", headers=h).json()[0]["name"] == "nota.txt"
    for _ in range(2):
        assert client.post("/session", json={"password": "errada-errada"}).status_code == 401
    assert client.post("/session", json={"password": "errada-errada"}).status_code == 423
    assert client.get("/files", headers=h).status_code == 401          # sessões derrubadas
    assert client.get("/audit/verify").json()["ok"]
