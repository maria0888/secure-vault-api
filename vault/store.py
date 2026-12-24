"""Cofre em disco: controle de acesso, bloqueio por tentativas e crypto-shredding.

Layout do diretório:
    meta.json          parâmetros do scrypt, verificador da senha, contador de falhas, estado
    keys/<id>.key      DEK do arquivo, embrulhada pela KEK (AES-256-GCM)
    blobs/<id>.bin     conteúdo do arquivo, cifrado pela DEK (AES-256-GCM)
    index.json         nomes dos arquivos, cifrados pela KEK
    audit.log          trilha encadeada por hash

Crypto-shredding: ao atingir o limite de senhas erradas, as DEKs são sobrescritas
com bytes aleatórios e apagadas. Os blobs continuam no disco, mas viram ruído
irrecuperável, mesmo para quem tiver a senha correta.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path

from . import crypto
from .audit import AuditLog

MAX_ATTEMPTS = 3


class VaultError(Exception):
    pass


class VaultLocked(VaultError):
    """Cofre destruído por excesso de tentativas."""


class BadPassword(VaultError):
    def __init__(self, remaining: int):
        super().__init__(f"senha incorreta ({remaining} tentativa(s) restante(s))")
        self.remaining = remaining


@dataclass
class FileInfo:
    id: str
    name: str
    size: int


def _atomic_write(path: Path, data: bytes):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class Vault:
    def __init__(self, root: Path | str, max_attempts: int = MAX_ATTEMPTS):
        self.root = Path(root)
        self.max_attempts = max_attempts
        self.audit = AuditLog(self.root / "audit.log")
        self._lock = threading.RLock()

    # ---------- estado ----------
    @property
    def _meta_path(self) -> Path:
        return self.root / "meta.json"

    def _meta(self) -> dict:
        if not self._meta_path.exists():
            raise VaultError("cofre não inicializado")
        return json.loads(self._meta_path.read_text(encoding="utf-8"))

    def _save_meta(self, meta: dict):
        _atomic_write(self._meta_path, json.dumps(meta, indent=2).encode("utf-8"))

    def initialized(self) -> bool:
        return self._meta_path.exists()

    def status(self) -> dict:
        if not self.initialized():
            return {"initialized": False}
        m = self._meta()
        return {"initialized": True, "locked": m["locked"], "failed_attempts": m["failed"],
                "max_attempts": self.max_attempts}

    # ---------- configuração ----------
    def setup(self, password: str):
        with self._lock:
            if self.initialized():
                raise VaultError("cofre já inicializado")
            if len(password) < 12:
                raise VaultError("use uma senha com pelo menos 12 caracteres")
            (self.root / "keys").mkdir(parents=True, exist_ok=True)
            (self.root / "blobs").mkdir(parents=True, exist_ok=True)
            params = crypto.KdfParams.new()
            kek = crypto.derive_kek(password, params)
            self._save_meta({"version": 1, "kdf": params.to_dict(), "check": crypto.key_check(kek).hex(),
                             "failed": 0, "locked": False})
            self._save_index(kek, {})
            self.audit.record("setup")

    # ---------- autenticação ----------
    def unlock(self, password: str) -> bytes:
        """Confere a senha e devolve a KEK. Errar `max_attempts` vezes destrói as chaves."""
        with self._lock:
            meta = self._meta()
            if meta["locked"]:
                raise VaultLocked("cofre bloqueado: as chaves foram destruídas")
            kek = crypto.derive_kek(password, crypto.KdfParams.from_dict(meta["kdf"]))
            if crypto.same(crypto.key_check(kek), bytes.fromhex(meta["check"])):
                if meta["failed"]:
                    meta["failed"] = 0
                    self._save_meta(meta)
                self.audit.record("unlock_ok")
                return kek
            meta["failed"] += 1
            remaining = self.max_attempts - meta["failed"]
            self._save_meta(meta)
            self.audit.record("unlock_failed", attempt=meta["failed"])
            if remaining <= 0:
                self.shred(reason="limite de tentativas atingido")
                raise VaultLocked("limite de tentativas atingido: chaves destruídas")
            raise BadPassword(remaining)

    # ---------- arquivos ----------
    def _index_path(self) -> Path:
        return self.root / "index.json"

    def _save_index(self, kek: bytes, index: dict):
        blob = crypto.seal(kek, json.dumps(index).encode("utf-8"), b"index")
        _atomic_write(self._index_path(), blob)

    def _load_index(self, kek: bytes) -> dict:
        return json.loads(crypto.open_sealed(kek, self._index_path().read_bytes(), b"index"))

    def put(self, kek: bytes, name: str, data: bytes) -> FileInfo:
        with self._lock:
            self._ensure_open()
            fid = secrets.token_hex(12)
            dek = crypto.new_key()
            aad = f"file:{fid}".encode()
            _atomic_write(self.root / "blobs" / f"{fid}.bin", crypto.seal(dek, data, aad))
            _atomic_write(self.root / "keys" / f"{fid}.key", crypto.seal(kek, dek, aad))
            index = self._load_index(kek)
            index[fid] = {"name": name, "size": len(data)}
            self._save_index(kek, index)
            self.audit.record("file_added", id=fid, size=len(data))
            return FileInfo(fid, name, len(data))

    def list(self, kek: bytes) -> list[FileInfo]:
        self._ensure_open()
        return [FileInfo(fid, v["name"], v["size"]) for fid, v in self._load_index(kek).items()]

    def get(self, kek: bytes, fid: str) -> tuple[FileInfo, bytes]:
        with self._lock:
            self._ensure_open()
            if not fid.isalnum():
                raise VaultError("id inválido")
            index = self._load_index(kek)
            if fid not in index:
                raise VaultError("arquivo não encontrado")
            aad = f"file:{fid}".encode()
            dek = crypto.open_sealed(kek, (self.root / "keys" / f"{fid}.key").read_bytes(), aad)
            data = crypto.open_sealed(dek, (self.root / "blobs" / f"{fid}.bin").read_bytes(), aad)
            self.audit.record("file_read", id=fid)
            return FileInfo(fid, index[fid]["name"], index[fid]["size"]), data

    def _ensure_open(self):
        if self._meta()["locked"]:
            raise VaultLocked("cofre bloqueado")

    # ---------- destruição ----------
    def shred(self, reason: str = "manual"):
        """Crypto-shredding: destrói todas as DEKs e o índice. Irreversível."""
        with self._lock:
            destroyed = 0
            for key_file in (self.root / "keys").glob("*.key"):
                size = key_file.stat().st_size
                with open(key_file, "r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
                key_file.unlink()
                destroyed += 1
            if self._index_path().exists():
                self._index_path().unlink()
            meta = self._meta()
            meta["locked"] = True
            meta["check"] = secrets.token_hex(32)     # nenhuma senha volta a abrir
            self._save_meta(meta)
            self.audit.record("shredded", reason=reason, keys_destroyed=destroyed)
