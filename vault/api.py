"""API HTTP do cofre (FastAPI).

Fluxo:
    POST /setup              cria o cofre com a senha do administrador
    POST /session            troca a senha por um token de sessão (10 min)
    POST /files              envia um arquivo (cifrado na hora)
    GET  /files              lista os arquivos
    GET  /files/{id}         baixa e decifra um arquivo
    POST /shred              destrói o cofre de propósito
    GET  /audit/verify       confere a integridade da trilha de auditoria

A KEK só existe na memória, ligada ao token, e expira junto com a sessão.
"""
from __future__ import annotations

import os
import secrets
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from .store import BadPassword, Vault, VaultError, VaultLocked

SESSION_TTL = 600
MAX_UPLOAD = 25 * 1024 * 1024


class Password(BaseModel):
    password: str


class Sessions:
    def __init__(self, ttl: int = SESSION_TTL):
        self.ttl = ttl
        self._data: dict[str, tuple[bytes, float]] = {}
        self._lock = threading.Lock()

    def create(self, kek: bytes) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._data[token] = (kek, time.time() + self.ttl)
        return token

    def get(self, token: str) -> bytes | None:
        with self._lock:
            item = self._data.get(token)
            if not item or item[1] < time.time():
                self._data.pop(token, None)
                return None
            return item[0]

    def clear(self):
        with self._lock:
            self._data.clear()


def create_app(root: Path | str | None = None) -> FastAPI:
    vault = Vault(root or os.getenv("VAULT_DIR", "./vault-data"))
    sessions = Sessions()
    app = FastAPI(title="Secure Vault API", version="0.1.0")

    @app.middleware("http")
    async def security_headers(request, call_next):
        resp = await call_next(request)
        resp.headers.update({"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                             "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"})
        return resp

    def kek_from(authorization: str = Header(default="")) -> bytes:
        token = authorization.removeprefix("Bearer ").strip()
        kek = sessions.get(token) if token else None
        if kek is None:
            raise HTTPException(401, "sessão inválida ou expirada")
        return kek

    @app.get("/health")
    def health():
        return {"ok": True, **vault.status()}

    @app.post("/setup", status_code=201)
    def setup(body: Password):
        try:
            vault.setup(body.password)
        except VaultError as e:
            raise HTTPException(400, str(e))
        return {"ok": True}

    @app.post("/session")
    def login(body: Password):
        try:
            kek = vault.unlock(body.password)
        except BadPassword as e:
            raise HTTPException(401, {"error": "senha incorreta", "remaining": e.remaining})
        except VaultLocked as e:
            sessions.clear()
            raise HTTPException(423, str(e))
        except VaultError as e:
            raise HTTPException(400, str(e))
        return {"token": sessions.create(kek), "expires_in": sessions.ttl}

    @app.post("/files", status_code=201)
    async def upload(file: UploadFile = File(...), kek: bytes = Depends(kek_from)):
        data = await file.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, "arquivo grande demais")
        try:
            info = vault.put(kek, os.path.basename(file.filename or "arquivo"), data)
        except VaultLocked as e:
            raise HTTPException(423, str(e))
        return info.__dict__

    @app.get("/files")
    def list_files(kek: bytes = Depends(kek_from)):
        try:
            return [f.__dict__ for f in vault.list(kek)]
        except VaultLocked as e:
            raise HTTPException(423, str(e))

    @app.get("/files/{fid}")
    def download(fid: str, kek: bytes = Depends(kek_from)):
        try:
            info, data = vault.get(kek, fid)
        except VaultLocked as e:
            raise HTTPException(423, str(e))
        except VaultError as e:
            raise HTTPException(404, str(e))
        safe = info.name.replace('"', "")
        return Response(data, media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{safe}"'})

    @app.post("/shred")
    def shred(kek: bytes = Depends(kek_from)):
        vault.shred(reason="solicitado pelo administrador")
        sessions.clear()
        return {"ok": True, "message": "chaves destruídas; o conteúdo é irrecuperável"}

    @app.get("/audit/verify")
    def audit_verify():
        return vault.audit.verify()

    return app


app = create_app()
