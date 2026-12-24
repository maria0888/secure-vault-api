"""Primitivas criptográficas do cofre.

Modelo: criptografia em envelope.
- Cada arquivo tem a própria chave de dados (DEK), aleatória, de 256 bits.
- O arquivo é cifrado com AES-256-GCM usando a DEK (confidencialidade + integridade).
- A DEK é "embrulhada" (cifrada) com a chave mestra (KEK), derivada da senha do administrador com scrypt.
- A senha nunca é guardada. Sem a KEK, nenhuma DEK abre; sem a DEK, o arquivo é ruído.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32          # AES-256
NONCE_BYTES = 12        # tamanho recomendado para GCM
SALT_BYTES = 16

# Parâmetros do scrypt (custo de memória ~32 MiB): caro para força bruta, rápido o bastante para um login
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


class DecryptionError(Exception):
    """Dado adulterado, chave errada ou contexto (AAD) diferente."""


@dataclass(frozen=True)
class KdfParams:
    salt: bytes
    n: int = SCRYPT_N
    r: int = SCRYPT_R
    p: int = SCRYPT_P

    def to_dict(self) -> dict:
        return {"salt": self.salt.hex(), "n": self.n, "r": self.r, "p": self.p}

    @classmethod
    def from_dict(cls, d: dict) -> "KdfParams":
        return cls(bytes.fromhex(d["salt"]), d["n"], d["r"], d["p"])

    @classmethod
    def new(cls) -> "KdfParams":
        return cls(os.urandom(SALT_BYTES))


def derive_kek(password: str, params: KdfParams) -> bytes:
    """Deriva a chave mestra (KEK) a partir da senha."""
    if not password:
        raise ValueError("senha vazia")
    return hashlib.scrypt(password.encode("utf-8"), salt=params.salt, n=params.n, r=params.r, p=params.p,
                          maxmem=128 * 1024 * 1024, dklen=KEY_BYTES)


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=KEY_BYTES * 8)


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Cifra com AES-256-GCM. Saída: nonce || ciphertext+tag."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_BYTES + 16:
        raise DecryptionError("blob curto demais")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)
    except Exception as exc:  # InvalidTag
        raise DecryptionError("falha na verificação de integridade") from exc


def key_check(kek: bytes) -> bytes:
    """Valor público que permite conferir a senha sem guardá-la (HMAC de um rótulo fixo)."""
    return hmac.new(kek, b"secure-vault/key-check/v1", hashlib.sha256).digest()


def same(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)
