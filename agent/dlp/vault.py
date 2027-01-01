"""Reversible, session-scoped token vault backed by Redis (ADR-002).

Detected values are replaced with ``{{ENTITY:TYPE_INDEX}}`` markers. The
plaintext never appears in Redis:

* ``vault:<tenant>:<session-digest>`` holds
  ``token -> AES-256-GCM(nonce || ciphertext)``; the AAD binds the ciphertext to
  the tenant, session id and token, so a value copied into another
  tenant/session/token fails authentication (ADR-015).
* ``vault:<tenant>:<session-digest>:rev`` holds
  ``HMAC-SHA256(vault_key, "vault-index" || type || value) -> token`` so repeated
  values reuse the same marker without storing the value.
* ``vault:<tenant>:<session-digest>:seq`` supplies per-entity counters.

All three keys share the 30-minute TTL, refreshed whenever the session creates
or restores a token. Session ids are hashed before use as Redis keys, so callers
may pass arbitrary identifiers.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import logging
import os
import re
from collections.abc import Sequence
from typing import Any, Final, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from redis.asyncio import Redis

from db.redis import get_redis, session_digest
from db.tenancy import normalise_tenant_id
from settings import get_settings

logger = logging.getLogger(__name__)

#: Markers produced by the DLP engine, e.g. ``{{ENTITY:EMAIL_ADDRESS_2}}``.
TOKEN_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\{\{ENTITY:([A-Z][A-Z0-9_]{0,31})_(\d{1,9})\}\}"
)
_ENTITY_TYPE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
_NONCE_BYTES: Final[int] = 12


class AsyncRedis(Protocol):
    """The small async Redis surface the vault needs (keeps mypy precise)."""

    async def hget(self, name: str, key: str) -> str | None: ...
    async def hsetnx(self, name: str, key: str, value: str) -> bool: ...
    async def hincrby(self, name: str, key: str, amount: int = 1) -> int: ...
    async def hdel(self, name: str, *keys: str) -> int: ...
    def pipeline(self) -> Any: ...
    async def delete(self, *names: str) -> int: ...
    async def ttl(self, name: str) -> int: ...


class VaultError(RuntimeError):
    """Base class for token-vault failures."""


class VaultDecryptionError(VaultError):
    """Ciphertext failed authentication (tampering or wrong session/token)."""


class TokenVault:
    """Encrypt, index and restore session-scoped entity placeholders."""

    def __init__(
        self,
        redis: Redis,
        *,
        key: bytes,
        ttl_seconds: int = 1800,
        prefix: str = "vault:",
    ) -> None:
        if len(key) != 32:
            raise ValueError("vault key must be exactly 32 bytes (AES-256)")
        if ttl_seconds <= 0:
            raise ValueError("vault TTL must be positive")
        self._redis = cast(AsyncRedis, redis)
        self._key = key
        self._ttl = ttl_seconds
        self._prefix = prefix
        self._aes = AESGCM(key)

    # -- public API -------------------------------------------------------
    async def get_or_create_many(
        self,
        tenant_id: str,
        session_id: str,
        items: Sequence[tuple[str, str]],
    ) -> list[str]:
        """Return stable markers for ``(entity_type, value)`` pairs in one batch."""
        tenant = normalise_tenant_id(tenant_id)
        self._validate_session(session_id)
        validated: list[tuple[str, str]] = []
        for entity_type, value in items:
            entity = self._validate_entity_type(entity_type)
            if not isinstance(value, str) or not value:
                raise ValueError("entity value must be a non-empty string")
            validated.append((entity, value))
        if not validated:
            return []

        unique: list[tuple[str, str]] = []
        positions: list[int] = []
        index_by_key: dict[tuple[str, str], int] = {}
        for key in validated:
            position = index_by_key.get(key)
            if position is None:
                position = len(unique)
                index_by_key[key] = position
                unique.append(key)
            positions.append(position)

        vault_key, reverse_key, seq_key = self._keys(tenant, session_id)
        digests = [self._value_digest(entity, value) for entity, value in unique]
        pipe = self._redis.pipeline()
        for digest in digests:
            pipe.hget(reverse_key, digest)
        existing = await pipe.execute()
        resolved: list[str | None] = [
            value if isinstance(value, str) and value else None for value in existing
        ]

        missing = [index for index, token in enumerate(resolved) if token is None]
        if not missing:
            await self._refresh(vault_key, reverse_key, seq_key)
            return cast(list[str], [resolved[position] for position in positions])

        pipe = self._redis.pipeline()
        for index in missing:
            pipe.hincrby(seq_key, unique[index][0], 1)
        allocated = await pipe.execute()
        for index, number in zip(missing, allocated, strict=True):
            resolved[index] = f"{{{{ENTITY:{unique[index][0]}_{int(number)}}}}}"

        pipe = self._redis.pipeline()
        for index in missing:
            token = resolved[index]
            assert token is not None
            ciphertext = self._encrypt(tenant, session_id, token, unique[index][1])
            pipe.hset(vault_key, token, ciphertext)
        pipe.expire(vault_key, self._ttl)
        await pipe.execute()

        pipe = self._redis.pipeline()
        for index in missing:
            token = resolved[index]
            assert token is not None
            pipe.hsetnx(reverse_key, digests[index], token)
        wins = await pipe.execute()
        losers = [index for index, won in zip(missing, wins, strict=True) if not won]
        if losers:
            pipe = self._redis.pipeline()
            for index in losers:
                pipe.hget(reverse_key, digests[index])
            winners = await pipe.execute()
            orphans: list[str] = []
            for index, winner in zip(losers, winners, strict=True):
                token = resolved[index]
                assert token is not None
                if isinstance(winner, str) and winner and winner != token:
                    resolved[index] = winner
                    orphans.append(token)
                else:
                    raise VaultError("reverse index lost a concurrent write")
            if orphans:
                await self._redis.hdel(vault_key, *orphans)

        await self._refresh(vault_key, reverse_key, seq_key)
        return cast(list[str], [resolved[position] for position in positions])

    async def get_or_create(
        self, tenant_id: str, session_id: str, entity_type: str, value: str
    ) -> str:
        """Return the stable marker for ``value``, creating it if necessary."""
        return (await self.get_or_create_many(tenant_id, session_id, [(entity_type, value)]))[0]

    async def get(self, tenant_id: str, session_id: str, token: str) -> str | None:
        """Decrypt one marker; ``None`` when the tenant/session never created it."""
        tenant = normalise_tenant_id(tenant_id)
        self._validate_session(session_id)
        if not TOKEN_PATTERN.fullmatch(token):
            return None
        vault_key, _reverse_key, _seq_key = self._keys(tenant, session_id)
        ciphertext = await self._redis.hget(vault_key, token)
        if not isinstance(ciphertext, str):
            return None
        return self._decrypt(tenant, session_id, token, ciphertext)

    async def restore(self, tenant_id: str, session_id: str, text: str) -> str:
        """Replace every known marker in ``text`` with its plaintext."""
        tenant = normalise_tenant_id(tenant_id)
        self._validate_session(session_id)
        if not isinstance(text, str) or not text:
            return text
        tokens = {match.group(0) for match in TOKEN_PATTERN.finditer(text)}
        if not tokens:
            return text

        vault_key, reverse_key, seq_key = self._keys(tenant, session_id)
        restored: dict[str, str] = {}
        for token in tokens:
            ciphertext = await self._redis.hget(vault_key, token)
            if isinstance(ciphertext, str):
                restored[token] = self._decrypt(tenant, session_id, token, ciphertext)
        if not restored:
            return text
        await self._refresh(vault_key, reverse_key, seq_key)
        return TOKEN_PATTERN.sub(lambda match: restored.get(match.group(0), match.group(0)), text)

    async def clear(self, tenant_id: str, session_id: str) -> None:
        """Delete every mapping for the tenant/session immediately."""
        tenant = normalise_tenant_id(tenant_id)
        self._validate_session(session_id)
        vault_key, reverse_key, seq_key = self._keys(tenant, session_id)
        await self._redis.delete(vault_key, reverse_key, seq_key)

    async def ttl(self, tenant_id: str, session_id: str) -> int:
        """Remaining lifetime of the tenant/session mappings, in seconds."""
        tenant = normalise_tenant_id(tenant_id)
        self._validate_session(session_id)
        vault_key, _reverse_key, _seq_key = self._keys(tenant, session_id)
        return int(await self._redis.ttl(vault_key))

    # -- internals --------------------------------------------------------
    def _keys(self, tenant_id: str, session_id: str) -> tuple[str, str, str]:
        base = f"{self._prefix}{normalise_tenant_id(tenant_id)}:{session_digest(session_id)}"
        return base, f"{base}:rev", f"{base}:seq"

    def _value_digest(self, entity_type: str, value: str) -> str:
        material = (
            b"vault-index\x00" + entity_type.encode("ascii") + b"\x00" + value.encode("utf-8")
        )
        return hmac.new(self._key, material, hashlib.sha256).hexdigest()

    def _aad(self, tenant_id: str, session_id: str, token: str) -> bytes:
        return f"{tenant_id}|{session_id}|{token}".encode()

    def _encrypt(self, tenant_id: str, session_id: str, token: str, value: str) -> str:
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aes.encrypt(
            nonce, value.encode("utf-8"), self._aad(tenant_id, session_id, token)
        )
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def _decrypt(self, tenant_id: str, session_id: str, token: str, encoded: str) -> str:
        try:
            payload = base64.urlsafe_b64decode(encoded.encode("ascii"))
        except (ValueError, TypeError) as exc:
            raise VaultDecryptionError("vault ciphertext is not valid base64") from exc
        if len(payload) <= _NONCE_BYTES:
            raise VaultDecryptionError("vault ciphertext is too short")
        nonce, ciphertext = payload[:_NONCE_BYTES], payload[_NONCE_BYTES:]
        try:
            plaintext = self._aes.decrypt(
                nonce, ciphertext, self._aad(tenant_id, session_id, token)
            )
        except InvalidTag as exc:
            raise VaultDecryptionError(
                "vault ciphertext failed authentication (tampered or wrong session)"
            ) from exc
        return plaintext.decode("utf-8")

    async def _refresh(self, vault_key: str, reverse_key: str, seq_key: str) -> None:
        pipe = self._redis.pipeline()
        pipe.expire(vault_key, self._ttl)
        pipe.expire(reverse_key, self._ttl)
        pipe.expire(seq_key, self._ttl)
        await pipe.execute()

    @staticmethod
    def _validate_session(session_id: str) -> None:
        session_digest(session_id)

    @staticmethod
    def _validate_entity_type(entity_type: str) -> str:
        entity = (entity_type or "").strip().upper()
        if not _ENTITY_TYPE_PATTERN.fullmatch(entity):
            raise ValueError("entity_type must match [A-Z][A-Z0-9_]* (max 32 characters)")
        return entity

    def __repr__(self) -> str:
        return f"TokenVault(ttl_seconds={self._ttl}, prefix={self._prefix!r})"


@functools.lru_cache(maxsize=1)
def get_vault() -> TokenVault:
    """Process-wide vault wired to the shared Redis client and settings key."""
    settings = get_settings()
    return TokenVault(
        get_redis(settings.redis_url, max_connections=settings.redis_max_connections),
        key=settings.vault_key_bytes,
        ttl_seconds=settings.vault_ttl_seconds,
    )
