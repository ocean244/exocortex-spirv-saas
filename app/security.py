from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import secrets
import threading
import time

from cryptography.fernet import Fernet, InvalidToken


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def mint_api_key() -> tuple[str, str, str]:
    raw_key = "exocortex_spv_" + secrets.token_urlsafe(24)
    key_prefix = raw_key[:20]
    key_hash = sha256_text(raw_key)
    return raw_key, key_prefix, key_hash


def verify_stripe_signature(
    raw_body: bytes,
    sig_header: str,
    webhook_secret: str,
    tolerance_sec: int = 300,
    now_ts: int | None = None,
) -> bool:
    if not webhook_secret or not sig_header:
        return False
    timestamp: int | None = None
    v1_signatures: list[str] = []
    for part in sig_header.split(","):
        item = part.strip()
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "t":
            try:
                timestamp = int(v)
            except ValueError:
                return False
        elif k == "v1" and v:
            v1_signatures.append(v.lower())

    if timestamp is None or not v1_signatures:
        return False

    current = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current - timestamp) > tolerance_sec:
        return False

    signed_payload = str(timestamp).encode("ascii") + b"." + raw_body
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest().lower()

    return any(hmac.compare_digest(expected, sig) for sig in v1_signatures)


def verify_lemon_signature(
    raw_body: bytes,
    sig_header: str,
    webhook_secret: str,
) -> bool:
    if not webhook_secret or not sig_header:
        return False
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest().lower()
    return hmac.compare_digest(expected, sig_header.strip().lower())


def verify_bearer_or_header_secret(provided: str | None, expected: str) -> bool:
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected)


class ClaimCipher:
    def __init__(self, secret_material: str) -> None:
        raw = secret_material.strip()
        if not raw:
            raise ValueError("CLAIM_ENCRYPTION_KEY is required")
        try:
            self._fernet = Fernet(raw.encode("utf-8"))
        except Exception:
            if len(raw) < 24:
                raise ValueError(
                    "CLAIM_ENCRYPTION_KEY must be a valid Fernet key or high-entropy secret (>=24 chars)"
                )
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw.encode("utf-8")).digest())
            self._fernet = Fernet(derived)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError) as exc:
            raise ValueError("Failed to decrypt one-time claim secret") from exc


class SlidingWindowRateLimiter:
    def __init__(self, window_sec: float = 60.0) -> None:
        self._window = float(window_sec)
        self._lock = threading.Lock()
        self._buckets: dict[str, collections.deque[float]] = {}

    def allow(self, bucket_key: str, limit: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._buckets.get(bucket_key)
            if dq is None:
                dq = collections.deque()
                self._buckets[bucket_key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(self._window - (now - dq[0])))
                return False, retry_after
            dq.append(now)
            if len(self._buckets) > 10000:
                stale_keys = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                for sk in stale_keys:
                    self._buckets.pop(sk, None)
            return True, 0
