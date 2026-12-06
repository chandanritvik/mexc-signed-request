"""Sign requests for the MEXC contract API.

This module reimplements MEXC's request-signing scheme in pure Python. It is
not affiliated with, endorsed by, or supported by MEXC. Use it only with
accounts and keys you are authorised to use, and in line with MEXC's terms of
service.

Scheme
------
1. ``auth = md5(api_key + timestamp)``
2. Drop the first ``DIGEST_OFFSET`` (7) characters of ``auth``.
3. ``signature = md5(timestamp + body + auth_partial)``
4. POST ``body`` (which carries the same timestamp as ``ts``) with the headers
   ``x-mxc-nonce: <timestamp>`` and ``x-mxc-sign: <signature>``.

The timestamp in the body and in the nonce header **must** be identical,
otherwise the server rejects the signature.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Mapping

__all__ = [
    "DIGEST_OFFSET",
    "DEFAULT_USER_AGENT",
    "SigningError",
    "SignedRequest",
    "build_signature",
    "sign",
    "post",
]

#: Number of leading characters MEXC discards from the first MD5 digest.
DIGEST_OFFSET = 7

#: Honest, non-spoofed user agent. Override it if your integration requires.
DEFAULT_USER_AGENT = "mexc-signed-request/1.0"


class SigningError(ValueError):
    """Raised when a request cannot be signed."""


@dataclass(frozen=True)
class SignedRequest:
    """A request body plus the headers needed to authenticate it."""

    timestamp_ms: int
    body: str
    headers: dict[str, str]

    def as_dict(self) -> dict[str, Any]:
        """Return a plain-dict representation (handy for logging/tests)."""
        return {
            "timestamp_ms": self.timestamp_ms,
            "body": self.body,
            "headers": dict(self.headers),
        }


def _md5_hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _now_ms() -> int:
    return int(time.time() * 1000)


def _encode_body(params: Mapping[str, Any]) -> str:
    try:
        # Match MEXC's compact separators and keep insertion order.
        return json.dumps(dict(params), separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise SigningError(f"params are not JSON-serialisable: {exc}") from exc


def build_signature(api_key: str, timestamp_ms: int, body: str) -> str:
    """Return the ``x-mxc-sign`` value for an already-encoded body.

    ``body`` must contain ``"ts": timestamp_ms``; callers normally use
    :func:`sign`, which guarantees that invariant.
    """
    if not isinstance(api_key, str):
        raise SigningError("api_key must be a string")
    if not api_key:
        raise SigningError("api_key must not be empty")
    if not isinstance(timestamp_ms, int) or isinstance(timestamp_ms, bool):
        raise SigningError("timestamp_ms must be an integer")
    if timestamp_ms <= 0:
        raise SigningError("timestamp_ms must be positive")
    if not isinstance(body, str):
        raise SigningError("body must be a string")

    auth = _md5_hex(f"{api_key}{timestamp_ms}")
    partial = auth[DIGEST_OFFSET:]
    return _md5_hex(f"{timestamp_ms}{body}{partial}")


def sign(
    api_key: str,
    params: Mapping[str, Any] | None = None,
    *,
    timestamp_ms: int | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> SignedRequest:
    """Build a signed request body and headers.

    Parameters
    ----------
    api_key:
        The account API key used as the ``authorization`` header.
    params:
        Request parameters. A ``ts`` key is added (or overwritten) with the
        chosen timestamp.
    timestamp_ms:
        Milliseconds since the epoch. Defaults to the current time.
    user_agent:
        Value for the ``user-agent`` header.
    """
    if not isinstance(api_key, str):
        raise SigningError("api_key must be a string")
    if not api_key:
        raise SigningError("api_key must not be empty")
    if params is None:
        params = {}
    if not isinstance(params, Mapping):
        raise SigningError("params must be a mapping")
    if timestamp_ms is None:
        timestamp_ms = _now_ms()
    if not isinstance(timestamp_ms, int) or isinstance(timestamp_ms, bool):
        raise SigningError("timestamp_ms must be an integer")
    if timestamp_ms <= 0:
        raise SigningError("timestamp_ms must be positive")

    payload: dict[str, Any] = dict(params)
    payload["ts"] = timestamp_ms
    body = _encode_body(payload)
    signature = build_signature(api_key, timestamp_ms, body)

    headers = {
        "authorization": api_key,
        "content-type": "application/json",
        "user-agent": user_agent,
        "x-mxc-nonce": str(timestamp_ms),
        "x-mxc-sign": signature,
    }
    return SignedRequest(timestamp_ms=timestamp_ms, body=body, headers=headers)


def post(
    api_key: str,
    url: str,
    params: Mapping[str, Any] | None = None,
    *,
    timestamp_ms: int | None = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    """POST a signed request with the standard library.

    Returns ``(status_code, response_text)``. HTTP error responses are returned
    rather than raised, so callers can inspect the server's error body.
    """
    import urllib.error
    import urllib.request

    signed = sign(api_key, params, timestamp_ms=timestamp_ms)
    request = urllib.request.Request(
        url,
        data=signed.body.encode("utf-8"),
        headers=signed.headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
