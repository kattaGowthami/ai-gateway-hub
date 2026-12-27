"""The signed passport: who is acting, for which task, on whose behalf.

Only the gateway process has the signing key. Agents carry their passport but
cannot change it or make a new one; the Agent Gateway issues one per delegation.
"""
import base64
import hashlib
import hmac
import json
import time


class Denied(Exception):
    def __init__(self, reason: str, rule: str, status: int = 403) -> None:
        super().__init__(reason)
        self.rule, self.status = rule, status


def _mac(body: str, key: str) -> str:
    return hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()


def sign(claims: dict, key: str) -> str:
    if not key:
        raise RuntimeError("no signing key")
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode()
    return f"{body}.{_mac(body, key)}"


def issue(task_id: str, chain: list[str], key: str, seconds: int = 1800) -> str:
    return sign({"task_id": task_id, "agent": chain[-1], "chain": chain, "exp": time.time() + seconds}, key)


def verify(token: str, key: str) -> dict:
    body, _, mac = token.partition(".")
    if not key or not token.isascii() or not hmac.compare_digest(_mac(body, key), mac):
        raise Denied("missing or forged passport", "passport", 401)
    claims = json.loads(base64.urlsafe_b64decode(body))
    if claims["exp"] < time.time():
        raise Denied("expired passport", "passport", 401)
    return claims
