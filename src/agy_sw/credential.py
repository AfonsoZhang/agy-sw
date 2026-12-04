"""Read identity hints locally. JWT claims are never used for authentication."""

import base64
import hashlib
import json
from dataclasses import dataclass, field


class Problem(Exception):
    """A safe, user-facing error."""


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def account_dedup_key(email, method, project):
    email = email.strip().lower()
    return (email, method, project) if email else None


def claims(token):
    try:
        part = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return data if isinstance(data, dict) else {}
    except (IndexError, AttributeError, TypeError, ValueError):
        return {}


@dataclass(frozen=True)
class Credential:
    raw: bytes = field(repr=False)
    id: str
    email: str
    method: str
    project: str
    region: str
    has_sub: bool

    @property
    def dedup_key(self):
        return account_dedup_key(self.email, self.method, self.project)

    @classmethod
    def parse(cls, raw):
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            return None
        if not isinstance(data, dict):
            return None
        tokens = data.get("token", data)
        if not isinstance(tokens, dict):
            return None
        refresh = tokens.get("refresh_token")
        if not isinstance(refresh, str) or not refresh.strip():
            return None
        identity = claims(tokens.get("id_token") or data.get("id_token"))
        sub = identity.get("sub")
        has_sub = isinstance(sub, str) and bool(sub)
        key = "sub:" + sub if has_sub else "rt:" + digest(refresh)
        method = data.get("auth_method", "consumer")
        project = data.get("project_id", "")
        region = data.get("region", "")
        email = identity.get("email", data.get("id_token_email", ""))
        if not all(isinstance(v, str) for v in (method, project, region, email)):
            return None
        if method == "gcp" and project:
            key += ":gcp:" + project
        return cls(
            raw, "acct_" + digest(key)[:12], email, method, project, region, has_sub
        )
