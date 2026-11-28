"""Credentials for a single site per secured Noid deployment."""

import json
from dataclasses import dataclass
from hmac import compare_digest
from os import environ

from fastapi import HTTPException, Request


@dataclass(frozen=True)
class Access:
    site: str
    credentials: tuple[tuple[str, str, str], ...]

    REQUIRED_ROLES = ("suricata", "dhcp", "operator")
    OPTIONAL_ROLES = ("flows",)

    @property
    def roles(self) -> frozenset[str]:
        return frozenset(role for role, _, _ in self.credentials)

    @classmethod
    def from_env(cls):
        if not environ.get("NOID_ACCESS_JSON", "").strip():  # vazia = demo aberta
            return None
        try:
            config = json.loads(environ["NOID_ACCESS_JSON"])
            site = config["site"]
            if not isinstance(site, str) or not site.strip() or len(site) > 60:
                raise ValueError
            allowed = set(cls.REQUIRED_ROLES) | set(cls.OPTIONAL_ROLES)
            credentials = tuple(
                (role, name, token)
                for role in allowed
                for name, token in config.get(role, {}).items()
            )
            if any(not name.strip() or len(name) > 40 or
                   not isinstance(token, str) or len(token) < 24 or
                   not token.isascii() or any(c.isspace() for c in token)
                   for _, name, token in credentials):
                raise ValueError
            roles = {role for role, _, _ in credentials}
            if not set(cls.REQUIRED_ROLES) <= roles or not roles <= allowed:
                raise ValueError
            if len({token for _, _, token in credentials}) != len(credentials):
                raise ValueError
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("Invalid NOID_ACCESS_JSON configuration") from None
        return cls(site, credentials)

    def require(self, request: Request, role: str) -> str:
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and token and token.isascii():
            for expected_role, name, expected in self.credentials:
                if compare_digest(token, expected):
                    if expected_role != role:
                        raise HTTPException(403, "Credential role does not match route")
                    return name
        raise HTTPException(401, "Bearer credential required",
                            headers={"WWW-Authenticate": "Bearer"})
