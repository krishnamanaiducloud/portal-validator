"""Dashboard authentication and inbound access policy, independent of site credentials."""
from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.logging_config import log_event

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_ROLES = ("viewer", "operator", "admin")
_ROUNDS = 600_000
_MAX_BODY = 1024 * 1024
_MAX_USERS = 256
_PREFIX = "PORTAL_VALIDATOR_"
_CHALLENGE = {'WWW-Authenticate': 'Basic realm="Portal Validator", charset="UTF-8"'}


class DashboardConfigurationError(RuntimeError):
    """Only static messages may be raised across the configuration boundary."""


@dataclass(frozen=True)
class Identity:
    name: str
    role: str


@dataclass(frozen=True, repr=False)
class _Credential:
    identity: Identity
    salt: bytes
    digest: bytes


def _derive(password: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, _ROUNDS)


def password_hash(password: str) -> str:
    if not 16 <= len(password) <= 256 or not password.isprintable() or not password.strip():
        raise ValueError("Choose a printable password of 16 to 256 characters.")
    salt = secrets.token_bytes(16)
    digest = _derive(password.encode("utf-8"), salt)
    return f"pbkdf2_sha256${_ROUNDS}${salt.hex()}${digest.hex()}"


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _read_users(path: str) -> dict[str, _Credential]:
    try:
        # Projected Kubernetes Secret keys are symlinks to a read-only file.
        source = Path(path)
        if not source.is_file():
            raise ValueError
        with source.open("rb") as handle:
            raw = handle.read(65537)
        if len(raw) > 65536:
            raise ValueError
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        if not isinstance(data, dict) or set(data) != {"users"}:
            raise ValueError
        rows = data["users"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= _MAX_USERS:
            raise ValueError
        users = {}
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"name", "role", "password_hash"}:
                raise ValueError
            name, role = row["name"], row["role"]
            if not _NAME.fullmatch(name) or name in users or role not in _ROLES:
                raise ValueError
            match = re.fullmatch(
                rf"pbkdf2_sha256\${_ROUNDS}\$([0-9a-f]{{32}})\$([0-9a-f]{{64}})", row["password_hash"],
            )
            if not match:
                raise ValueError
            users[name] = _Credential(Identity(name, role), *(bytes.fromhex(part) for part in match.groups()))
        return users
    except (OSError, TypeError, ValueError, RecursionError):
        raise DashboardConfigurationError("Secure mode requires a valid mounted users.json file.") from None


def _networks(key: str, default: str):
    raw = os.getenv(_PREFIX + key, default)
    if key == "TRUSTED_PROXY_CIDRS" and raw == "":
        return ()
    return tuple(ipaddress.ip_network(value.strip()) for value in raw.split(","))


def _host(value: str) -> str:
    if "%" in value:
        raise ValueError
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if len(value) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in value.lower().split(".")
        ):
            raise ValueError from None
        return value.lower()


def secure_mode() -> bool:
    raw = os.getenv(_PREFIX + "SECURE_MODE", "false").lower()
    if raw not in ("true", "false"):
        raise DashboardConfigurationError("Set PORTAL_VALIDATOR_SECURE_MODE to true or false.")
    return raw == "true"


def load_dashboard_access() -> DashboardAccess | None:
    if not secure_mode():
        # An accidentally omitted flag must never expose a deployment with a mounted credential.
        if os.getenv(_PREFIX + "USERS_FILE"):
            raise DashboardConfigurationError("Set PORTAL_VALIDATOR_SECURE_MODE=true to use dashboard credentials.")
        return None
    credentials = _read_users(os.getenv(_PREFIX + "USERS_FILE", ""))
    try:
        hosts = os.getenv(_PREFIX + "ALLOWED_HOSTS", "localhost,127.0.0.1,::1")
        return DashboardAccess(
            credentials,
            frozenset(_host(value.strip()) for value in hosts.split(",")),
            _networks("ALLOWED_CIDRS", "127.0.0.0/8,::1/128"),
            _networks("TRUSTED_PROXY_CIDRS", ""),
        )
    except ValueError:
        raise DashboardConfigurationError("Invalid dashboard hostname or CIDR allowlist.") from None


class _Denied(Exception):
    def __init__(self, status: int, reason: str, headers: dict | None = None):
        self.status, self.reason, self.headers = status, reason, headers


def _header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    if len(values) > 1:
        raise _Denied(400, "ambiguous_headers")
    return values[0] if values else ""


def _ip(value: str):
    if "%" in value:
        raise ValueError
    address = ipaddress.ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


@dataclass(repr=False)
class DashboardAccess:
    users: dict[str, _Credential]
    hosts: frozenset[str]
    clients: tuple
    proxies: tuple
    _key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    _verified: dict[str, bytes] = field(default_factory=dict)
    _attempts: OrderedDict = field(default_factory=OrderedDict)
    _verifying: int = 0

    def check_network(self, request: Request) -> str:
        try:
            peer = _ip(request.client.host if request.client else "")
            host = _header(request, "host")
            if not re.fullmatch(r"(?:\[[0-9A-Fa-f:]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?", host):
                raise ValueError
            parsed = urlsplit("//" + host)
            if parsed.port == 0 or _host(parsed.hostname or "") not in self.hosts:
                raise ValueError
            forwarded = _header(request, "x-forwarded-for")
            proto = _header(request, "x-forwarded-proto")
            if any(peer in network for network in self.proxies):
                # Require the ingress to replace, never append, both headers.
                client = _ip(forwarded)
                if proto != "https":
                    raise ValueError
                scheme = "https"
            else:
                if forwarded or proto or "forwarded" in request.headers:
                    raise ValueError
                client, scheme = peer, request.scope["scheme"]
                if scheme != "https" and not (client.is_loopback and parsed.hostname in {"localhost", "127.0.0.1", "::1"}):
                    raise ValueError
            if not any(client in network for network in self.clients):
                raise ValueError
        except ValueError:
            raise _Denied(403, "network_denied") from None
        if request.method not in {"GET", "HEAD", "POST"}:
            raise _Denied(405, "method_denied")
        if request.method == "POST":
            origin = _header(request, "origin")
            if ("origin" in request.headers and origin.lower() != f"{scheme}://{host.lower()}") or (
                _header(request, "sec-fetch-site") not in ("", "same-origin")
            ):
                raise _Denied(403, "origin_denied")
        return str(client)

    async def identify(self, request: Request, client: str) -> Identity:
        header = _header(request, "authorization")
        if not header:
            raise _Denied(401, "authentication_required", _CHALLENGE)
        now = time.monotonic()
        attempts = self._attempts.pop(client, [])
        attempts[:] = [stamp for stamp in attempts if now - stamp < 60]
        if len(self._attempts) >= 4096:
            self._attempts.popitem(last=False)
        self._attempts[client] = attempts
        if len(attempts) >= 8 or self._verifying >= 4:
            raise _Denied(429, "authentication_throttled", {"Retry-After": "60"})
        attempts.append(now)
        try:
            scheme, token = header.split(" ", 1)
            if scheme.lower() != "basic" or len(token) > 1536:
                raise ValueError
            encoded = base64.b64decode(token, validate=True)
            name, password = encoded.decode("utf-8").split(":", 1)
            if not _NAME.fullmatch(name) or not 1 <= len(password) <= 256:
                raise ValueError
        except (ValueError, UnicodeError):
            raise _Denied(401, "authentication_failed", _CHALLENGE) from None
        # The dashboard polls frequently. Keep only a keyed, process-local
        # fingerprint of each successful credential, never the Basic header.
        fingerprint = hmac.digest(self._key, encoded, "sha256")
        record = self.users.get(name)
        if not hmac.compare_digest(self._verified.get(name, b""), fingerprint):
            # Equal-cost work for validly formatted credentials of unknown users.
            check = record or next(iter(self.users.values()))
            self._verifying += 1
            try:
                derived = await asyncio.to_thread(_derive, password.encode("utf-8"), check.salt)
            finally:
                self._verifying -= 1
            if not hmac.compare_digest(derived, check.digest) or not record:
                raise _Denied(401, "authentication_failed", _CHALLENGE)
            self._verified[name] = fingerprint
        if now in attempts:
            attempts.remove(now)
        return record.identity


def authorize_scan(request: Request, config) -> None:
    actor = getattr(request.state, "actor", None)
    if actor and actor.role != "admin" and (
        actor.role == "viewer" or config.allow_private_networks or config.monitoring_profile
        or config.authentication.mode == "storage_state" or config.authentication.storage_profile
        or config.approved_read_post_operations or config.authentication_hosts
    ):
        raise HTTPException(403, "This scan requires additional dashboard permissions.")


async def _bounded_body(request: Request) -> Receive:
    """Cap actual bytes, including chunked bodies and dishonest lengths."""
    length = _header(request, "content-length")
    if length and (not re.fullmatch("[0-9]{1,10}", length) or int(length) > _MAX_BODY):
        raise _Denied(413, "body_limit")
    body = bytearray()
    try:
        async with asyncio.timeout(15):
            async for part in request.stream():
                if len(body) + len(part) > _MAX_BODY:
                    raise _Denied(413, "body_limit")
                body.extend(part)
    except (TimeoutError, ClientDisconnect):
        raise _Denied(408, "body_interrupted") from None
    if body and _header(request, "content-type").partition(";")[0].strip().lower() != "application/json":
        raise _Denied(415, "json_required")
    sent = False

    async def receive() -> Message:
        nonlocal sent
        if sent:
            return await request.receive()
        sent = True
        return {"type": "http.request", "body": bytes(body), "more_body": False}

    return receive


class DashboardAccessMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        state = scope["app"].state
        access = getattr(state, "dashboard_access", None)
        if access is None:
            # Do not silently downgrade if the ASGI server disables lifespan.
            if os.getenv(_PREFIX + "SECURE_MODE", "false").lower() != "false" or os.getenv(_PREFIX + "USERS_FILE"):
                return await JSONResponse({"detail": "Dashboard unavailable."}, 503)(scope, receive, send)
            return await self.app(scope, receive, send)
        if scope["path"] == "/healthz" and scope["method"] == "GET":
            return await JSONResponse({"status": "ok"})(scope, receive, send)
        request = Request(scope, receive)
        actor = None
        status, reason = 500, "internal_error"

        async def audit_send(message: Message):
            nonlocal status, reason
            if message["type"] == "http.response.start":
                status = message["status"]
                reason = "accepted" if status < 400 else "rejected"
            await send(message)

        try:
            client = access.check_network(request)
            actor = request.state.actor = await access.identify(request, client)
            if request.method == "POST":
                if actor.role == "viewer":
                    raise _Denied(403, "role_denied")
                receive = await _bounded_body(request)
            await self.app(scope, receive, audit_send)
        except _Denied as error:
            status, reason = error.status, error.reason
            response = JSONResponse({"detail": "Dashboard request denied."}, status, headers=error.headers)
            await response(scope, receive, send)
        finally:
            # Only router-defined templates and authenticated identities are
            # trusted. Never log request paths, proxy data or failed usernames.
            log_event(
                logging.INFO if status < 400 else logging.WARNING, "DASHBOARD_AUDIT",
                actor=actor.name if actor else "anonymous", role=actor.role if actor else "none",
                method=request.method if request.method in {"GET", "HEAD", "POST"} else "OTHER",
                route=getattr(scope.get("route"), "path", "unmatched"),
                status=status, outcome=reason, scan_id=getattr(request.state, "audit_scan_id", None),
            )


def _main():
    parser = argparse.ArgumentParser(description="Generate one Portal Validator dashboard user file.")
    parser.add_argument("--user", required=True)
    parser.add_argument("--role", choices=_ROLES, required=True)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if not _NAME.fullmatch(args.user):
        parser.error("Use a 1–64 character identifier starting with a letter or number.")
    password = sys.stdin.readline(1026).rstrip("\r\n") if args.password_stdin else getpass.getpass()
    try:
        digest = password_hash(password)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps({"users": [{"name": args.user, "role": args.role, "password_hash": digest}]}))


if __name__ == "__main__":
    _main()
