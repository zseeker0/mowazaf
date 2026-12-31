"""Regression tests for Mowazaf's WhatsApp webhook and JWT secret guards."""
from __future__ import annotations

import hashlib
import hmac
import json
import os

import pytest
from fastapi import HTTPException
from starlette.requests import Request

os.environ.setdefault("MOWAZAF_SECRET", "test-secret-" + ("x" * 48))

from api.webhook import _verify_meta_signature, receive_whatsapp_message
from config import Settings, settings


def _signature(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _request(body: bytes, signature: str = "") -> Request:
    headers = []
    if signature:
        headers.append((b"x-hub-signature-256", signature.encode("ascii", errors="ignore")))
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/whatsapp",
        "raw_path": b"/whatsapp",
        "query_string": b"",
        "headers": headers,
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 12345),
    }

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive)


def test_meta_signature_accepts_valid_signature():
    body = b'{"object":"whatsapp_business_account"}'
    assert _verify_meta_signature(body, _signature(body, "app-secret"), "app-secret")


@pytest.mark.parametrize("signature", ["", "sha1=not-sha256", "sha256=bad"])
def test_meta_signature_rejects_missing_or_invalid_signature(signature):
    assert not _verify_meta_signature(b"{}", signature, "app-secret")


def test_meta_signature_rejects_tampered_body():
    body = b'{"entry":[]}'
    assert not _verify_meta_signature(body + b" ", _signature(body, "app-secret"), "app-secret")


def test_meta_signature_rejects_non_ascii_header():
    assert not _verify_meta_signature(b"{}", "sha256=é", "app-secret")


def test_meta_signature_fails_closed_without_app_secret():
    assert not _verify_meta_signature(b"{}", _signature(b"{}", "app-secret"), "")


def test_jwt_secret_rejects_short_and_placeholder_values():
    with pytest.raises(ValueError):
        Settings(SECRET="short")
    with pytest.raises(ValueError):
        Settings(SECRET="CHANGE_ME_" + ("x" * 40))
    with pytest.raises(ValueError):
        Settings(SECRET="REPLACE_" + ("x" * 40))


def test_jwt_secret_is_trimmed():
    configured = Settings(SECRET=" " + ("s" * 40) + " ")
    assert configured.SECRET == "s" * 40


@pytest.mark.asyncio
async def test_webhook_returns_503_when_app_secret_is_not_configured(monkeypatch):
    monkeypatch.setattr(settings, "META_APP_SECRET", "")
    with pytest.raises(HTTPException) as exc:
        await receive_whatsapp_message(_request(b"{}"), session=None)
    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_webhook_rejects_invalid_signature_before_parsing(monkeypatch):
    monkeypatch.setattr(settings, "META_APP_SECRET", "app-secret")
    with pytest.raises(HTTPException) as exc:
        await receive_whatsapp_message(_request(b"not-json", "sha256=bad"), session=None)
    assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_webhook_rejects_signed_invalid_json(monkeypatch):
    monkeypatch.setattr(settings, "META_APP_SECRET", "app-secret")
    body = b"not-json"
    with pytest.raises(HTTPException) as exc:
        await receive_whatsapp_message(_request(body, _signature(body, "app-secret")), session=None)
    assert exc.value.status_code == 400
