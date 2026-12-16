"""Designated test accounts for differential tests. Credentials are encrypted at rest, write-only through the API,
sent only to designated resources in scope, and never placed in evidence, audit details, experiment results or AI prompts."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.security import decrypt_secret, encrypt_secret
from app.models import Assessment, TestAccount
from app.services import collectors, netguard

LABEL = re.compile(r"^[a-z0-9][a-z0-9_-]{1,58}[a-z0-9]$")
HEADER = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
COOKIE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
VALUE = re.compile(r"^[\x21-\x7e]{8,4096}$")                      # printable ASCII, no spaces/CR/LF: no header injection
FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "proxy-authorization",
                     "expect", "cookie", "authorization", "content-type", "forwarded", "x-forwarded-for", "x-forwarded-host"}
MAX_RESOURCES = 20


def create(db: Session, d: dict, user) -> TestAccount:
    a = db.get(Assessment, d["assessment_id"])
    if not a:
        raise ApiError(404, "not_found", "Assessment not found")
    if a.environment == "production":
        raise ApiError(422, "production_forbidden", "Test accounts cannot be registered for production assessments")
    label, kind, name, value = d["label"].strip().lower(), d["kind"], (d.get("credential_name") or "").strip() or None, d.pop("value")
    if not LABEL.match(label):
        raise ApiError(422, "invalid_account", "label: 3-60 characters, lowercase letters, digits, '-' and '_'")
    if kind == "bearer":
        name = None
    elif kind == "cookie" and not (name and COOKIE.match(name)):
        raise ApiError(422, "invalid_account", "credential_name must be the cookie name (letters, digits, '_', '.', '-')")
    elif kind == "header" and not (name and HEADER.match(name) and name.lower() not in FORBIDDEN_HEADERS):
        raise ApiError(422, "invalid_account", "credential_name must be a plain header name (not host/cookie/authorization/hop-by-hop headers)")
    if not VALUE.match(value) or (kind == "cookie" and ";" in value):
        raise ApiError(422, "invalid_account", "credential value must be 8-4096 printable characters with no spaces (and no ';' for cookies)")
    res = d.get("owns_resources") or []
    if len(res) > MAX_RESOURCES:
        raise ApiError(422, "invalid_account", f"at most {MAX_RESOURCES} designated resources")
    ctx = netguard.ScopeContext(user.id, "test_account_create", collectors.get_transports())
    norm = []
    for u in res:
        if "?" in u or "#" in u:
            raise ApiError(422, "invalid_account", "designated resources must be plain URLs (no query string or fragment)")
        norm.append(netguard.require_url(db, a.id, u, ctx))      # must be inside the permitted scope right now
    ctx.flush(db, a.id)
    if db.scalar(select(TestAccount.id).where(TestAccount.assessment_id == a.id, TestAccount.label == label)):
        raise ApiError(409, "conflict", "A test account with this label already exists in this assessment")
    acc = TestAccount(assessment_id=a.id, label=label, kind=kind, credential_name=name, credential_encrypted=encrypt_secret(value),
                      owns_resources=sorted(set(norm)), notes=(d.get("notes") or "")[:1000], created_by=user.id)
    db.add(acc)
    db.flush()
    return acc


def request_headers(acc: TestAccount) -> dict:
    """Headers carrying the credential. Called only at request time, never persisted or logged."""
    v = decrypt_secret(acc.credential_encrypted)
    if acc.kind == "bearer":
        return {"Authorization": f"Bearer {v}"}
    if acc.kind == "cookie":
        return {"Cookie": f"{acc.credential_name}={v}"}
    return {acc.credential_name: v}


def by_label(db: Session, aid: str, label: str) -> TestAccount:
    acc = db.scalar(select(TestAccount).where(TestAccount.assessment_id == aid, TestAccount.label == str(label).lower()))
    if not acc:
        raise ApiError(422, "invalid_parameters", f"No test account '{label}' in this assessment")
    return acc
