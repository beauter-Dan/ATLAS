import asyncio
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from atlas_tui.api import ApiClient, ApiError
from atlas_tui.domain import authorization_status, read_text_files, validate_rule_value, validate_target, has_role
from atlas_tui.errors import describe
from atlas_tui.fmt import T, cell, safe
from atlas_tui.reportfmt import write_private


def client(handler):
    return ApiClient("http://x/api/v1", transport=httpx.MockTransport(handler))


def test_envelope_and_error_parsing():
    def h(req):
        if req.url.path.endswith("/ok"):
            return httpx.Response(200, json={"data": {"a": 1}})
        return httpx.Response(403, json={"error": {"code": "forbidden", "message": "no", "details": {"x": 1}}})
    c = client(h)
    assert asyncio.run(c.get("/ok")) == {"a": 1}
    with pytest.raises(ApiError) as e:
        asyncio.run(c.get("/nope"))
    assert (e.value.status, e.value.code, e.value.details) == (403, "forbidden", {"x": 1})


def test_network_error_is_mapped():
    def h(req):
        raise httpx.ConnectError("boom")
    with pytest.raises(ApiError) as e:
        asyncio.run(client(h).get("/x"))
    assert e.value.code == "network" and "Could not reach" in describe(e.value)


def test_refresh_once_and_shared_between_concurrent_requests():
    calls = {"refresh": 0}

    def h(req):
        if req.url.path.endswith("/auth/refresh"):
            calls["refresh"] += 1
            return httpx.Response(200, json={"data": {"access_token": "A2", "refresh_token": "R2"}})
        if req.headers.get("authorization") == "Bearer A2":
            return httpx.Response(200, json={"data": "fine"})
        return httpx.Response(401, json={"error": {"code": "unauthorized", "message": "expired"}})

    async def go():
        c = client(h)
        c.set_tokens("A1", "R1")
        return await asyncio.gather(*[c.get(f"/r{i}") for i in range(5)]), c
    res, c = asyncio.run(go())
    assert res == ["fine"] * 5 and calls["refresh"] == 1 and c._refresh == "R2"


def test_refresh_rejected_ends_session():
    lost = []

    def h(req):
        if req.url.path.endswith("/auth/refresh"):
            return httpx.Response(401, json={"error": {"code": "invalid_refresh_token", "message": "bad"}})
        return httpx.Response(401, json={"error": {"code": "unauthorized", "message": "expired"}})
    c = client(h)
    c.on_auth_lost = lambda: lost.append(1)
    c.set_tokens("A", "R")
    with pytest.raises(ApiError) as e:
        asyncio.run(c.get("/x"))
    assert e.value.code == "session_expired" and lost and not c.has_session


def test_list_all_pages_and_tokens_not_in_repr():
    def h(req):
        p = int(req.url.params["page"])
        rows = [{"id": i} for i in range((p - 1) * 200, min(p * 200, 450))]
        return httpx.Response(200, json={"data": rows, "meta": {"page": p, "page_size": 200, "total": 450}})
    c = client(h)
    c.set_tokens("SECRET-A", "SECRET-R")
    assert len(asyncio.run(c.list_all("/things"))) == 450
    assert "SECRET" not in repr(c)


def test_error_messages():
    assert "locked" in describe(ApiError("x", code="account_locked", details={"retry_after_seconds": 120})) and "2 minutes" in describe(ApiError("x", code="account_locked", details={"retry_after_seconds": 120}))
    assert "different approver" in describe(ApiError("x", code="separation_of_duties"))
    assert "verified" in describe(ApiError("x", code="verified_evidence_required"))
    assert "scope" in describe(ApiError("Host is outside scope", code="scope_violation"))
    v = describe(ApiError("Invalid", code="validation_error", details=[{"loc": ["body", "name"], "msg": "Field required"}]))
    assert "name: Field required" in v


def test_authorization_status():
    now = datetime.now(timezone.utc)
    base = dict(authorization_reference="r", authorized_by="b")
    f = lambda a, b: {**base, "authorization_valid_from": (now + timedelta(days=a)).isoformat(), "authorization_valid_until": (now + timedelta(days=b)).isoformat()}
    assert authorization_status(f(-1, 1)) == "authorized"
    assert authorization_status(f(1, 2)) == "pending"
    assert authorization_status(f(-3, -1)) == "expired"
    assert authorization_status({}) == "pending"
    assert authorization_status({**f(-1, 1), "authorization_valid_from": "2020-01-01T00:00:00"}) == "authorized"   # naive = UTC


def test_validation():
    ok = dict(name="n", organization="o", base_domain="example.test", authorization_reference="r", authorized_by="b", authorization_valid_from="2026-01-01", authorization_valid_until="2026-02-01")
    assert validate_target(ok) == {}
    assert "base_domain" in validate_target({**ok, "base_domain": "https://x.test/path"})
    assert "authorization_valid_until" in validate_target({**ok, "authorization_valid_until": "2025-01-01"})
    assert validate_rule_value("wildcard", "*.example.test") == "" and validate_rule_value("wildcard", "example.test")
    assert validate_rule_value("cidr", "203.0.113.0/24") == "" and validate_rule_value("ip", "999.1.1.1")
    assert validate_rule_value("url_prefix", "ftp://x") and validate_rule_value("domain", "")
    assert has_role({"role": "approver"}, "analyst") and not has_role({"role": "viewer"}, "analyst") and not has_role(None, "viewer")


def test_safe_strips_terminal_escapes_and_markup_is_inert():
    evil = "ok\x1b]0;pwned\x07\x1b[31mred\u202etxt\x9b"
    s = safe(evil)
    assert "\x1b" not in s and "\x07" not in s and "\u202e" not in s and "\x9b" not in s
    assert T("[bold red]x[/bold red]").plain == "[bold red]x[/bold red]"          # never parsed as markup
    assert cell("a\nb").plain == "a b"


def test_read_text_files(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("print(1)")
    (tmp_path / "app" / "bin.dat").write_bytes(b"\x00\x01")
    (tmp_path / "app" / ".git").mkdir()
    (tmp_path / "app" / ".git" / "x").write_text("no")
    (tmp_path / "app" / "node_modules").mkdir()
    (tmp_path / "app" / "node_modules" / "y.js").write_text("no")
    files, skipped = read_text_files([str(tmp_path / "app")])
    assert list(files) == ["app/a.py"] and skipped == ["app/bin.dat"]
    with pytest.raises(ValueError):
        read_text_files([str(tmp_path / "missing")])


def test_write_private_mode_and_no_overwrite(tmp_path):
    p = write_private(str(tmp_path / "r.md"), "x")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    with pytest.raises(FileExistsError):
        write_private(p, "y")
    write_private(p, "z", overwrite=True)
    assert open(p).read() == "z"


def test_pdf_export_is_valid_and_escapes_untrusted_text(tmp_path):
    pytest.importorskip("reportlab")
    from atlas_tui.reportfmt import to_pdf
    c = {"assessment": {"name": "A <b>x</b> & \x1b[31m", "status": "active", "environment": "test"}, "disclaimer": "d",
         "target": {"name": "T", "base_domain": "example.test"}, "generated_at": "now", "scope_rules": [], "hypotheses": [], "assets": [], "technologies": [],
         "application_routes": [], "api_endpoints": [], "databases": [], "unknowns": [], "evidence_count": 0,
         "findings": {"potential_vulnerability": [{"title": "<para>evil</para>", "severity": "low", "evidence_ids": []}]},
         "architecture": {"stats": {"nodes": 0, "edges": 0}, "trust_boundaries": []}}
    pdf = to_pdf(c)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1000
    p = write_private(str(tmp_path / "r.pdf"), pdf)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600 and open(p, "rb").read() == pdf


def test_second_factor_input_is_split_into_totp_or_recovery():
    from atlas_tui.domain import split_second_factor
    assert split_second_factor("123 456") == ("123456", None)
    assert split_second_factor("k7m2p-9xq4d") == (None, "k7m2p-9xq4d")
    assert split_second_factor("  ") == (None, None)


def test_login_body_sends_recovery_only_when_no_totp():
    seen = {}

    def h(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"data": {"access_token": "a", "refresh_token": "r", "user": {}}})
    asyncio.run(client(h).login("u", "p", None, "aaaaa-bbbbb"))
    assert seen["body"] == {"username": "u", "password": "p", "recovery_code": "aaaaa-bbbbb"}
    asyncio.run(client(h).login("u", "p", "123456", "aaaaa-bbbbb"))
    assert "recovery_code" not in seen["body"] and seen["body"]["totp_code"] == "123456"
