"""End-to-end terminal UI tests against an in-process ATLAS CORE (synthetic data, offline)."""
import pytest
from textual.widgets import DataTable, Input

from atlas_tui.app import AtlasApp, LoginScreen, MainScreen
from atlas_tui.views import registry
from atlas_tui.ui import ConfirmScreen, FormScreen
from conftest import run, sign_in


def plain(r) -> str:
    from rich.console import Console
    c = Console(record=True, width=120, file=open("/dev/null", "w"))
    c.print(r)
    return c.export_text()


def make(backend):
    transport, url = backend
    return AtlasApp(url, transport=transport, demo=True)


def test_login_wrong_password_then_success(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.screen.query_one("#u").value = "analyst1"
            app.screen.query_one("#p").value = "wrong-password-123"
            await pilot.press("enter")
            await pilot.pause(1.0)
            assert isinstance(app.screen, LoginScreen)
            assert "Incorrect username or password" in str(app.screen.query_one("#login-msg").render())
            assert app.screen.query_one("#p").value == ""           # password cleared after a failure
            await sign_in(app, pilot)
            assert isinstance(app.screen, MainScreen) and app.user["username"] == "analyst1"
    run(go())


@pytest.mark.parametrize("user,expect_admin", [("viewer1", False), ("analyst1", False), ("admin1", True)])
def test_every_visible_view_loads_without_error(backend, user, expect_admin):
    async def go():
        app = make(backend)
        async with app.run_test(size=(130, 40)) as pilot:
            await sign_in(app, pilot, user)
            keys = [r[1] for r in app.visible_nav()]
            assert ("users" in keys) == expect_admin and ("audit" in keys) == expect_admin
            for key in keys:
                await app.goto(key)
                await pilot.pause(0.9)
                v = app.screen.query_one(f"#v-{key}")
                assert v.loaded or key in ("dashboard", "architecture", "settings"), key
                assert getattr(v, "error", None) is None, key
            await app.goto("users") if expect_admin else None
    run(go())


def test_responsive_breakpoints_and_narrow_drilldown(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(140, 40)) as pilot:
            await sign_in(app, pilot)
            await app.goto("findings")
            await pilot.pause(1)
            v = app.screen.query_one("#v-findings")
            assert app.has_class("w-wide") and app.screen.query_one("#sidebar").display
            wide_cols = len(v.query_one("#table", DataTable).columns)
            await pilot.resize_terminal(100, 34)
            await pilot.pause(1.0)
            assert app.has_class("w-medium") and not app.screen.query_one("#sidebar").display
            assert v.query_one("#detail-pane").display                      # stacked list + detail
            await pilot.resize_terminal(62, 24)
            await pilot.pause(1.0)
            assert app.has_class("w-narrow") and app.has_class("h-short")
            assert len(v.query_one("#table", DataTable).columns) < wide_cols  # low-priority columns dropped
            assert not v.query_one("#detail-pane").display
            await pilot.press("enter")                                       # drill in
            await pilot.pause(0.3)
            assert v.has_class("-detail-open") and v.query_one("#detail-pane").display and not v.query_one("#table-wrap").display
            await pilot.press("escape")                                      # and back
            await pilot.pause(0.3)
            assert not v.has_class("-detail-open") and v.query_one("#table-wrap").display
            await pilot.press("m")                                           # menu overlay on small terminals
            await pilot.pause(0.2)
            assert app.screen.query_one("#sidebar").has_class("-open")
            await pilot.resize_terminal(140, 40)
            await pilot.pause(1.0)
            assert app.has_class("w-wide") and len(v.query_one("#table", DataTable).columns) == wide_cols
    run(go())


def test_role_gating_of_actions(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(130, 40)) as pilot:
            await sign_in(app, pilot, "viewer1")
            await app.goto("targets"); await pilot.pause(0.8)
            t = app.screen.query_one("#v-targets")
            assert not t.check_action("new", ()) and not t.check_action("edit", ())
            await app.goto("experiments"); await pilot.pause(0.8)
            assert not app.screen.query_one("#v-experiments").check_action("new", ())
    run(go())


def test_separation_of_duties_hides_own_approval(backend):
    """The requester must not see Approve/Reject for their own experiment."""
    async def go():
        app = make(backend)
        async with app.run_test(size=(130, 40)) as pilot:
            await sign_in(app, pilot, "approver1")
            a = next(x for x in await app.api.list_all("/assessments") if x["status"] == "active")
            e = await app.api.post("/experiments", {"assessment_id": a["id"], "experiment_type": "http_status_check", "parameters": {"url": "https://example.test/"},
                                                    "rate_limit_per_minute": 6, "max_requests": 1, "rollback_plan": "read-only"})
            await app.api.post(f"/experiments/{e['id']}/submit")
            await app.goto("experiments"); await pilot.pause(1)
            v = app.screen.query_one("#v-experiments")
            v.query_one("#search", Input).value = "status:pending_approval"
            await pilot.pause(0.3)
            assert v.current and v.current["id"] == e["id"]
            assert not v.check_action("act", ("approve",)) and not v.check_action("act", ("reject",))
        app2 = make(backend)
        async with app2.run_test(size=(130, 40)) as pilot:
            await sign_in(app2, pilot, "approver2")
            await app2.goto("experiments"); await pilot.pause(1)
            v = app2.screen.query_one("#v-experiments")
            v.query_one("#search", Input).value = "status:pending_approval"
            await pilot.pause(0.3)
            assert v.check_action("act", ("approve",))                          # a different approver may approve
    run(go())


def test_untrusted_text_cannot_inject_markup_or_escapes(backend):
    async def go():
        app = make(backend)
        evil = "[bold red]FAKE[/] \x1b]0;pwned\x07\x1b[2J hidden"
        async with app.run_test(size=(140, 40)) as pilot:
            await sign_in(app, pilot)
            a = next(x for x in await app.api.list_all("/assessments") if x["status"] == "active")
            await app.api.post("/observations", {"assessment_id": a["id"], "category": "http_response_metadata", "description": evil, "kind": "direct_observation",
                                                 "evidence_reference": "test", "collection_source": "test", "confidence": "low"})
            await app.goto("recon"); await pilot.pause(1.2)
            v = app.screen.query_one("#v-recon")
            hit = next(r for r in v.rows if "FAKE" in (r.get("description") or ""))
            v.query_one("#search", Input).value = "FAKE"
            await pilot.pause(0.3)
            row = v.query_one("#table", DataTable).get_row_at(0)
            plain = row[0].plain
            assert "[bold red]FAKE[/]" in plain and "\x1b" not in plain and "\x07" not in plain      # literal text, no escapes
            assert "\x1b" not in app.export_screenshot()
    run(go())


def test_operations_collect_skips_out_of_scope_hosts(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 45)) as pilot:
            await sign_in(app, pilot)
            await app.goto("assessments"); await pilot.pause(1)
            v = app.screen.query_one("#v-assessments")
            assert v.check_action("ops", ())
            v.action_ops(); await pilot.pause(0.5)
            ops = app.screen
            ops.query_one("#hosts").text = "outside.invalid"
            ops.query_one("#collect").press()
            await pilot.pause(0.5)
            assert isinstance(app.screen, ConfirmScreen)                         # nothing is sent before an explicit confirmation
            app.screen.query_one("#ok").press()
            for _ in range(40):
                await pilot.pause(0.2)
                if "skipped" in plain(ops.results.get("collect", "")):
                    break
            text = plain(ops.results["collect"])
            assert "1 skipped" in text and "outside.invalid" in text
            await pilot.press("escape"); await pilot.pause(0.3)
    run(go())


def test_forms_validate_before_submit(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await sign_in(app, pilot)
            await app.goto("targets"); await pilot.pause(0.8)
            app.screen.query_one("#v-targets").action_new()
            await pilot.pause(0.4)
            assert isinstance(app.screen, FormScreen)
            app.screen.action_submit()                                          # empty required fields
            await pilot.pause(0.2)
            assert isinstance(app.screen, FormScreen) and "required" in str(app.screen.query_one("#e-name").render())
            await pilot.press("escape"); await pilot.pause(0.2)
            assert isinstance(app.screen, MainScreen)
    run(go())


def test_architecture_map_and_boundary_filter(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(130, 40)) as pilot:
            await sign_in(app, pilot)
            await app.goto("architecture"); await pilot.pause(1.5)
            v = app.screen.query_one("#v-architecture")
            assert v.graph and v.graph["stats"]["nodes"] > 0
            n_all = len(list(v.query_one("#tree").root.children))
            v.action_boundary(); await pilot.pause(0.2)
            tree = v.query_one("#tree")
            labels = [str(n.label) for z in tree.root.children for n in z.children]
            assert labels and len(labels) < v.graph["stats"]["nodes"]           # only assets with boundary-crossing links remain
    run(go())


def test_admin_user_and_audit_views(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(130, 40)) as pilot:
            await sign_in(app, pilot, "admin1")
            await app.goto("users"); await pilot.pause(1)
            u = app.screen.query_one("#v-users")
            assert {r["username"] for r in u.rows} >= {"admin1", "analyst1", "viewer1"} and u.check_action("new", ())
            await app.goto("audit"); await pilot.pause(1.2)
            a = app.screen.query_one("#v-audit")
            assert a.rows and all("_actor" in r for r in a.rows)
    run(go())


def test_sign_out_returns_to_login_and_drops_tokens(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await sign_in(app, pilot)
            await app.action_logout(); await pilot.pause(0.5)
            assert isinstance(app.screen, LoginScreen) and not app.api.has_session and app.user is None
    run(go())


def test_sign_in_with_a_recovery_code_and_codes_are_single_use(backend):
    from app.core.security import _hotp, totp_step
    from atlas_tui.views.system import SettingsView
    from atlas_tui.api import ApiClient
    transport, url = backend

    async def go():
        admin = ApiClient(url, transport=transport)
        await admin.login("admin1", "SyntheticPass123!")
        await admin.post("/auth/users", {"username": "mfa-user", "password": "Another-Strong-Pass-77", "role": "viewer"})
        me = ApiClient(url, transport=transport)
        await me.login("mfa-user", "Another-Strong-Pass-77")
        secret = (await me.post("/auth/mfa/enroll"))["secret"]
        codes = (await me.post("/auth/mfa/activate", {"code": _hotp(secret, totp_step())}))["recovery_codes"]
        assert len(codes) == 10

        app = make(backend)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.screen.query_one("#u").value = "mfa-user"
            app.screen.query_one("#p").value = "Another-Strong-Pass-77"
            await pilot.press("enter")
            await pilot.pause(1.2)
            assert isinstance(app.screen, LoginScreen) and app.screen.query_one("#t").display      # second factor requested
            app.screen.query_one("#p").value = "Another-Strong-Pass-77"
            app.screen.query_one("#t").value = codes[0].upper()
            await pilot.press("enter")
            for _ in range(60):
                await pilot.pause(0.15)
                if isinstance(app.screen, MainScreen) and app.current_key:
                    break
            assert isinstance(app.screen, MainScreen) and app.user["username"] == "mfa-user"
            await app.goto("settings"); await pilot.pause(1.2)
            st = app.screen.query_one("#v-settings", SettingsView)
            # the codes are shown once, in a viewer, never written anywhere by default
            app.run_worker(st._show_codes(codes)); await pilot.pause(0.5)
            from atlas_tui.ui import TextScreen
            assert isinstance(app.screen, TextScreen)
            await pilot.press("escape"); await pilot.pause(0.3)
            await app.action_logout(); await pilot.pause(0.5)
            app.screen.query_one("#u").value = "mfa-user"
            app.screen.query_one("#p").value = "Another-Strong-Pass-77"
            app.screen.query_one("#t").value = codes[0]                                                # already used
            await pilot.press("enter")
            await pilot.pause(1.5)
            assert isinstance(app.screen, LoginScreen) and "not accepted" in str(app.screen.query_one("#login-msg").render())
    run(go())
