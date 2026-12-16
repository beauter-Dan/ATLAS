"""Terminal UI for the discovery strategies, driven against the seeded in-process demo backend."""
import json

from textual.widgets import Button, DataTable, Input, Select, TextArea

from atlas_tui.api import ApiClient
from atlas_tui.app import AtlasApp, MainScreen
from atlas_tui.fmt import safe
from atlas_tui.ui import ConfirmScreen, FormScreen
from conftest import run, sign_in
from test_ui import make, plain

PW = "SyntheticPass123!"


async def client_for(backend, user):
    transport, url = backend
    c = ApiClient(url, transport=transport)
    await c.login(user, PW)
    return c


async def wait_for(pilot, cond, tries=60, step=0.15):
    for _ in range(tries):
        await pilot.pause(step)
        if cond():
            return True
    return False


async def open_ops(app, pilot):
    await app.goto("assessments")
    await pilot.pause(1.2)
    v = app.screen.query_one("#v-assessments")
    v.query_one("#search", Input).value = "status:active"                      # the demo also has a completed 'previous quarter' assessment
    await pilot.pause(0.4)
    assert v.current and v.current["status"] == "active"
    v.action_ops()
    await pilot.pause(0.8)
    return app.screen


def test_demo_data_covers_every_strategy_and_hypotheses_show_evidence_both_ways(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(140, 40)) as pilot:
            await sign_in(app, pilot)
            await app.goto("hypotheses"); await pilot.pause(1.2)
            v = app.screen.query_one("#v-hypotheses")
            assert {"rule", "cross_layer", "state_machine", "historical", "known_vulnerability"} <= {r["strategy"] for r in v.rows}
            v.query_one("#search", Input).value = "strategy:cross_layer"
            await pilot.pause(0.3)
            assert v.shown and all(r["strategy"] == "cross_layer" for r in v.shown)
            text = plain(v.detail(v.shown[0]))
            assert "Strategy" in text and "Evidence for" in text and "Evidence against" in text and "Only a human-classified finding" in text
            assert v.check_action("resolve", ())                                                      # analysts can record outcomes
            v.query_one("#search", Input).value = ""
            v.query_one("#search", Input).value = "strategy:known_vulnerability"
            await pilot.pause(0.3)
            assert "SYNTH-2026-0001" in v.shown[0]["title"] and v.shown[0]["confidence"] == "low"
    run(go())


def test_security_properties_view_and_recording_a_result(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(140, 40)) as pilot:
            await sign_in(app, pilot)
            await app.goto("invariants"); await pilot.pause(1.2)
            v = app.screen.query_one("#v-invariants")
            assert len(v.rows) >= 5 and {r["state"] for r in v.rows} <= {"untested", "holds", "violated", "inconclusive"}
            v.query_one("#search", Input).value = "category:consistency"
            await pilot.pause(0.3)
            assert v.shown
            target = v.shown[0]
            v.action_resolve(); await pilot.pause(0.8)
            assert isinstance(app.screen, FormScreen)
            app.screen.query_one("#f-state").value = "inconclusive"
            app.screen.query_one("#f-rationale").text = "reviewed handlers; middleware unclear"
            app.screen.action_submit()
            assert await wait_for(pilot, lambda: not isinstance(app.screen, FormScreen))
            await pilot.pause(1.0)
            got = next(r for r in v.rows if r["id"] == target["id"])
            assert got["state"] == "inconclusive" and "middleware" in got["rationale"]
            # a violation without evidence is refused by the form before anything is sent
            v.action_resolve(); await pilot.pause(0.8)
            app.screen.query_one("#f-state").value = "violated"
            app.screen.query_one("#f-rationale").text = "x"
            app.screen.action_submit(); await pilot.pause(0.3)
            assert isinstance(app.screen, FormScreen) and "needs at least one evidence" in str(app.screen.query_one("#e-evidence").render())
            await pilot.press("escape")
    run(go())


def test_access_differential_end_to_end_through_the_ui(backend):
    """Plan in the UI (two-step form), approve as a different person, run, and see verdicts flow into properties, hypotheses and metrics."""
    async def go():
        approver = await client_for(backend, "approver2")
        app = make(backend)
        async with app.run_test(size=(140, 45)) as pilot:
            await sign_in(app, pilot)
            await app.goto("experiments"); await pilot.pause(1.2)
            v = app.screen.query_one("#v-experiments")
            before = {r["id"] for r in v.rows}
            v.action_new(); await pilot.pause(0.8)
            assert isinstance(app.screen, FormScreen)
            app.screen.query_one("#f-assessment").value = next(a["id"] for a in await app.api.list_all("/assessments") if a["status"] == "active")
            app.screen.query_one("#f-type").value = "access_differential"
            app.screen.action_submit(); await pilot.pause(1.5)
            assert isinstance(app.screen, FormScreen) and "step 2" in app.screen.title_text
            app.screen.query_one("#f-owner").value = "user-a"
            app.screen.query_one("#f-other").value = "user-b"
            app.screen.query_one("#f-url").value = "https://example.test/orders/1002"
            app.screen.action_submit()
            assert await wait_for(pilot, lambda: not isinstance(app.screen, FormScreen))
            await pilot.pause(1.2)
            new = [r for r in v.rows if r["id"] not in before]
            assert len(new) == 1 and new[0]["experiment_type"] == "access_differential" and new[0]["status"] == "draft"
            eid = new[0]["id"]
            # same person cannot approve; another approver can; nothing runs before approval
            await app.api.post(f"/experiments/{eid}/submit")
            await approver.post(f"/experiments/{eid}/approve")
            v.action_reload(); await pilot.pause(1.2)
            v.query_one("#search", Input).value = "status:approved"
            await pilot.pause(0.3)
            cur = next(r for r in v.shown if r["id"] == eid)
            v.query_one("#table", DataTable).move_cursor(row=v.shown.index(cur)); await pilot.pause(0.3)
            assert v.check_action("act", ("run",))
            v.action_act("run"); await pilot.pause(0.8)
            assert isinstance(app.screen, ConfirmScreen)                                              # explicit confirmation names what will be sent
            assert "credential" in plain(app.screen.body).lower() and "3 read-only request" in plain(app.screen.body)
            app.screen.query_one("#ok").press()
            assert await wait_for(pilot, lambda: not isinstance(app.screen, ConfirmScreen))
            assert await wait_for(pilot, lambda: next(r for r in v.rows if r["id"] == eid)["status"] == "completed", tries=240, step=0.25)     # rate-limited: 3 requests, 5 s apart
            done = next(r for r in v.rows if r["id"] == eid)
            assert done["status"] == "completed" and done["result"]["verdict"] == "violated"        # /orders/1002 is deliberately unprotected in the demo
            v.query_one("#search", Input).value = "status:completed"
            await pilot.pause(0.3)
            v.query_one("#table", DataTable).move_cursor(row=[r["id"] for r in v.shown].index(eid)); await pilot.pause(0.3)
            text = plain(v.detail(v.current))
            assert "violated" in text and "same content as the owner" in text and "credentials are never stored" in text and "synthetic-token" not in text
            await app.goto("metrics"); await pilot.pause(1.5)
            m = app.screen.query_one("#v-metrics")
            assert m.data["invariants"]["by_state"]["violated"] >= 1 and m.data["invariants"]["coverage"] > 0
            shown = plain(m.rendered)
            assert "Security-property coverage" in shown and "By strategy" in shown and "Finding quality" in shown
    run(go())


def test_operations_strategies_comparison_and_history(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 50)) as pilot:
            await sign_in(app, pilot)
            ops = await open_ops(app, pilot)
            ops.query_one("TabbedContent").active = "t-strat"
            await pilot.pause(0.5)
            ops.query_one("#derive").press()
            assert await wait_for(pilot, lambda: "strat" in ops.results)
            assert "security propert" in plain(ops.results["strat"]) and "in total" in plain(ops.results["strat"])
            sel = ops.query_one("#prev", Select)
            assert await wait_for(pilot, lambda: len(sel._options) > 1)                                  # earlier assessment of the same target offered
            sel.value = next(v for _, v in sel._options if isinstance(v, str))
            ops.results.pop("strat")
            ops.query_one("#cmp").press()
            assert await wait_for(pilot, lambda: "strat" in ops.results)
            t = plain(ops.results["strat"])
            assert "Authentication no longer detected (1)" in t and "POST /orders/{}/cancel" in t
            ops.results.pop("strat")
            ops.query_one("#hist").press()
            assert await wait_for(pilot, lambda: "strat" in ops.results)
            assert "already known" in plain(ops.results["strat"])                                        # the seed already generated them: idempotent
            ops.results.pop("strat")
            ops.query_one("#match").press()
            assert await wait_for(pilot, lambda: "strat" in ops.results)
            assert "0 new known-vulnerability" in plain(ops.results["strat"])
            ops.query_one("#wf-path", Input).value = "/nonexistent/wf.json"
            ops.results.pop("strat")
            ops.query_one("#wf").press()
            assert await wait_for(pilot, lambda: "strat" in ops.results)
            assert "File not found" in plain(ops.results["strat"])
    run(go())


def test_test_accounts_are_write_only_in_the_ui(backend, tmp_path):
    secret = "ui-secret-token-ZZZZ99998888"

    async def go():
        app = make(backend)
        async with app.run_test(size=(120, 50)) as pilot:
            await sign_in(app, pilot, "approver1")
            ops = await open_ops(app, pilot)
            ops.query_one("TabbedContent").active = "t-acct"
            await pilot.pause(0.6)
            assert ops.query_one("#acct-secret", Input).password is True                               # masked while typing
            assert await wait_for(pilot, lambda: "acct" in ops.results)
            listing = plain(ops.results["acct"])
            assert "user-a" in listing and "user-b" in listing and "synthetic-token" not in listing and "stored, hidden" in listing
            ops.query_one("#acct-label", Input).value = "user-c"
            ops.query_one("#acct-secret", Input).value = secret
            ops.query_one("#acct-res", TextArea).text = "https://example.test/orders/3003"
            ops.query_one("#acct_add").press()
            assert await wait_for(pilot, lambda: "user-c" in plain(ops.results.get("acct", "")))
            assert ops.query_one("#acct-secret", Input).value == ""                                     # cleared immediately
            assert secret not in plain(ops.results["acct"]) and secret not in app.export_screenshot()
            api = app.api
            rows = await api.list_all("/test-accounts", assessment_id=ops.a["id"])
            assert secret not in json.dumps(rows) and "credential_encrypted" not in json.dumps(rows)
            # remove it again (confirmation first)
            ops.query_one("#acct-del", Select).value = next(r["id"] for r in rows if r["label"] == "user-c")
            ops.query_one("#acct_del").press()
            await pilot.pause(0.6)
            assert isinstance(app.screen, ConfirmScreen)
            app.screen.query_one("#ok").press()
            assert await wait_for(pilot, lambda: "user-c" not in plain(ops.results.get("acct", "user-c")))
        app2 = make(backend)
        async with app2.run_test(size=(120, 50)) as pilot:                                               # an analyst cannot provision credentials
            await sign_in(app2, pilot, "analyst1")
            ops = await open_ops(app2, pilot)
            ops.query_one("TabbedContent").active = "t-acct"
            ops.query_one("#acct-label", Input).value = "user-d"
            ops.query_one("#acct-secret", Input).value = "another-secret-token-12345"
            ops.results.pop("acct", None)
            ops.query_one("#acct_add").press()
            assert await wait_for(pilot, lambda: "does not allow" in plain(ops.results.get("acct", "")))
    run(go())


def test_new_pages_are_usable_on_a_narrow_terminal(backend):
    async def go():
        app = make(backend)
        async with app.run_test(size=(62, 24)) as pilot:
            await sign_in(app, pilot)
            for key in ("invariants", "metrics", "hypotheses"):
                await app.goto(key); await pilot.pause(1.2)
                assert app.has_class("w-narrow")
                v = app.screen.query_one(f"#v-{key}")
                assert getattr(v, "error", None) is None
            h = app.screen.query_one("#v-hypotheses")
            cols = [c.label.plain for c in h.query_one("#table", DataTable).columns.values()]
            assert "Strategy" not in cols and "Hypothesis" in cols                                       # low-priority columns drop out
            m = app.screen.query_one("#v-metrics")
            await app.goto("metrics"); await pilot.pause(1.2)
            narrow = plain(m.rendered)
            assert "Finding quality" in narrow and "cross layer" in narrow.lower().replace("_", " ")      # compact per-strategy lines, no wide table
    run(go())


def test_report_export_includes_new_sections(backend, tmp_path):
    from atlas_tui.reportfmt import to_markdown, to_renderable
    async def go():
        c = await client_for(backend, "analyst1")
        rep = (await c.list_all("/reports"))[0]
        await c.post(f"/assessments/{rep['assessment_id']}/reports")
        rep = (await c.list_all("/reports"))[-1]
        md = to_markdown(rep["content"])
        assert "Security properties (invariants)" in md and "Effectiveness" in md and "cross layer" in md
        assert "Security properties" in plain(to_renderable(rep["content"]))
    run(go())
