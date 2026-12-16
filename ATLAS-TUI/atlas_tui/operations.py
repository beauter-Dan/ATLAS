"""Operations for one assessment: collection (sync or background job), source/schema analysis, architecture, hypotheses, AI analyst, report."""
from __future__ import annotations

import asyncio
import json
import os

from rich.console import Group
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, Footer, Input, Label, Select, SelectionList, Static, TabbedContent, TabPane, TextArea

from .api import ApiError
from .domain import ACCOUNT_KINDS, AGENTS, COLLECTORS, CONTACTS_TARGET, DB_TECHS, read_text_files
from .errors import describe
from .fmt import KIND, T, badge, bullets, heading, kv, note, safe, words
from .ui import ConfirmScreen, ask


RESULT_PANE = {"job": "collect", "jobstat": "collect", "derive": "strat", "match": "strat", "wf": "strat", "adv": "strat", "cmp": "strat", "hist": "strat",
               "acct_add": "acct", "acct_del": "acct", "acct_refresh": "acct"}
MAX_JSON = 1_000_000


def read_json_file(path: str):
    path = os.path.expanduser(path.strip())
    if not path or not os.path.isfile(path):
        raise ValueError(f"File not found: {path or '(empty path)'}")
    if os.path.getsize(path) > MAX_JSON:
        raise ValueError("The file is larger than 1 MB.")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        raise ValueError(f"Could not read JSON from {path}: {e}")


class OperationsScreen(Screen):
    BINDINGS = [Binding("escape", "close", "Back")]

    def __init__(self, assessment: dict):
        super().__init__()
        self.a = assessment
        self.busy = False
        self.jobs: list[str] = []
        self.results: dict[str, object] = {}

    @property
    def api(self):
        return self.app.api

    def compose(self) -> ComposeResult:
        a, t = self.a, self.a.get("_target") or {}
        yield Static(Text(f"Operations · {safe(a['name'])} · {a['status']}", style="bold"), id="ops-title")
        yield Static(T("Every action is checked by the server against your permission, the assessment status, the target's authorization and scope. Results are saved as evidence. "
                       "Only 'Collect' can contact a target."), classes="view-notice")
        with TabbedContent():
            with TabPane("Collect", id="t-collect"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Contacts the target (TLS/HTTP/API collectors)", "warn"))
                    if a["status"] != "active":
                        yield Static(Text("Collection is only available while the assessment is active.", style="bold yellow"))
                    yield Label("Hosts (one per line or comma separated; only hosts inside the permitted scope are contacted, the rest are skipped and listed)")
                    yield TextArea(t.get("base_domain", ""), id="hosts", classes="field-area")
                    yield Label("Collectors")
                    yield SelectionList(*[(f"{l} - {n}", k, True) for k, l, n, _ in COLLECTORS], id="collectors", classes="field-checks")
                    with Horizontal(classes="row-buttons"):
                        yield Button("Run collection now", id="collect", variant="primary")
                        yield Button("Queue background job", id="job")
                        yield Button("Check job status", id="jobstat")
                    yield Static("", id="r-collect", classes="result")
            with TabPane("Source code", id="t-source"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Local analysis only", "ok"))
                    yield Label("Label")
                    yield Input(t.get("name", ""), id="src-label")
                    yield Label("Path(s) to files or folders on this machine (comma separated). Only code you are authorized to analyze; nothing is executed.")
                    yield Input(placeholder="./src, ~/code/app.py", id="src-paths")
                    yield Button("Analyze source", id="source", variant="primary")
                    yield Static("", id="r-source", classes="result")
            with TabPane("Database schema", id="t-schema"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Local analysis only", "ok"))
                    yield Label("Schema name")
                    yield Input(id="sch-name")
                    yield Label("Path to a .sql file (optional; otherwise paste SQL below)")
                    yield Input(id="sch-path")
                    yield Label("SQL (CREATE TABLE statements)")
                    yield TextArea("", id="sch-sql", classes="field-area")
                    yield Label("Database technology (blank if unknown; never guessed from the domain name)")
                    yield Select([(t or "Unknown", t) for t in DB_TECHS[1:]], id="sch-tech", prompt="Unknown", allow_blank=True)
                    yield Button("Analyze schema", id="schema", variant="primary")
                    yield Static("", id="r-schema", classes="result")
            with TabPane("Analysis", id="t-analysis"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Local analysis only", "ok"))
                    with Horizontal(classes="row-buttons"):
                        yield Button("Build architecture map", id="arch")
                        yield Button("Generate hypotheses", id="hyp")
                    yield Static("", id="r-arch", classes="result")
                    yield Label("AI analyst - may only restate evidence, infer or hypothesize; it can never confirm a finding. Unsupported statements are dropped. Secrets and personal data are redacted before anything is sent to a provider.")
                    yield Select([(l, k) for k, l in AGENTS], value="reconnaissance", id="agent", allow_blank=False)
                    yield Button("Run AI analysis", id="ai")
                    yield Static("", id="r-ai", classes="result")
            with TabPane("Strategies", id="t-strat"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Local analysis only: nothing here contacts a target", "ok"))
                    yield Label("Security properties: derive the things that should always hold from the routes, APIs and tables already collected")
                    with Horizontal(classes="row-buttons"):
                        yield Button("Derive security properties", id="derive")
                        yield Button("Match known advisories", id="match")
                    yield Label("Workflow model (JSON file: name, states, transitions with method and path). Compared with the routes found in source.")
                    yield Input(placeholder="./order-lifecycle.json", id="wf-path")
                    yield Button("Import workflow model", id="wf")
                    yield Label("Advisories (JSON file, approvers only: a list of advisory_id, product, ranges, summary, conditions). Supplied by you; nothing is downloaded.")
                    yield Input(placeholder="./advisories.json", id="adv-path")
                    yield Button("Import advisories", id="adv")
                    yield Label("History: compare with an earlier assessment of the same target and flag what got worse")
                    yield Select([], prompt="Choose an earlier assessment", id="prev", allow_blank=True)
                    with Horizontal(classes="row-buttons"):
                        yield Button("Show comparison", id="cmp")
                        yield Button("Generate hypotheses from changes", id="hist")
                    yield Static("", id="r-strat", classes="result")
            with TabPane("Test accounts", id="t-acct"):
                with VerticalScroll(classes="pane"):
                    yield Static(badge("Approvers only", "warn"))
                    yield Static(T("Designated test identities for access-differential experiments. The credential is stored encrypted, is write-only (never shown again), and is only sent to the designated "
                                   "resources of an experiment that a second person approved. Use synthetic test accounts, never real customers' credentials. Not available for production."))
                    yield Label("Label (e.g. user-a)")
                    yield Input(id="acct-label")
                    yield Label("Credential type")
                    yield Select([(l, k) for k, l in ACCOUNT_KINDS], value="bearer", id="acct-kind", allow_blank=False)
                    yield Label("Cookie or header name (not needed for bearer tokens)")
                    yield Input(id="acct-name")
                    yield Label("Credential value (hidden; cannot be viewed again)")
                    yield Input(id="acct-secret", password=True)
                    yield Label("Designated test resources this account owns, one URL per line (inside the permitted scope, no query strings)")
                    yield TextArea("", id="acct-res", classes="field-area")
                    with Horizontal(classes="row-buttons"):
                        yield Button("Add test account", id="acct_add", variant="primary")
                        yield Button("Refresh list", id="acct_refresh")
                    yield Label("Remove an account")
                    yield Select([], prompt="Choose an account", id="acct-del", allow_blank=True)
                    yield Button("Remove account", id="acct_del")
                    yield Static("", id="r-acct", classes="result")
            with TabPane("Report", id="t-report"):
                with VerticalScroll(classes="pane"):
                    yield Button("Generate report", id="report", variant="primary")
                    yield Static("", id="r-report", classes="result")
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._fill_pickers(), group="ops-init")

    async def _fill_pickers(self) -> None:
        try:
            same = [x for x in await self.api.list_all("/assessments") if x["target_id"] == self.a["target_id"] and x["id"] != self.a["id"]]
            self.query_one("#prev", Select).set_options([(f"{x['name']} ({x['status']})", x["id"]) for x in same])
        except ApiError:
            pass
        await self._list_accounts()

    async def _list_accounts(self) -> None:
        try:
            rows = await self.api.list_all("/test-accounts", assessment_id=self.a["id"])
        except ApiError as e:
            return self.out("acct", Text(describe(e), style="bold red"))
        self.query_one("#acct-del", Select).set_options([(r["label"], r["id"]) for r in rows])
        self.out("acct", Group(Text(f"{len(rows)} test account(s)", style="bold"), *[Text.assemble((r["label"], "bold"), f"  ({r['kind']})  credential: stored, hidden\n   ", T(", ".join(r["owns_resources"]) or "no designated resources", "dim")) for r in rows]))

    def action_close(self) -> None:
        self.dismiss(None)

    def out(self, key: str, renderable) -> None:
        self.results[key] = renderable
        self.query_one(f"#r-{key}", Static).update(renderable)

    def on_button_pressed(self, e: Button.Pressed) -> None:
        bid = e.button.id or ""
        if self.busy:
            return self.app.notify("Another operation is still running.", severity="warning")
        fn = getattr(self, f"do_{bid}", None)
        if fn:
            self.run_worker(self._guard(bid, fn), group="ops")

    async def _guard(self, key: str, fn) -> None:
        self.busy = True
        try:
            await fn()
        except ApiError as err:
            self.out(RESULT_PANE.get(key, key), Text(describe(err), style="bold red"))
            if err.code == "session_expired":
                return
        except ValueError as err:
            self.out(RESULT_PANE.get(key, key), Text(str(err), style="bold red"))
        finally:
            self.busy = False

    # ---- collect
    def _collect_inputs(self):
        hosts = [h for h in self.query_one("#hosts", TextArea).text.replace(",", " ").split() if h]
        cols = list(self.query_one("#collectors", SelectionList).selected)
        if not hosts or not cols:
            raise ValueError("Enter at least one host and choose at least one collector.")
        return hosts, cols

    async def _confirm_collect(self, hosts, cols, background: bool) -> bool:
        contacts = any(c in CONTACTS_TARGET for c in cols)
        body = Text.assemble(f"This will query {len(hosts)} host(s): {safe(', '.join(hosts[:5]))}{', …' if len(hosts) > 5 else ''}.\n",
                             ("The TLS/HTTP/API collectors send real requests to hosts that are inside scope." if contacts else "None of the selected collectors contact the target directly."),
                             "\nHosts outside the permitted scope are skipped and reported, never contacted." + ("\nThis runs later as a background job; authorization is re-checked when it executes." if background else ""))
        return bool(await ask(self.app, ConfirmScreen("Run collection?", body, "Queue job" if background else "Confirm collection", danger=contacts)))

    async def do_collect(self) -> None:
        hosts, cols = self._collect_inputs()
        if not await self._confirm_collect(hosts, cols, False):
            return
        self.out("collect", Text("Collecting…", style="dim italic"))
        r = await self.api.post(f"/assessments/{self.a['id']}/collect", {"hosts": hosts, "collectors": cols}, timeout=180)
        self.out("collect", self._collect_result(r))

    def _collect_result(self, r: dict):
        parts = [Text.assemble((f"{len(r['collected'])}", "bold"), " collected, ", (f"{len(r['skipped'])}", "bold"), " skipped, ", (f"{len(r['errors'])}", "bold"), " failed.")]
        if r["collected"]:
            parts.append(bullets([f"{c['host']}: {', '.join(c['collectors'])}" for c in r["collected"]]))
        if r["skipped"]:
            parts += [heading("Skipped (not contacted)"), bullets([f"{c['host']}: {c['reason']}" for c in r["skipped"]])]
        if r["errors"]:
            parts += [heading("Failed (nothing saved for these)"), bullets([f"{c['host']}: {c['error']}" for c in r["errors"]])]
        return Group(*parts)

    async def do_job(self) -> None:
        hosts, cols = self._collect_inputs()
        if not await self._confirm_collect(hosts, cols, True):
            return
        r = await self.api.post(f"/assessments/{self.a['id']}/collect/jobs", {"hosts": hosts, "collectors": cols})
        self.jobs.append(r["job_id"])
        self.out("collect", Group(Text(f"Queued job {r['job_id']}  (state: {r['state']})", style="bold"), Text("Use 'Check job status' to follow it. It is re-authorized when a worker picks it up.", style="dim")))

    async def do_jobstat(self) -> None:
        if not self.jobs:
            raise ValueError("No background job queued in this session.")
        lines: list = []
        for jid in self.jobs[-5:]:
            j = await self.api.get(f"/assessments/{self.a['id']}/collect/jobs/{jid}")
            lines.append(Text.assemble((jid[:8] + "  ", "dim"), (j["state"], "bold")))
            res = j.get("result")
            if res and res.get("status") == "completed":
                lines.append(self._collect_result(res["result"]))
            elif res:
                lines.append(Text(f"Rejected: {res.get('message', res.get('code', ''))}", style="bold red"))
        self.out("collect", Group(*lines))

    # ---- source / schema
    async def do_source(self) -> None:
        label, paths = self.query_one("#src-label", Input).value.strip(), [p for p in self.query_one("#src-paths", Input).value.split(",") if p.strip()]
        if not label or not paths:
            raise ValueError("Enter a label and at least one path.")
        files, skipped = await asyncio.to_thread(read_text_files, paths)
        if not files:
            raise ValueError("No readable text files found.")
        if not await ask(self.app, ConfirmScreen("Send source for static analysis?", f"{len(files)} file(s) will be sent to the ATLAS server. Nothing is executed." + (f"\nSkipped binary/oversized: {len(skipped)}" if skipped else ""), "Analyze")):
            return
        r = await self.api.post(f"/assessments/{self.a['id']}/internal/source", {"label": label, "files": files})
        self.out("source", kv(("Languages", ", ".join(f"{k} ({v})" for k, v in r["languages"].items()) or "None detected"), ("Frameworks", ", ".join(r["frameworks"]) or "None detected"),
                              ("Routes", str(r["route_count"])), ("Authentication", ", ".join(r["authentication_mechanisms"]) or "None detected"), ("Integrations", ", ".join(r["external_integrations"]) or "None detected")))

    async def do_schema(self) -> None:
        name, sql = self.query_one("#sch-name", Input).value.strip(), self.query_one("#sch-sql", TextArea).text
        path = self.query_one("#sch-path", Input).value.strip()
        if path:
            files, _ = await asyncio.to_thread(read_text_files, [path])
            sql = "\n".join(files.values())
            name = name or next(iter(files), "")
        if not sql.strip() or not name:
            raise ValueError("Enter a schema name and SQL (paste it or give a file path).")
        sel = self.query_one("#sch-tech", Select)
        r = await self.api.post(f"/assessments/{self.a['id']}/internal/schema", {"name": name, "sql": sql, "technology": None if sel.is_blank() else sel.value})
        self.out("schema", Text.assemble("Technology: ", (r["technology"], "bold"), f" (confidence {r['technology_confidence']}). Tables: {safe(', '.join(r['tables'])) or 'none found'}."))

    # ---- analysis
    async def do_arch(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/architecture/build")
        self.out("arch", Text(f"{r['new_relationships']} new relationship(s); {r['stats']['nodes']} assets, {r['stats']['edges']} links, {len(r['trust_boundaries'])} trust-boundary crossing(s). View them in Architecture."))

    async def do_hyp(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/hypotheses/generate")
        by = ", ".join(f"{words(k)} {v}" for k, v in r["by_strategy"].items()) or "none"
        self.out("arch", Text(f"{r['created']} new hypothesis(es) ({by}); {r['skipped_duplicates']} duplicate(s) skipped; {r['invariants_created']} new security propert(ies). Review them in Hypotheses."))

    async def do_ai(self) -> None:
        agent = self.query_one("#agent", Select).value
        self.out("ai", Text("Analyzing…", style="dim italic"))
        r = await self.api.post(f"/assessments/{self.a['id']}/ai/{agent}")
        st = [Text.assemble(badge(KIND.get(s["classification"], ("neutral", s["classification"]))[1], KIND.get(s["classification"], ("neutral",))[0]), " ", T(s["text"]), (f"  ({s['confidence']}{'; ' + safe(s['note']) if s.get('note') else ''})", "dim")) for s in r["statements"]]
        parts = [Text(f"{len(r['statements'])} statement(s) accepted, {len(r['rejected'])} rejected. Provider: {r['provider']}.", style="bold"), *st]
        if r["rejected"]:
            parts += [heading("Rejected"), *[Text.assemble(T(x["text"]), (f" - {safe(x['reason'])}", "dim")) for x in r["rejected"]]]
        self.out("ai", Group(*parts))

    async def do_report(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/reports")
        self.out("report", Text(f"Report {r['id'][:8]} created. Open it in Reports (o to read, e to export)."))

    # ---- strategies
    async def do_derive(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/invariants/derive")
        self.out("strat", Text(f"{r['created']} new security propert(ies); {r['total']} in total. See Security properties."))

    async def do_match(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/advisories/match")
        self.out("strat", Text(f"{r['created']} new known-vulnerability hypothesis(es); {r['skipped_duplicates']} already known. A version match is a question to verify, not a finding."))

    async def do_wf(self) -> None:
        d = await asyncio.to_thread(read_json_file, self.query_one("#wf-path", Input).value)
        if not isinstance(d, dict) or not {"name", "states", "transitions"} <= set(d):
            raise ValueError("The file must be a JSON object with name, states and transitions.")
        r = await self.api.post("/workflow-models", {"assessment_id": self.a["id"], "name": d["name"], "states": d["states"], "transitions": d["transitions"]})
        self.out("strat", Text(f"Workflow '{safe(r['name'])}' imported ({len(r['states'])} states, {len(r['transitions'])} transitions). Run 'Generate hypotheses' (Analysis tab) to compare it with the code."))

    async def do_adv(self) -> None:
        d = await asyncio.to_thread(read_json_file, self.query_one("#adv-path", Input).value)
        items = d["advisories"] if isinstance(d, dict) and "advisories" in d else d
        if not isinstance(items, list):
            raise ValueError("The file must be a JSON list of advisories (or an object with an 'advisories' list).")
        r = await self.api.post("/advisories/import", {"advisories": items})
        self.out("strat", Text(f"Imported: {r['created']} new, {r['updated']} updated. Now use 'Match known advisories'."))

    def _prev(self) -> str:
        sel = self.query_one("#prev", Select)
        if sel.is_blank():
            raise ValueError("Choose an earlier assessment first.")
        return str(sel.value)

    async def do_cmp(self) -> None:
        d = await self.api.get(f"/assessments/{self.a['id']}/compare", against=self._prev())
        names = {"routes_added": "Routes added", "routes_removed": "Routes removed", "auth_regressions": "Authentication no longer detected", "auth_improvements": "Authentication now detected",
                 "api_added": "API operations added", "api_removed": "API operations removed", "api_security_lost": "API security requirement dropped",
                 "technologies_added": "Technologies added", "technologies_removed": "Technologies removed", "assets_added": "Assets added", "assets_removed": "Assets removed",
                 "header_regressions": "Security headers lost"}
        parts = [Text(f"{safe(d['current']['name'])}  vs  {safe(d['previous']['name'])}", style="bold")]
        for k, label in names.items():
            parts += [heading(f"{label} ({len(d[k])})"), bullets(d[k], "None.")]
        self.out("strat", Group(*parts))

    async def do_hist(self) -> None:
        r = await self.api.post(f"/assessments/{self.a['id']}/analysis/historical", {"against": self._prev()})
        self.out("strat", Text(f"{r['created']} new hypothesis(es) from changes since the earlier assessment; {r['skipped_duplicates']} already known."))

    # ---- test accounts
    async def do_acct_refresh(self) -> None:
        await self._list_accounts()

    async def do_acct_add(self) -> None:
        label, kind = self.query_one("#acct-label", Input).value.strip(), self.query_one("#acct-kind", Select).value
        secret = self.query_one("#acct-secret", Input).value
        if not label or not secret:
            raise ValueError("Enter a label and the credential value.")
        res = [u.strip() for u in self.query_one("#acct-res", TextArea).text.splitlines() if u.strip()]
        name = self.query_one("#acct-name", Input).value.strip() or None
        await self.api.post("/test-accounts", {"assessment_id": self.a["id"], "label": label, "kind": kind, "credential_name": name, "value": secret, "owns_resources": res})
        self.query_one("#acct-secret", Input).value = ""          # the credential never stays on screen
        self.query_one("#acct-label", Input).value = ""
        await self._list_accounts()
        self.app.notify("Test account added. The credential is stored encrypted and cannot be viewed again.", timeout=8)

    async def do_acct_del(self) -> None:
        sel = self.query_one("#acct-del", Select)
        if sel.is_blank():
            raise ValueError("Choose an account to remove.")
        if not await ask(self.app, ConfirmScreen("Remove test account?", "Experiments that name it will fail. This cannot be undone.", "Remove", danger=True)):
            return
        await self.api.delete(f"/test-accounts/{sel.value}")
        await self._list_accounts()
