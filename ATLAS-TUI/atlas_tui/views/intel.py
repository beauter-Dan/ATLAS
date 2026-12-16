"""Read-only intelligence views. All text from targets/evidence is rendered as plain, sanitized text."""
from __future__ import annotations

from rich.console import Group
from rich.text import Text
from textual.binding import Binding

from ..api import ApiError
from ..data import with_names
from ..domain import RECON_CATEGORIES, SCOPE_STATES, day, when
from ..errors import describe
from ..fmt import CONF, KIND, SCOPE, SENS, VERIF, T, badge, block, bullets, cell, heading, kv, note, words
from .base import Col, ListDetailView

SCOPE_LABEL = dict(SCOPE_STATES)
conf = lambda r: badge(r["confidence"], CONF.get(r["confidence"], "neutral"))
verif = lambda r: badge(r["verification_status"], VERIF.get(r["verification_status"], "neutral"))


class ReconView(ListDetailView):
    title = "Reconnaissance"
    notice = "Collected from hosts inside the permitted scope (or public third-party records). Evidence text comes from the target and is shown as received."
    search_label = "Search observations"
    filters = {"type": lambda r: r["_type"], "category": lambda r: r.get("category", ""), "verification": lambda r: r.get("verification_status", ""), "assessment": lambda r: r["_assessment"]}
    empty_title = "No reconnaissance data yet"
    empty_hint = "Run collection from an assessment (Operations)."
    columns = [Col("d", "Observation", 0, render=lambda r: r.get("description") or r.get("name")), Col("c", "Category", 90, render=lambda r: words(r.get("category"))),
               Col("conf", "Confidence", 70, render=conf), Col("v", "Verification", 100, render=lambda r: verif(r) if r["_type"] == "observation" else Text("-"))]

    async def fetch(self):
        obs = [dict(o, _type="observation") for o in await with_names(self.api, "/observations") if o["category"] in RECON_CATEGORIES and o["kind"] in ("direct_observation", "confirmed")]
        tech = [dict(t, _type="technology", description=f"{t['name']} {t.get('version') or ''}".strip()) for t in await with_names(self.api, "/technologies")]
        return obs + tech

    def detail(self, r):
        if r["_type"] == "technology":
            return block(Text(r["description"], style="bold"), kv(("Type", "technology fingerprint"), ("Category", words(r["category"])), ("Version", r.get("version") or "Not disclosed"),
                         ("Confidence", conf(r)), ("Assessment", r["_assessment"]), ("Evidence", r.get("evidence_id"))),
                         note("Fingerprints are inferred from response headers and page content; a disclosed version can differ from what is really installed."))
        return block(T(r["description"]), kv(("Category", words(r["category"])), ("Kind", words(r["kind"])), ("Source", r["collection_source"]), ("Reference", r["evidence_reference"]),
                     ("Confidence", conf(r)), ("Verification", verif(r)), ("Collected", when(r["timestamp"])), ("Assessment", r["_assessment"]), ("Evidence", r.get("evidence_id"))))


class AssetsView(ListDetailView):
    title = "Asset inventory"
    notice = "Finding an asset never authorizes it. Only a scope rule written by a person makes an asset authorized; discovered assets are never contacted."
    search_label = "Search assets"
    filters = {"scope": lambda r: r["scope_state"], "type": lambda r: r["asset_type"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No assets visible to you"
    empty_hint = "Assets appear after collection."
    columns = [Col("value", "Asset", 0), Col("t", "Type", 60, render=lambda r: words(r["asset_type"])),
               Col("s", "Scope status", 0, render=lambda r: badge(SCOPE_LABEL.get(r["scope_state"], r["scope_state"]), SCOPE.get(r["scope_state"], "neutral"))),
               Col("src", "Found by", 110, render=lambda r: words(r["discovery_source"])), Col("a", "Assessment", 120, render=lambda r: r["_assessment"])]

    async def fetch(self):
        return await with_names(self.api, "/assets")

    def detail(self, r):
        return block(Text(r["value"], style="bold"), kv(("Type", words(r["asset_type"])), ("Scope status", badge(SCOPE_LABEL.get(r["scope_state"], r["scope_state"]), SCOPE.get(r["scope_state"], "neutral"))),
                     ("Found by", words(r["discovery_source"])), ("Assessment", r["_assessment"]), ("Added", when(r["created_at"]))),
                     note("Discovered assets are not authorized and are never contacted." if r["scope_state"] == "discovered" else "Scope status is computed by the server from the scope rules."))


class AppsView(ListDetailView):
    title = "Applications"
    notice = "'Not detected' means static analysis saw no authentication check near the route. It does NOT mean the route is unauthenticated: middleware or a gateway may enforce it."
    search_label = "Search routes"
    filters = {"method": lambda r: r["method"], "framework": lambda r: r.get("framework") or "unknown", "auth": lambda r: _auth_key(r["auth_required"]), "assessment": lambda r: r["_assessment"]}
    empty_title = "No routes yet"
    empty_hint = "Analyze source code from an assessment (Operations)."
    columns = [Col("method", "Method", 0, width=8), Col("path", "Route", 0), Col("auth", "Authentication", 0, render=lambda r: _auth_badge(r["auth_required"])),
               Col("fw", "Framework", 100, render=lambda r: r.get("framework") or "Unknown"), Col("src", "Source", 115, render=lambda r: _src(r))]

    async def fetch(self):
        return await with_names(self.api, "/application-routes")

    def detail(self, r):
        return block(Text(f"{r['method']} {r['path']}", style="bold"), kv(("Authentication", _auth_badge(r["auth_required"])), ("Framework", r.get("framework") or "Unknown"), ("Source", _src(r)),
                     ("Assessment", r["_assessment"]), ("Evidence", r.get("evidence_id"))),
                     note("auth_required is unknown (null) when no check was detected; treat it as a question to verify."))


def _auth_key(v):
    return "seen" if v is True else "none" if v is False else "unknown"


def _auth_badge(v):
    return badge("Auth check seen", "ok") if v is True else badge("No auth", "danger") if v is False else badge("Not detected", "neutral")


def _src(r):
    return f"{r.get('source_file') or ''}{(':' + str(r['line'])) if r.get('line') else ''}"


class ApisView(ListDetailView):
    title = "APIs"
    notice = "From API descriptions the target publishes. No declared security requirement may just mean under-documented: a question to verify, not a finding."
    search_label = "Search endpoints"
    filters = {"method": lambda r: r["method"], "security": lambda r: "declared" if r.get("auth_scheme") else "none", "assessment": lambda r: r["_assessment"]}
    empty_title = "No documented APIs yet"
    empty_hint = "Run collection with the 'Public API descriptions' collector."
    columns = [Col("method", "Method", 0, width=8), Col("path", "Endpoint", 0), Col("sec", "Security", 0, render=lambda r: badge("Declared", "ok") if r.get("auth_scheme") else badge("None declared", "warn")),
               Col("desc", "Description", 100, render=lambda r: r.get("description") or "")]

    async def fetch(self):
        return await with_names(self.api, "/apis")

    def detail(self, r):
        return block(Text(f"{r['method']} {r['path']}", style="bold"), kv(("Security", r.get("auth_scheme") or "None declared"), ("Documented", "yes" if r.get("documented") else "no"),
                     ("Description", r.get("description")), ("Assessment", r["_assessment"]), ("Evidence", r.get("evidence_id"))))


class DatabasesView(ListDetailView):
    title = "Databases"
    notice = "Technology is never assumed from a domain name: it is declared by the analyst or inferred from SQL syntax (low confidence)."
    search_label = "Search schemas"
    filters = {"technology": lambda r: r["technology"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No schemas yet"
    empty_hint = "Analyze a database schema from an assessment (Operations)."
    columns = [Col("name", "Schema", 0), Col("tech", "Technology", 0, render=lambda r: f"{r['technology']} ({'declared' if r['technology_confidence'] == 'high' else 'inferred'})"),
               Col("a", "Assessment", 100, render=lambda r: r["_assessment"])]

    def __init__(self, **kw):
        super().__init__(**kw)
        self._tables: dict[str, object] = {}

    async def fetch(self):
        self._tables.clear()
        return await with_names(self.api, "/databases")

    async def _load_tables(self, sid: str) -> None:
        try:
            self._tables[sid] = await self.api.get(f"/databases/{sid}/tables")
        except ApiError as e:
            self._tables[sid] = e
        self.refresh_detail()

    def detail(self, r):
        head = kv(("Technology", r["technology"]), ("Confidence", badge("declared" if r["technology_confidence"] == "high" else "inferred from SQL syntax", CONF.get(r["technology_confidence"], "neutral"))),
                  ("Source", r["source"]), ("Assessment", r["_assessment"]))
        t = self._tables.get(r["id"])
        if t is None:
            self._tables[r["id"]] = ()
            self.run_worker(self._load_tables(r["id"]), group="tables")
            return block(Text(r["name"], style="bold"), head, Text("Loading tables…", style="dim italic"))
        if isinstance(t, ApiError):
            return block(Text(r["name"], style="bold"), head, Text(describe(t), style="bold red"))
        if t == ():
            return block(Text(r["name"], style="bold"), head, Text("Loading tables…", style="dim italic"))
        if not t:
            return block(Text(r["name"], style="bold"), head, Text("No tables were parsed.", style="dim"))
        out = []
        for x in t:
            cols = [Text.assemble(f"  {c['name']} {c['type']}{'' if c.get('nullable') else ' not null'} ", badge(c["sensitivity"], SENS.get(c["sensitivity"], "neutral")) if c.get("sensitivity") not in (None, "internal") else Text("")) for c in x["columns"]]
            fks = [T(f"  {', '.join(f['columns'])} → {f['ref_table']}({', '.join(f['ref_columns'])})") for f in x["foreign_keys"]]
            out.append(Group(Text.assemble((x["name"] + "  ", "bold"), badge(x["sensitivity"], SENS.get(x["sensitivity"], "neutral"))), *cols,
                             T("  primary key: " + (", ".join(x["primary_key"]) or "-"), "dim"), *fks, T("  owner columns: " + (", ".join(x["ownership_columns"]) or "-"), "dim")))
        return block(Text(r["name"], style="bold"), head, heading("Tables"), *out)


class EvidenceView(ListDetailView):
    title = "Evidence"
    notice = "Evidence is immutable. People can verify or dispute it; confirming a vulnerability needs at least one verified item. Text is untrusted input."
    search_label = "Search evidence"
    filters = {"verification": lambda r: r["verification_status"], "category": lambda r: r["category"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No evidence visible to you"
    empty_hint = "Evidence is created by collectors, analyzers and experiments."
    columns = [Col("d", "Description", 0, render=lambda r: r["description"]), Col("c", "Category", 90, render=lambda r: words(r["category"])), Col("conf", "Confidence", 70, render=conf),
               Col("v", "Verification", 0, render=verif)]
    BINDINGS = ListDetailView.BINDINGS + [Binding("v", "verify", "Verify"), Binding("x", "dispute", "Dispute")]

    def check_action(self, action, parameters):
        if action in ("verify", "dispute"):
            r = self.current
            return bool(r) and self.can("analyst") and r["verification_status"] != ("verified" if action == "verify" else "disputed")
        return True

    def row_changed(self, row):
        self.refresh_bindings()

    async def fetch(self):
        return await with_names(self.api, "/evidence")

    def detail(self, r):
        return block(T(r["description"]), kv(("Category", words(r["category"])), ("Source", r["collection_source"]), ("Reference", r["reference"]), ("Confidence", conf(r)),
                     ("Verification", verif(r)), ("Collected", when(r["timestamp"])), ("Assessment", r["_assessment"]), ("Evidence id", r["id"]), ("Content hash", r["content_hash"])))

    def _set(self, status: str):
        r = self.current
        if r:
            async def go():
                await self.api.post(f"/evidence/{r['id']}/verify", {"status": status})
                self.app.notify(f"Evidence marked {status}.")
            self.run(go())

    def action_verify(self):
        self._set("verified")

    def action_dispute(self):
        self._set("disputed")


class AnalysisView(ListDetailView):
    title = "AI analysis"
    notice = "AI output is never evidence and never a finding: it can only restate evidence, infer from it, or propose hypotheses. Direct observations are in Reconnaissance."
    search_label = "Search analysis"
    filters = {"kind": lambda r: r["kind"], "verification": lambda r: r["verification_status"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No analysis recorded yet"
    empty_hint = "Run an AI analyst from an assessment (Operations). With the offline provider only direct observations are produced, which are not listed here."
    columns = [Col("k", "Kind", 0, width=12, render=lambda r: badge(KIND.get(r["kind"], ("neutral", r["kind"]))[1], KIND.get(r["kind"], ("neutral",))[0])),
               Col("d", "Statement", 0, render=lambda r: r["description"]), Col("conf", "Confidence", 80, render=conf), Col("v", "Verification", 110, render=verif)]

    async def fetch(self):
        return [o for o in await with_names(self.api, "/observations") if o["kind"] not in ("direct_observation", "confirmed")]

    def detail(self, r):
        k = KIND.get(r["kind"], ("neutral", r["kind"]))
        return block(badge(k[1], k[0]), T(r["description"]), kv(("Analyst", words(r["category"]).replace("ai ", "")), ("Source", r["collection_source"]),
                     ("Evidence", r["evidence_reference"] or "no supporting evidence"), ("Confidence", conf(r)), ("Verification", verif(r)), ("Assessment", r["_assessment"])))
