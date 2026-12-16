"""Security properties (invariants) and effectiveness metrics."""
from __future__ import annotations

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.widgets import Select, Static

from ..api import ApiError
from ..data import with_names
from ..fmt import INV, T, badge, bar, block, bullets, heading, kv, note, safe, words
from ..ui import F, FormScreen, ask
from .base import Col, DataView, ListDetailView

CATEGORY = {"authentication": "Authentication", "authorization_ownership": "Ownership / authorization", "data_exposure": "Data exposure",
            "state_machine": "State machine", "consistency": "Consistency across operations"}


class InvariantsView(ListDetailView):
    title = "Security properties"
    notice = ("Properties that should always hold (for example: only the owner can read a record). The state records what testing or review established. "
              "AI never sets it; a violation needs evidence.")
    search_label = "Search properties"
    filters = {"state": lambda r: r["state"], "category": lambda r: r["category"], "origin": lambda r: r["origin"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No security properties yet"
    empty_hint = "Run 'Derive security properties' or 'Generate hypotheses' in an assessment's Operations (Strategies)."
    columns = [Col("s", "State", 0, width=14, render=lambda r: badge(r["state"], INV.get(r["state"], "neutral"))), Col("st", "Property", 0, render=lambda r: r["statement"]),
               Col("c", "Category", 110, render=lambda r: CATEGORY.get(r["category"], r["category"])), Col("a", "Assessment", 130, render=lambda r: r["_assessment"])]
    BINDINGS = ListDetailView.BINDINGS + [Binding("s", "resolve", "Record result")]

    def check_action(self, action, parameters):
        return bool(self.current) and self.can("analyst") if action == "resolve" else True

    async def fetch(self):
        order = {"violated": 0, "inconclusive": 1, "untested": 2, "holds": 3}
        return sorted(await with_names(self.api, "/invariants"), key=lambda r: (order.get(r["state"], 9), r["key"]))

    def detail(self, r):
        return block(T(r["statement"]), badge(r["state"], INV.get(r["state"], "neutral")),
                     kv(("Category", CATEGORY.get(r["category"], r["category"])), ("Subject", r["subject"]), ("Origin", words(r["origin"])), ("Assessment", r["_assessment"]),
                        ("Rationale", r.get("rationale") or None)),
                     heading("Why this property exists"), bullets([e[:8] for e in r["basis_evidence_ids"]], "No evidence ids."),
                     heading("Evidence from testing"), bullets([e[:8] for e in r["result_evidence_ids"]], "Not tested yet."),
                     note("Test it with an access-differential experiment (Experiments), or record a result from your own review (s)."))

    def action_resolve(self) -> None:
        r = self.current
        async def go():
            ev = await self.api.list_all("/evidence", assessment_id=r["assessment_id"])
            opts = [(f"[{e['verification_status']}] {safe(e['description'])[:70]} ({e['id'][:8]})", e["id"]) for e in ev]
            def validate(v):
                if v["state"] != "untested" and not v["rationale"].strip():
                    return {"rationale": "Enter a rationale."}
                if v["state"] == "violated" and not v["evidence"]:
                    return {"evidence": "A violation needs at least one evidence item."}
                return {}
            v = await ask(self.app, FormScreen("Record a result", [
                F("state", "Result", "select", r["state"], required=True, options=[("Holds (tested, no violation)", "holds"), ("Violated", "violated"), ("Inconclusive", "inconclusive"), ("Reset to untested", "untested")]),
                F("rationale", "Rationale", "textarea", r.get("rationale") or "", hint="What you checked and what you saw."),
                F("evidence", "Evidence", "checks", [], options=opts)], validate=validate, intro=T(r["statement"])))
            if v:
                await self.api.post(f"/invariants/{r['id']}/resolve", {"state": v["state"], "rationale": v["rationale"].strip(), "evidence_ids": v["evidence"]})
                self.app.notify("Result recorded.")
        if r:
            self.run(go())


def _pct(x) -> int:
    return int(round((x or 0) * 100))


def _rate(x):
    return "n/a" if x is None else f"{round(x * 100)}%"


class MetricsView(DataView):
    title = "Effectiveness"
    BINDINGS = DataView.BINDINGS

    def __init__(self, **kw):
        super().__init__(**kw)
        self.data: dict | None = None
        self.scope_id = ""
        self.rendered = None

    def compose(self) -> ComposeResult:
        yield Static(Text("Effectiveness", style="bold"), classes="view-title")
        yield Static(T("Measures quality, not volume: how many reports were real, how much noise there was, which strategy found what, and how much of the intended security surface was tested."), classes="view-notice")
        yield Select([], prompt="All my assessments", id="msel", allow_blank=True)
        with VerticalScroll():
            yield Static("", id="metrics")

    async def reload(self) -> None:
        try:
            ass = await self.api.list_all("/assessments")
        except ApiError as e:
            return self.fail(e)
        sel = self.query_one("#msel", Select)
        keep = self.scope_id
        sel.set_options([(a["name"], a["id"]) for a in ass])
        if keep and any(a["id"] == keep for a in ass):
            sel.value = keep
        else:
            await self._load()
        self.loaded = True

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "msel":
            self.scope_id = "" if event.select.is_blank() else str(event.value)
            self.run_worker(self._load(), exclusive=True, group="metrics")

    async def _load(self) -> None:
        try:
            self.data = await self.api.get(f"/assessments/{self.scope_id}/metrics" if self.scope_id else "/metrics")
        except ApiError as e:
            self.data = None
            self.query_one("#metrics", Static).update(Text("Could not load metrics. Press r to retry.", style="bold red"))
            return self.fail(e)
        self._draw_metrics()

    def on_resize_app(self) -> None:
        if self.data:
            self._draw_metrics()

    def _draw_metrics(self) -> None:
        d, f, h, i, e = self.data, self.data["findings"], self.data["hypotheses"], self.data["invariants"], self.data["efficiency"]
        w = 18 if self.app.has_class("w-narrow") else 28
        parts = [heading("Finding quality"),
                 kv(("Reported", str(f["reported"])), ("Confirmed", Group(Text(f"{f['confirmed']}  ({_rate(f['confirmed_rate'])} of reported)"), bar(_pct(f["confirmed_rate"]), w))),
                    ("False positives", Group(Text(f"{f['false_positive']}  ({_rate(f['false_positive_rate'])} of reported)"), bar(_pct(f["false_positive_rate"]), w)))),
                 heading("Hypotheses"),
                 kv(("Total", str(h["total"])), ("Resolved", Group(Text(f"{h['resolved']}  ({_rate(h['resolved_rate'])})"), bar(_pct(h["resolved_rate"]), w))),
                    ("Outcomes", ", ".join(f"{k} {v}" for k, v in h["by_outcome"].items()))),
                 heading("By strategy")]
        strat = d["by_strategy"]
        if not strat:
            parts.append(Text("No hypotheses yet.", style="dim"))
        elif self.app.has_class("w-narrow"):
            parts += [Text.assemble((words(k) + ": ", "bold"), f"{v['hypotheses']} hyp, {v['resolved']} resolved, {v['confirmed_findings']}/{v['findings']} findings confirmed") for k, v in strat.items()]
        else:
            t = Table(box=None, padding=(0, 1), expand=False)
            for c in ("Strategy", "Hypotheses", "Resolved", "Confirmed", "Disproven", "Inconclusive", "Findings", "Confirmed findings"):
                t.add_column(c, justify="left" if c == "Strategy" else "right")
            for k, v in strat.items():
                t.add_row(words(k), *[str(v[x]) for x in ("hypotheses", "resolved", "confirmed", "disproven", "inconclusive", "findings", "confirmed_findings")])
            parts.append(t)
        parts += [heading("Security-property coverage"),
                  kv(("Properties", str(i["total"])), ("Tested", Group(Text(_rate(i["coverage"])), bar(_pct(i["coverage"]), w))),
                     ("State", ", ".join(f"{k} {v}" for k, v in i["by_state"].items())))]
        for c, v in i["by_category"].items():
            parts.append(Text.assemble(f"  {CATEGORY.get(c, c)}: ", f"{v['tested']}/{v['total']} tested", f" · holds {v['holds']}, violated {v['violated']}, inconclusive {v['inconclusive']}"))
        hrs = lambda x: "n/a" if x is None else f"{x:.1f} h"
        parts += [heading("Efficiency"), kv(("Duplicates eliminated", str(e["duplicates_eliminated"])), ("Hypothesis to confirmation (median)", hrs(e["median_hours_hypothesis_to_confirmation"])),
                                           ("Assessment hours per confirmed finding", hrs(e["assessment_hours_per_confirmed_finding"]))),
                  note("Unique findings per strategy come from the hypothesis each finding was recorded against; findings without one count as 'manual'.")]
        self.rendered = block(*parts)
        self.query_one("#metrics", Static).update(self.rendered)
