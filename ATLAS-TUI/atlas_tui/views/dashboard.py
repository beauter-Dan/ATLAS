from __future__ import annotations

from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.widgets import Static

from ..api import ApiError
from ..fmt import STATUS, T, badge, bar, heading, safe
from ..domain import when
from .base import DataView


class DashboardView(DataView):
    title = "Dashboard"

    def compose(self) -> ComposeResult:
        yield Static(Text("Dashboard", style="bold"), classes="view-title")
        with VerticalScroll():
            yield Static("", id="dash")

    async def reload(self) -> None:
        out = self.query_one("#dash", Static)
        try:
            d = await self.api.get("/dashboard/summary")
        except ApiError as e:
            out.update(Text(f"Could not load the dashboard. Press r to retry.", style="bold red"))
            return self.fail(e)
        cards = [("Targets", d["targets"]), ("Active assessments", d["active_assessments"]), ("Assets", d["assets"]), ("Technologies", d["technologies"]),
                 ("Open hypotheses", d["pending_hypotheses"]), ("Confirmed findings", d["confirmed_findings"])]
        panels = [Panel(Text.assemble((f"{v}\n", "bold green"), (k, "dim")), width=22) for k, v in cards]
        prog = d["assessment_progress"]
        lines = [Text.assemble((safe(p["name"]), "bold"), "  ", badge(p["status"], STATUS.get(p["status"], "neutral"))) for p in prog]
        pb = [Group(l, bar(p["percent"], 24)) for l, p in zip(lines, prog)]
        act = [Text.assemble((when(a["timestamp"]) + "  ", "dim"), T(a["message"])) for a in d["recent_activity"]]
        out.update(Group(Columns(panels, equal=True, expand=False), Text(""), heading("Assessment progress"),
                         Group(*pb) if pb else Text("No assessments in progress.", style="dim"), Text(""),
                         Text("Progress = workflow stages completed out of 7 (scope, activation, collection, analysis, experiment, finding, report).", style="dim italic"),
                         Text(""), heading("Recent activity"), Group(*act) if act else Text("Nothing yet.", style="dim")))
