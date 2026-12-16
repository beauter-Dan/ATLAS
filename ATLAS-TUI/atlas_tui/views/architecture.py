"""Architecture: an interactive, keyboard-navigable map. Zones -> assets -> links (each link cites evidence and confidence)."""
from __future__ import annotations

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Select, Static, Tree

from ..api import ApiError
from ..domain import ZONES, SCOPE_STATES
from ..fmt import CONF, SCOPE, T, badge, block, heading, kv, note, safe, words
from .base import DataView

SCOPE_LABEL = dict(SCOPE_STATES)


class ArchitectureView(DataView):
    title = "Architecture"
    BINDINGS = DataView.BINDINGS + [Binding("b", "boundary", "Boundaries only"), Binding("B", "build", "Build map"), Binding("escape", "back", "Back", show=False),
                                    Binding("enter", "open", "Open", show=False), Binding("e", "expand", "Expand all", show=False)]

    def __init__(self, **kw):
        super().__init__(**kw)
        self.add_class("md")
        self.aid = ""
        self.graph: dict | None = None
        self.only_boundary = False
        self.names: dict[str, str] = {}

    def check_action(self, action, parameters):
        return self.can("analyst") and bool(self.aid) if action == "build" else True

    def compose(self) -> ComposeResult:
        yield Static(Text("Architecture", style="bold"), classes="view-title")
        yield Static(T("How assets relate. Every link cites evidence and a confidence level; a link that crosses zones is a trust-boundary crossing worth reviewing. "
                       "Keys: b = boundary crossings only, B = build/refresh the map (analysts)."), classes="view-notice")
        yield Select([], prompt="Choose an assessment", id="asel", allow_blank=True)
        yield Static("", id="status", classes="status")
        with Horizontal(classes="body"):
            with Vertical(id="table-wrap"):
                yield Tree("Architecture", id="tree")
            with VerticalScroll(id="detail-pane"):
                yield Static("", id="detail")

    async def reload(self) -> None:
        try:
            ass = await self.api.list_all("/assessments")
        except ApiError as e:
            return self.fail(e)
        sel = self.query_one("#asel", Select)
        self.names = {a["id"]: a["name"] for a in ass}
        keep = self.aid if self.aid in self.names else ""
        sel.set_options([(f"{a['name']} ({a['status']})", a["id"]) for a in ass])
        if keep:
            sel.value = keep
        elif ass:
            sel.value = next((a for a in ass if a["status"] == "active"), ass[0])["id"]      # default to the assessment being worked on
        self.loaded = True

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "asel":
            self.aid = "" if event.select.is_blank() else str(event.value)
            self.refresh_bindings()
            self.run_worker(self._load_graph(), exclusive=True, group="graph")

    async def _load_graph(self) -> None:
        st = self.query_one("#status", Static)
        if not self.aid:
            self.graph = None
            self._draw()
            return
        st.update(Text("Loading…", style="dim italic"))
        try:
            self.graph = await self.api.get("/architecture", assessment_id=self.aid)
        except ApiError as e:
            self.graph = None
            self.fail(e)
        self._draw()

    def _label(self, n: dict) -> Text:
        return Text.assemble(T(n["value"]), "  ", (f"({words(n['type'])}) ", "dim"), badge(SCOPE_LABEL.get(n["scope_state"], n["scope_state"]), SCOPE.get(n["scope_state"], "neutral")))

    def _draw(self) -> None:
        tree, st = self.query_one("#tree", Tree), self.query_one("#status", Static)
        tree.clear()
        tree.root.label = Text(safe(self.names.get(self.aid, "Architecture")))
        tree.root.expand()
        g = self.graph
        if not g:
            st.update(Text("Choose an assessment. The map is built per assessment." if not self.aid else "Could not load the map.", style="dim"))
            self.query_one("#detail", Static).update("")
            return
        if g["stats"]["nodes"] == 0:
            st.update(Text("Nothing mapped yet. Collect data, then press B to build the architecture map.", style="dim"))
            return
        nodes = {n["id"]: n for n in g["nodes"]}
        out, inc = {}, {}
        for e in g["edges"]:
            out.setdefault(e["source"], []).append(e)
            inc.setdefault(e["target"], []).append(e)
        shown = 0
        for zone, ids in g["zones"].items():
            zn = tree.root.add(Text(f"{ZONES.get(zone, zone)}  ({len(ids)})", style="bold"), expand=True)
            for i in ids:
                n = nodes.get(i)
                if not n:
                    continue
                edges = [e for e in out.get(i, []) + inc.get(i, []) if e["crosses_trust_boundary"] or not self.only_boundary]
                if self.only_boundary and not edges:
                    continue
                shown += 1
                nn = zn.add(self._label(n), data=("node", n), expand=True)
                for e in edges:
                    outgoing = e["source"] == i
                    other = nodes.get(e["target" if outgoing else "source"], {})
                    nn.add_leaf(Text.assemble("→ " if outgoing else "← ", (words(e["relation"]) + " ", "cyan"), T(other.get("value", "?")), "  ", badge(e["confidence"], CONF.get(e["confidence"], "neutral")),
                                              ("  ⚠ crosses trust boundary" if e["crosses_trust_boundary"] else "", "bold yellow")), data=("edge", e))
        tree.root.expand_all()
        s = g["stats"]
        st.update(Text(f"{s['nodes']} assets · {s['edges']} relationships · {len(g['trust_boundaries'])} trust-boundary crossing(s)" + ("  · showing boundary crossings only" if self.only_boundary else ""), style="dim"))
        self.query_one("#detail", Static).update(block(heading("Reading this map"), note("Select an asset or a link for details. Evidence ids let you trace every link to its source (Evidence view)."), heading("Counts by zone"),
                                                       kv(*[(ZONES.get(z, z), str(len(i))) for z, i in g["zones"].items()])))

    def on_tree_node_highlighted(self, event: Tree.NodeHighlighted) -> None:
        d = event.node.data
        if not d or not self.graph:
            return
        nodes = {n["id"]: n for n in self.graph["nodes"]}
        det = self.query_one("#detail", Static)
        if d[0] == "node":
            n = d[1]
            rel = [e for e in self.graph["edges"] if n["id"] in (e["source"], e["target"])]
            det.update(block(Text(safe(n["value"]), style="bold"), kv(("Type", words(n["type"])), ("Scope status", badge(SCOPE_LABEL.get(n["scope_state"], n["scope_state"]), SCOPE.get(n["scope_state"], "neutral"))), ("Links", str(len(rel)))),
                             note("Finding an asset never authorizes it.")))
        else:
            e = d[1]
            det.update(block(Text("Relationship", style="bold"), kv(("From", T(nodes.get(e["source"], {}).get("value", "?"))), ("Relation", words(e["relation"])), ("To", T(nodes.get(e["target"], {}).get("value", "?"))),
                             ("Confidence", badge(e["confidence"], CONF.get(e["confidence"], "neutral"))), ("Boundary", badge("crosses trust boundary", "warn") if e["crosses_trust_boundary"] else Text("same zone")), ("Evidence id", e["evidence_id"]))))

    def on_tree_node_selected(self, event: Tree.NodeSelected) -> None:
        self.action_open()

    def action_boundary(self) -> None:
        self.only_boundary = not self.only_boundary
        self._draw()

    def action_expand(self) -> None:
        self.query_one("#tree", Tree).root.expand_all()

    def action_open(self) -> None:
        if self.app.has_class("w-narrow") and self.graph:
            self.add_class("-detail-open")
            self.query_one("#detail-pane").focus()

    def action_back(self) -> None:
        if self.has_class("-detail-open"):
            self.remove_class("-detail-open")
            self.query_one("#tree").focus()

    def on_resize_app_done(self) -> None:
        if not self.app.has_class("w-narrow"):
            self.remove_class("-detail-open")

    def action_build(self) -> None:
        async def go():
            try:
                r = await self.api.post(f"/assessments/{self.aid}/architecture/build")
                self.app.notify(f"{r['new_relationships']} new relationship(s).")
                await self._load_graph()
            except ApiError as e:
                self.fail(e)
        self.run_worker(go())
