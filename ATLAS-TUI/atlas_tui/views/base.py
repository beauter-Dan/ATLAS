"""Base classes for views. ListDetailView is the responsive master/detail layout used by most screens:
wide terminals show list and detail side by side, medium ones stack them, narrow ones show one at a time (Enter / Esc)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from rich.console import RenderableType
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import DataTable, Input, Static

from ..api import ApiError
from ..errors import describe
from ..fmt import T, cell, safe


@dataclass
class Col:
    key: str
    label: str
    min_width: int = 0                       # terminal columns needed before this column is shown
    width: int | None = None
    render: Callable[[dict], Any] | None = None


class DataView(Vertical):
    """A navigable page. Subclasses set title/notice and implement reload()."""
    title = ""
    notice = ""
    BINDINGS = [Binding("r", "reload", "Reload")]

    def __init__(self, **kw):
        super().__init__(**kw)
        self.loaded = False

    @property
    def api(self):
        return self.app.api

    def can(self, role: str) -> bool:
        return self.app.can(role)

    def fail(self, err: BaseException) -> None:
        self.app.notify(describe(err), title="Could not complete", severity="error", timeout=8)

    async def activate(self) -> None:
        await self.reload()

    async def reload(self) -> None:  # pragma: no cover - overridden
        pass

    def action_reload(self) -> None:
        self.run_worker(self.reload(), exclusive=True, group="reload")

    def on_resize_app(self) -> None:
        """Called by the app when the terminal crosses a width/height breakpoint."""


class ListDetailView(DataView):
    columns: list[Col] = []
    filters: dict[str, Callable[[dict], str]] = {}
    search_label = "Search"
    empty_title = "Nothing here yet"
    empty_hint = ""
    BINDINGS = DataView.BINDINGS + [Binding("/", "focus_search", "Search"), Binding("escape", "back", "Back", show=False),
                                    Binding("enter", "open", "Open", show=False)]

    def __init__(self, **kw):
        super().__init__(**kw)
        self.add_class("md")
        self.rows: list[dict] = []
        self.shown: list[dict] = []
        self.error: ApiError | None = None
        self._sig: tuple = ()

    # ---- subclass API
    async def fetch(self) -> list[dict]:
        raise NotImplementedError

    def detail(self, row: dict) -> RenderableType:
        return T(str(row))

    def search_text(self, row: dict) -> str:
        return " ".join(str(v) for v in row.values() if isinstance(v, (str, int, float)))

    def row_changed(self, row: dict | None) -> None:
        """Hook: highlighted row changed (use to refresh bindings)."""

    # ---- layout
    def compose(self) -> ComposeResult:
        yield Static(Text(self.title, style="bold"), classes="view-title", id="vtitle")
        if self.notice:
            yield Static(T(self.notice), classes="view-notice")
        hints = " ".join(f"{k}:" for k in self.filters)
        yield Input(placeholder=f"{self.search_label}" + (f"  (filters: {hints})" if hints else "") + "  - press / to focus", id="search")
        yield Static("", id="status", classes="status")
        with Horizontal(classes="body"):
            with Vertical(id="table-wrap"):
                yield DataTable(id="table", cursor_type="row", zebra_stripes=True)
            with VerticalScroll(id="detail-pane"):
                yield Static("", id="detail")

    def on_mount(self) -> None:
        self._build_columns()

    # ---- columns / rows
    def _visible(self) -> list[Col]:
        w = self.app.size.width
        return [c for c in self.columns if w >= c.min_width] or self.columns[:1]

    def _build_columns(self) -> None:
        t = self.query_one("#table", DataTable)
        vis = self._visible()
        self._sig = tuple(c.key for c in vis)
        t.clear(columns=True)
        for c in vis:
            t.add_column(c.label, width=c.width, key=c.key)

    def on_resize_app(self) -> None:
        if tuple(c.key for c in self._visible()) != self._sig:
            self._build_columns()
            self._fill()

    def _cell(self, c: Col, row: dict):
        v = c.render(row) if c.render else row.get(c.key)
        return v if isinstance(v, Text) else cell(v)

    def _parse(self, q: str) -> tuple[list[tuple[str, str]], str]:
        flt, free = [], []
        for tok in q.split():
            k, _, v = tok.partition(":")
            if v and k.lower() in self.filters:
                flt.append((k.lower(), v.lower()))
            else:
                free.append(tok.lower())
        return flt, " ".join(free)

    def _fill(self) -> None:
        t = self.query_one("#table", DataTable)
        q = self.query_one("#search", Input).value
        flt, free = self._parse(q)
        self.shown = [r for r in self.rows
                      if all(v in safe(self.filters[k](r)).lower() for k, v in flt) and (not free or free in safe(self.search_text(r)).lower())]
        keep = t.cursor_row if t.row_count else 0
        t.clear()
        vis = self._visible()
        for r in self.shown:
            t.add_row(*[self._cell(c, r) for c in vis], key=str(r.get("id", id(r))))
        st = self.query_one("#status", Static)
        if self.error:
            st.update(Text(f"✖ {describe(self.error)}  (press r to retry)", style="bold red"))
        elif not self.rows:
            st.update(Text(f"{self.empty_title}. {self.empty_hint}", style="dim"))
        elif not self.shown:
            st.update(Text("No rows match your search or filters.", style="dim"))
        else:
            st.update(Text(f"{len(self.shown)} of {len(self.rows)}", style="dim"))
        if self.shown:
            t.move_cursor(row=min(keep, len(self.shown) - 1))
        self._show_detail()

    @property
    def current(self) -> dict | None:
        t = self.query_one("#table", DataTable)
        if self.shown and 0 <= t.cursor_row < len(self.shown):
            return self.shown[t.cursor_row]
        return None

    def _show_detail(self) -> None:
        row = self.current
        self.query_one("#detail", Static).update(self.detail(row) if row else Text(""))
        self.row_changed(row)
        self.refresh_bindings()

    # ---- loading
    async def reload(self) -> None:
        self.query_one("#status", Static).update(Text("Loading…", style="dim italic"))
        self.error = None
        try:
            self.rows = await self.fetch()
        except ApiError as e:
            self.rows, self.error = [], e
            if e.code != "session_expired":
                self.fail(e)
        self.loaded = True
        self._fill()

    def refresh_detail(self) -> None:
        self._show_detail()

    # ---- events / actions
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "search":
            self._fill()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "search":
            self.query_one("#table").focus()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self._show_detail()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.action_open()

    def action_focus_search(self) -> None:
        self.query_one("#search").focus()

    def action_open(self) -> None:
        if self.current and self.app.has_class("w-narrow"):
            self.add_class("-detail-open")
            self.query_one("#detail-pane").focus()

    def action_back(self) -> None:
        if self.has_class("-detail-open"):
            self.remove_class("-detail-open")
            self.query_one("#table").focus()
        elif self.query_one("#search", Input).value:
            self.query_one("#search", Input).value = ""
            self.query_one("#table").focus()

    def on_resize_app_done(self) -> None:
        if not self.app.has_class("w-narrow"):
            self.remove_class("-detail-open")

    def run(self, coro, then_reload: bool = True) -> None:
        """Run an action coroutine; show errors; reload afterwards."""
        async def go():
            try:
                await coro
            except ApiError as e:
                self.fail(e)
            except ValueError as e:
                self.app.notify(str(e), severity="error", timeout=8)
            if then_reload:
                await self.reload()
        self.run_worker(go(), group="action", exclusive=False)
