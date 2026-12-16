"""Reusable modal screens: forms, confirmations, text viewer."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Callable

from rich.console import RenderableType
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, SelectionList, Static, TextArea

from .fmt import T


def ask(app, screen):
    """Push a modal and await its result from any coroutine running on the app loop."""
    fut = asyncio.get_running_loop().create_future()
    app.push_screen(screen, lambda r: fut.set_result(r) if not fut.done() else None)
    return fut


@dataclass
class F:
    """Form field. kind: text | password | textarea | select | checks"""
    name: str
    label: str
    kind: str = "text"
    default: object = ""
    hint: str = ""
    required: bool = False
    options: list[tuple[str, str]] = field(default_factory=list)   # (label, value)
    placeholder: str = ""
    blank: bool = False          # select: allow an empty choice


class FormScreen(ModalScreen):
    BINDINGS = [Binding("escape", "cancel", "Cancel"), Binding("ctrl+s", "submit", "Save")]

    def __init__(self, title: str, fields: list[F], *, intro: str | RenderableType = "", submit: str = "Save",
                 validate: Callable[[dict], dict[str, str]] | None = None):
        super().__init__()
        self.title_text, self.fields, self.intro, self.submit_label, self.validate = title, fields, intro, submit, validate

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="dialog", classes="dialog"):
            yield Static(Text(self.title_text, style="bold"), classes="dialog-title")
            if self.intro:
                yield Static(self.intro if not isinstance(self.intro, str) else T(self.intro), classes="dialog-intro")
            yield Static("", id="form-error", classes="form-error")
            for f in self.fields:
                yield Label(f.label + (" *" if f.required else ""), classes="field-label")
                if f.kind in ("text", "password"):
                    yield Input(value=str(f.default or ""), password=f.kind == "password", placeholder=f.placeholder, id=f"f-{f.name}")
                elif f.kind == "textarea":
                    yield TextArea(str(f.default or ""), id=f"f-{f.name}", classes="field-area")
                elif f.kind == "select":
                    kw = {"value": f.default} if f.default not in ("", None) else {}
                    yield Select(f.options, allow_blank=f.blank or f.default in ("", None), id=f"f-{f.name}", **kw)
                elif f.kind == "checks":
                    sel = set(f.default or [])
                    yield SelectionList(*[(lab, val, val in sel) for lab, val in f.options], id=f"f-{f.name}", classes="field-checks")
                if f.hint:
                    yield Static(T(f.hint), classes="field-hint")
                yield Static("", id=f"e-{f.name}", classes="field-error")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(self.submit_label, id="ok", variant="primary")

    def on_mount(self) -> None:
        first = self.query("Input, TextArea, Select, SelectionList")
        if first:
            first.first().focus()

    def values(self) -> dict:
        out = {}
        for f in self.fields:
            w = self.query_one(f"#f-{f.name}")
            if f.kind in ("text", "password"):
                out[f.name] = w.value
            elif f.kind == "textarea":
                out[f.name] = w.text
            elif f.kind == "select":
                out[f.name] = "" if w.is_blank() else w.value
            else:
                out[f.name] = list(w.selected)
        return out

    def action_submit(self) -> None:
        vals = self.values()
        errs = {f.name: "This is required." for f in self.fields if f.required and not (vals[f.name] if f.kind == "checks" else str(vals[f.name]).strip())}
        if not errs and self.validate:
            errs = self.validate(vals)
        for f in self.fields:
            self.query_one(f"#e-{f.name}", Static).update(Text(errs.get(f.name, ""), style="bold red"))
        self.query_one("#form-error", Static).update(Text("Fix the highlighted fields.", style="bold red") if errs else "")
        if errs:
            return
        self.dismiss(vals)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.action_submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.action_submit() if event.button.id == "ok" else self.action_cancel()


class ConfirmScreen(ModalScreen[bool]):
    BINDINGS = [Binding("escape", "no", "Cancel"), Binding("y", "yes", "Confirm")]

    def __init__(self, title: str, body: RenderableType | str, confirm: str = "Confirm", danger: bool = False):
        super().__init__()
        self.title_text, self.body, self.confirm_label, self.danger = title, body, confirm, danger

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="dialog", classes="dialog" + (" danger" if self.danger else "")):
            yield Static(Text(self.title_text, style="bold"), classes="dialog-title")
            yield Static(T(self.body) if isinstance(self.body, str) else self.body, classes="dialog-intro")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Cancel", id="cancel", variant="default")
                yield Button(self.confirm_label, id="ok", variant="error" if self.danger else "primary")

    def on_mount(self) -> None:
        self.query_one("#cancel").focus()        # safe default: Enter cancels

    def action_yes(self) -> None:
        self.dismiss(True)

    def action_no(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "ok")


class TextScreen(ModalScreen):
    """Read-only scrollable viewer (reports, results). Optional extra actions as (key, label, callback)."""
    BINDINGS = [Binding("escape,q", "close", "Close")]

    def __init__(self, title: str, body: RenderableType, actions: list[tuple[str, str, Callable]] | None = None):
        super().__init__()
        self.title_text, self.body = title, body
        self.extra = actions or []
        for key, label, cb in self.extra:
            self._bindings.bind(key, f"extra('{key}')", label)

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="dialog", classes="dialog wide"):
            yield Static(Text(self.title_text, style="bold"), classes="dialog-title")
            yield Static(self.body, id="viewer")
            with Horizontal(classes="dialog-buttons"):
                for key, label, _ in self.extra:
                    yield Button(f"{label} [{key}]", id=f"x-{key}")
                yield Button("Close", id="close", variant="primary")

    def action_close(self) -> None:
        self.dismiss(None)

    def action_extra(self, key: str) -> None:
        for k, _, cb in self.extra:
            if k == key:
                cb()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        bid = event.button.id or ""
        self.action_close() if bid == "close" else self.action_extra(bid[2:])
