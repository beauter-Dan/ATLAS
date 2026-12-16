from __future__ import annotations

from functools import partial
from urllib.parse import urlparse

import httpx
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.command import DiscoveryHit, Hit, Hits, Provider
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Button, ContentSwitcher, Footer, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from . import __version__
from .api import ApiClient, ApiError
from .domain import has_role, split_second_factor
from .errors import describe
from .fmt import T
from .views import registry

WIDE, MEDIUM = 120, 80          # terminal columns: >=120 wide, 80-119 medium, <80 narrow


class NavCommands(Provider):
    async def discover(self) -> Hits:
        for g, key, title, _cls, _role in registry():
            yield DiscoveryHit(f"Go to {title}", partial(self.app.goto, key), help=g)

    async def search(self, query: str) -> Hits:
        m = self.matcher(query)
        for g, key, title, _cls, _role in registry():
            text = f"Go to {title}"
            if (s := m.match(text)) > 0:
                yield Hit(s, m.highlight(text), partial(self.app.goto, key), help=g)
        for text, cb in (("Sign out", self.app.action_logout), ("Toggle menu", self.app.action_menu), ("Reload current view", self.app.action_reload_view)):
            if (s := m.match(text)) > 0:
                yield Hit(s, m.highlight(text), cb)


class LoginScreen(Screen):
    BINDINGS = [Binding("ctrl+q", "app.quit", "Quit")]

    def __init__(self, message: str = "", demo: bool = False):
        super().__init__()
        self.message, self.demo, self.need_totp = message, demo, False

    def compose(self) -> ComposeResult:
        with Vertical(id="login-box"):
            yield Static(Text("ATLAS", style="bold"), id="login-title")
            yield Static(Text("Evidence-driven analysis for authorized security assessments", style="dim"))
            host = self.app.api.base_url
            yield Static(Text(f"API: {host}", style="dim"))
            if urlparse(host).scheme == "http" and urlparse(host).hostname not in ("localhost", "127.0.0.1", "::1", "atlas.demo"):
                yield Static(Text("⚠ This connection is not encrypted. Your password would cross the network in clear text.", style="bold yellow"))
            if self.demo:
                yield Static(Text("DEMO MODE: synthetic data, nothing leaves this machine.\nUsers: admin1 approver1 approver2 analyst1 viewer1\nPassword: SyntheticPass123!", style="green"))
            yield Label("Username")
            yield Input(id="u", value="analyst1" if self.demo else "")
            yield Label("Password")
            yield Input(id="p", password=True)
            yield Label("Authenticator code (6 digits) or a recovery code", id="totp-label")
            yield Input(id="t", max_length=24)
            yield Button("Sign in", id="go", variant="primary")
            yield Static(T(self.message), id="login-msg")

    def on_resize(self, event) -> None:
        self.app._apply_breakpoints()

    def on_mount(self) -> None:
        self.query_one("#totp-label").display = self.query_one("#t").display = False
        self.query_one("#p" if self.demo else "#u").focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.submit()

    def say(self, msg: str, bad: bool = True) -> None:
        self.query_one("#login-msg", Static).update(Text(msg, style="bold red" if bad else "dim"))

    def submit(self) -> None:
        u, p, t = self.query_one("#u", Input).value.strip(), self.query_one("#p", Input).value, self.query_one("#t", Input).value.strip()
        if not u or not p:
            return self.say("Enter your username and password.")
        if self.need_totp and not t:
            return self.say("Enter the 6-digit code from your authenticator app, or a recovery code.")
        self.say("Signing in…", bad=False)
        self.run_worker(self._login(u, p, t or None), exclusive=True)

    async def _login(self, u: str, p: str, t: str | None) -> None:
        try:
            totp, rec = split_second_factor(t or "")
            user = await self.app.api.login(u, p, totp, rec)
        except ApiError as e:
            if e.code == "mfa_required":
                self.need_totp = True
                self.query_one("#totp-label").display = self.query_one("#t").display = True
                self.query_one("#t").focus()
                return self.say(describe(e))
            self.query_one("#p", Input).value = ""
            return self.say(describe(e))
        self.query_one("#p", Input).value = ""
        self.app.call_later(self.app.signed_in, user)   # not awaited here: switching screens cancels this screen's own workers


class MainScreen(Screen):
    def on_resize(self, event) -> None:
        self.app._apply_breakpoints()

    def compose(self) -> ComposeResult:
        yield Static("", id="topbar")
        with Horizontal(id="shell"):
            with Vertical(id="sidebar"):
                yield OptionList(id="nav")
            with ContentSwitcher(id="views", initial=None):
                for _g, key, _t, cls, _r in registry():
                    yield cls(id=f"v-{key}")
        yield Footer()


class AtlasApp(App):
    CSS_PATH = "app.tcss"
    TITLE = "ATLAS"
    COMMANDS = App.COMMANDS | {NavCommands}
    BINDINGS = [Binding("ctrl+q", "quit", "Quit"), Binding("m", "menu", "Menu"), Binding("[", "step(-1)", "Prev view", show=False),
                Binding("]", "step(1)", "Next view", show=False), Binding("ctrl+l", "logout", "Sign out", show=False)]

    def __init__(self, api_url: str = "http://127.0.0.1:8000/api/v1", *, transport: httpx.AsyncBaseTransport | None = None, demo: bool = False):
        super().__init__()
        self.api = ApiClient(api_url, transport=transport)
        self.demo = demo
        self.user: dict | None = None
        self.current_key = ""
        self.api.on_auth_lost = lambda: self.call_later(self.show_login, "Your session has expired. Please sign in again.")

    # ---- role helpers
    def can(self, role: str) -> bool:
        return has_role(self.user, role)

    def visible_nav(self):
        return [r for r in registry() if has_role(self.user, r[4])]

    # ---- lifecycle
    def on_mount(self) -> None:
        self._apply_breakpoints()
        self.push_screen(LoginScreen(demo=self.demo))

    async def on_unmount(self) -> None:
        await self.api.aclose()

    async def show_login(self, message: str = "") -> None:
        while len(self.screen_stack) > 1:
            self.pop_screen()
        self.user = None
        await self.push_screen(LoginScreen(message, demo=self.demo))

    async def signed_in(self, user: dict) -> None:
        self.user = user
        await self.switch_screen(MainScreen())
        self.call_after_refresh(self._init_main)

    def _init_main(self) -> None:
        nav = self.screen.query_one("#nav", OptionList)
        nav.clear_options()
        last = ""
        for g, key, title, _c, _r in self.visible_nav():
            if g != last:
                nav.add_option(Option(Text(g.upper(), style="bold dim"), disabled=True))
                last = g
            nav.add_option(Option(title, id=key))
        self._apply_breakpoints()
        self.run_worker(self.goto("dashboard"))

    async def action_logout(self) -> None:
        await self.api.logout()
        await self.show_login("You have been signed out.")

    # ---- responsive classes
    def on_resize(self, event) -> None:
        self._apply_breakpoints()

    def _apply_breakpoints(self) -> None:
        w, h = self.size.width, self.size.height
        for name, on in (("w-wide", w >= WIDE), ("w-medium", MEDIUM <= w < WIDE), ("w-narrow", w < MEDIUM), ("h-short", h < 26)):
            self.set_class(on, name)
        if isinstance(self.screen, MainScreen):
            for v in self.screen.query("DataView"):
                v.on_resize_app()
                if hasattr(v, "on_resize_app_done"):
                    v.on_resize_app_done()
            if w >= WIDE:
                self.screen.query_one("#sidebar").remove_class("-open")

    # ---- navigation
    async def goto(self, key: str) -> None:
        if not isinstance(self.screen, MainScreen):
            return
        items = {r[1]: r for r in self.visible_nav()}
        if key not in items:
            return
        self.current_key = key
        sw = self.screen.query_one("#views", ContentSwitcher)
        sw.current = f"v-{key}"
        self.screen.query_one("#sidebar").remove_class("-open")
        nav = self.screen.query_one("#nav", OptionList)
        try:
            nav.highlighted = nav.get_option_index(key)
        except Exception:
            pass
        u = self.user or {}
        self.screen.query_one("#topbar", Static).update(Text(f"ATLAS {__version__} · {items[key][2]} · {u.get('username', '')} ({u.get('role', '')})" + ("  · DEMO" if self.demo else "") + "   [m] menu  [ctrl+p] commands",
                                                             no_wrap=True, overflow="ellipsis"))
        view = self.screen.query_one(f"#v-{key}")
        self.run_worker(view.activate(), exclusive=True, group="activate")
        self.call_after_refresh(lambda: view.query("DataTable, Tree").first().focus() if view.query("DataTable, Tree") else None)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_list.id == "nav" and event.option.id:
            self.run_worker(self.goto(event.option.id))

    def action_menu(self) -> None:
        if isinstance(self.screen, MainScreen):
            sb = self.screen.query_one("#sidebar")
            if self.has_class("w-wide"):
                sb.display = not sb.display
            else:
                sb.toggle_class("-open")
                if sb.has_class("-open"):
                    self.screen.query_one("#nav").focus()

    def action_step(self, d: int) -> None:
        keys = [r[1] for r in self.visible_nav()]
        if self.current_key in keys:
            self.run_worker(self.goto(keys[(keys.index(self.current_key) + d) % len(keys)]))

    def action_reload_view(self) -> None:
        if isinstance(self.screen, MainScreen) and self.current_key:
            self.screen.query_one(f"#v-{self.current_key}").action_reload()
