"""Settings (own account), user administration and audit log."""
from __future__ import annotations

import json

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.widgets import Static

from ..api import ApiError
from ..domain import ROLES, when
from ..errors import describe
from ..fmt import T, badge, block, heading, kv, note, safe
from ..reportfmt import write_private
from ..ui import ConfirmScreen, F, FormScreen, TextScreen, ask
from .base import Col, DataView, ListDetailView


class SettingsView(DataView):
    title = "Settings"
    BINDINGS = DataView.BINDINGS + [Binding("p", "password", "Change password"), Binding("f", "mfa", "Two-factor"), Binding("c", "recovery", "Recovery codes"), Binding("S", "signout_all", "Sign out everywhere")]

    def compose(self) -> ComposeResult:
        yield Static(Text("Settings", style="bold"), classes="view-title")
        with VerticalScroll():
            yield Static("", id="settings")

    async def reload(self) -> None:
        out = self.query_one("#settings", Static)
        try:
            me = await self.api.get("/auth/me")
            self.app.user = {**(self.app.user or {}), **me}
            sessions = await self.api.get("/auth/sessions")
            rec = await self.api.get("/auth/mfa/recovery-codes") if me["mfa_enabled"] else None
            try:
                health = await self.api.get("/health")
                srv = Text("reachable", style="green") if health else Text("unknown")
            except ApiError:
                srv = Text("health check unavailable", style="yellow")
        except ApiError as e:
            out.update(Text("Could not load settings. Press r to retry.", style="bold red"))
            return self.fail(e)
        ss = [Text.assemble((s["id"][:8] + "  ", "dim"), when(s["created_at"]), "  ", T(s.get("ip") or "?"), "  ", T((s.get("user_agent") or "")[:60], "dim")) for s in sessions]
        out.update(block(Text("Profile", style="bold underline"), kv(("Username", me["username"]), ("Role", me["role"]), ("Two-factor", badge("enabled", "ok") if me["mfa_enabled"] else badge("not enabled", "warn")),
                                                                                  ("Recovery codes", (badge(f"{rec['remaining']} of {rec['total']} left", "ok" if rec["remaining"] > 3 else "warn" if rec["remaining"] else "danger") if rec else Text("-")))),
                         Text("Connection", style="bold underline"), kv(("API", self.api.base_url), ("Server", srv), ("Tokens", "held in memory only; quitting signs you out")),
                         note("AI provider, rate limits and CORS are server-side settings and are not shown or editable here."),
                         Text("Security", style="bold underline"),
                         Text("p  change password (the server revokes your other sessions)\nf  set up or disable two-factor\nc  generate new recovery codes (replaces the old set)\nS  sign out everywhere", style="cyan"),
                         Text(f"Active sessions ({len(sessions)})", style="bold underline"), *(ss or [Text("None", style="dim")])))

    def action_password(self) -> None:
        def validate(v):
            e = {}
            if v["new"] != v["again"]:
                e["again"] = "The two new passwords do not match."
            if len(v["new"]) < 12:
                e["new"] = "Use at least 12 characters."
            return e
        async def go():
            v = await ask(self.app, FormScreen("Change password", [F("cur", "Current password", "password", required=True), F("new", "New password", "password", required=True, hint="At least 12 characters, not a common password, not containing your username."),
                                                                   F("again", "Repeat new password", "password", required=True)], validate=validate))
            if v:
                await self.api.post("/auth/change-password", {"current_password": v["cur"], "new_password": v["new"]})
                self.app.notify("Password changed. Your other sessions were signed out.")
        self.run_worker(self._safe(go()))

    async def _safe(self, coro):
        try:
            await coro
            await self.reload()
        except ApiError as e:
            self.fail(e)

    def action_mfa(self) -> None:
        async def go():
            if (self.app.user or {}).get("mfa_enabled"):
                v = await ask(self.app, FormScreen("Disable two-factor", [F("pw", "Password", "password", required=True), F("code", "Current 6-digit code", required=True)], submit="Disable",
                                                   intro="Disabling lowers the protection of your account."))
                if v:
                    await self.api.post("/auth/mfa/disable", {"password": v["pw"], "code": v["code"].replace(" ", "")})
                    self.app.notify("Two-factor disabled.")
                return
            r = await self.api.post("/auth/mfa/enroll")
            body = Text.assemble("Add this to your authenticator app, then enter the first code on the next screen.\n\nSecret (shown once):\n", (safe(r["secret"]), "bold green"),
                                 "\n\nProvisioning URI:\n", safe(r["otpauth_uri"]), "\n\nAfter you activate, you will get one-time recovery codes. They are your way back in if you lose the device.")
            await ask(self.app, TextScreen("Set up two-factor", body))
            v = await ask(self.app, FormScreen("Confirm two-factor", [F("code", "6-digit code", required=True)], submit="Activate"))
            if v:
                d = await self.api.post("/auth/mfa/activate", {"code": v["code"].replace(" ", "")})
                self.app.notify("Two-factor enabled.")
                await self._show_codes(d["recovery_codes"])
        self.run_worker(self._safe(go()))

    async def _show_codes(self, codes: list[str]) -> None:
        """Show recovery codes once, with an option to save them to a private file."""
        def save():
            async def go():
                v = await ask(self.app, FormScreen("Save recovery codes", [F("path", "File path", default="./atlas-recovery-codes.txt", required=True)],
                                                   intro="Saved readable only by you. Move it somewhere safe and offline; anyone with a code and your password can sign in."))
                if v:
                    try:
                        self.app.notify(f"Saved {write_private(v['path'], chr(10).join(codes) + chr(10))}", timeout=10)
                    except FileExistsError:
                        self.app.notify("That file already exists; choose another name.", severity="error")
                    except OSError as e:
                        self.app.notify(f"Could not write the file: {e.strerror}", severity="error")
            self.app.run_worker(go())
        body = Text.assemble("These one-time codes are shown ONCE and cannot be retrieved later. Each works a single time in place of the authenticator code at sign-in.\n\n",
                             ("\n".join(safe(c) for c in codes), "bold green"), "\n\nStore them offline, not in this chat or an email.")
        await ask(self.app, TextScreen("Recovery codes", body, [("s", "Save to file", save)]))

    def action_recovery(self) -> None:
        async def go():
            if not (self.app.user or {}).get("mfa_enabled"):
                return self.app.notify("Turn on two-factor first (f).", severity="warning")
            v = await ask(self.app, FormScreen("New recovery codes", [F("pw", "Password", "password", required=True), F("code", "Current 6-digit code", required=True)], submit="Generate",
                                               intro="This invalidates every existing recovery code."))
            if v:
                d = await self.api.post("/auth/mfa/recovery-codes", {"password": v["pw"], "code": v["code"].replace(" ", "")})
                await self._show_codes(d["recovery_codes"])
        self.run_worker(self._safe(go()))

    def action_signout_all(self) -> None:
        async def go():
            if await ask(self.app, ConfirmScreen("Sign out everywhere?", "All sessions, including this one, will end.", "Sign out all", danger=True)):
                await self.api.post("/auth/logout-all")
                self.api.clear()
                await self.app.show_login("All sessions were signed out.")
        self.run_worker(go())


class UsersView(ListDetailView):
    title = "Users"
    notice = "Administrators only. Role changes and deactivation end that user's sessions."
    search_label = "Search users"
    filters = {"role": lambda r: r["role"], "active": lambda r: "yes" if r["is_active"] else "no"}
    empty_title = "No users"
    columns = [Col("u", "Username", 0, render=lambda r: r["username"]), Col("r", "Role", 0, render=lambda r: r["role"]), Col("a", "Active", 60, render=lambda r: "yes" if r["is_active"] else "no"),
               Col("m", "Two-factor", 90, render=lambda r: "on" if r["mfa_enabled"] else "off")]
    BINDINGS = ListDetailView.BINDINGS + [Binding("n", "new", "New user"), Binding("e", "role", "Change role"), Binding("t", "active", "Activate/deactivate"), Binding("p", "reset", "Issue reset token"), Binding("M", "mfa", "Reset 2FA")]

    def check_action(self, action, parameters):
        return self.can("admin") and (action == "new" or bool(self.current)) if action in ("new", "role", "active", "reset", "mfa") else True

    async def fetch(self):
        return await self.api.list_all("/auth/users")

    def detail(self, r):
        return block(Text(safe(r["username"]), style="bold"), kv(("Role", r["role"]), ("Active", badge("yes", "ok") if r["is_active"] else badge("no", "danger")), ("Two-factor", "enabled" if r["mfa_enabled"] else "off"), ("Id", r["id"])),
                     note("e role · t activate/deactivate · p issue one-time password-reset token · M reset two-factor"))

    def action_new(self) -> None:
        async def go():
            v = await ask(self.app, FormScreen("Create user", [F("u", "Username (3+ characters)", required=True), F("p", "Initial password", "password", required=True, hint="12+ characters, not common, not the username."),
                                                               F("r", "Role", "select", "viewer", required=True, options=[(x, x) for x in ROLES])]))
            if v:
                await self.api.post("/auth/users", {"username": v["u"].strip(), "password": v["p"], "role": v["r"]})
                self.app.notify("User created.")
        self.run(go())

    def action_role(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen(f"Role for {r['username']}", [F("r", "Role", "select", r["role"], required=True, options=[(x, x) for x in ROLES])], intro="Their sessions are ended so the new role applies at next sign-in."))
            if v and v["r"] != r["role"]:
                await self.api.patch(f"/auth/users/{r['id']}", {"role": v["r"]})
                self.app.notify("Role updated.")
        if r:
            self.run(go())

    def action_active(self) -> None:
        r = self.current
        async def go():
            tgt = not r["is_active"]
            if await ask(self.app, ConfirmScreen(f"{'Activate' if tgt else 'Deactivate'} {r['username']}?", "" if tgt else "Their sessions end immediately and they cannot sign in.", "Yes", danger=not tgt)):
                await self.api.patch(f"/auth/users/{r['id']}", {"is_active": tgt})
        if r:
            self.run(go())

    def action_reset(self) -> None:
        r = self.current
        async def go():
            if await ask(self.app, ConfirmScreen("Issue a password-reset token?", f"A one-time token for {r['username']} will be shown ONCE. Deliver it out-of-band.", "Issue")):
                d = await self.api.post(f"/auth/users/{r['id']}/password-reset")
                await ask(self.app, TextScreen("Reset token (shown once)", Text.assemble(safe(d["reset_token"]), ("\n\nExpires: " + str(d["expires_at"]), "dim"), "\n" + safe(d.get("note", "")))))
        if r:
            self.run(go(), then_reload=False)

    def action_mfa(self) -> None:
        r = self.current
        async def go():
            if await ask(self.app, ConfirmScreen("Reset two-factor?", f"{r['username']} will be signed out everywhere and must enroll again.", "Reset", danger=True)):
                await self.api.delete(f"/auth/users/{r['id']}/mfa")
                self.app.notify("Two-factor reset.")
        if r:
            self.run(go())


class AuditView(ListDetailView):
    title = "Audit log"
    notice = "Administrators only. The log is append-only (the database blocks edits on PostgreSQL). Newest first."
    search_label = "Search audit log"
    filters = {"action": lambda r: r["action"], "outcome": lambda r: r["outcome"], "actor": lambda r: r["_actor"], "resource": lambda r: r["resource_type"]}
    empty_title = "No audit entries"
    columns = [Col("t", "Time", 0, render=lambda r: when(r["timestamp"])), Col("a", "Action", 0, render=lambda r: r["action"]), Col("o", "Outcome", 0, render=lambda r: r["outcome"]),
               Col("u", "Actor", 80, render=lambda r: r["_actor"]), Col("r", "Resource", 110, render=lambda r: r["resource_type"])]
    BINDINGS = ListDetailView.BINDINGS + [Binding("l", "more", "Load older"), Binding("F", "server_filter", "Server filter")]

    def __init__(self, **kw):
        super().__init__(**kw)
        self.pages = 1
        self.server: dict = {}

    async def fetch(self):
        users = {u["id"]: u["username"] for u in await self.api.list_all("/auth/users")}
        rows: list[dict] = []
        for p in range(1, self.pages + 1):
            chunk = await self.api.get("/auth/audit-logs", page=p, page_size=500, **self.server)
            rows += chunk
            if len(chunk) < 500:
                break
        for r in rows:
            r["_actor"] = users.get(r["actor_id"], (r["actor_id"] or "system")[:8])
        return rows

    def detail(self, r):
        return block(Text(safe(r["action"]), style="bold"), kv(("Time", str(r["timestamp"])), ("Outcome", badge(r["outcome"], "ok" if r["outcome"] == "success" else "danger")), ("Actor", r["_actor"]), ("Resource", f"{r['resource_type']} {r.get('resource_id') or ''}"),
                     ("Assessment", r.get("assessment_id"))), heading("Details"), T(json.dumps(r["details"], indent=2, default=str)))

    def action_more(self) -> None:
        self.pages += 1
        self.action_reload()

    def action_server_filter(self) -> None:
        async def go():
            v = await ask(self.app, FormScreen("Server-side filter", [F("action", "Action (exact)", default=self.server.get("action", "")), F("outcome", "Outcome (exact)", default=self.server.get("outcome", "")),
                                                                      F("assessment_id", "Assessment id", default=self.server.get("assessment_id", ""))], intro="Filters on the server before loading. Use the search box for quick local filtering."))
            if v is not None:
                self.server = {k: x.strip() for k, x in v.items() if x.strip()}
                self.pages = 1
        self.run(go())
