from __future__ import annotations

from rich.text import Text
from textual.binding import Binding

from ..api import ApiError
from ..domain import ENVIRONMENTS, MATCH_TYPES, PERMISSIONS, STATUS_TRANSITIONS, authorization_status, day, validate_rule_value, when
from ..fmt import AUTHZ, STATUS, T, badge, block, heading, kv, note, safe
from ..ui import ConfirmScreen, F, FormScreen, ask
from .base import Col, ListDetailView


class AssessmentsView(ListDetailView):
    title = "Assessments"
    notice = "Status changes and scope rules need an approver. Activation needs a valid target authorization AND at least one permitted rule."
    search_label = "Search assessments"
    filters = {"status": lambda r: r["status"], "environment": lambda r: r["environment"], "target": lambda r: r["_target"]["name"] if r.get("_target") else ""}
    empty_title = "No assessments visible to you"
    empty_hint = "Press n to create one (analysts and above)."
    columns = [Col("name", "Name", 0), Col("t", "Target", 70, render=lambda r: r["_target"]["name"] if r.get("_target") else "?"), Col("env", "Environment", 100, render=lambda r: r["environment"]),
               Col("s", "Status", 0, render=lambda r: badge(r["status"], STATUS.get(r["status"], "neutral")))]
    BINDINGS = ListDetailView.BINDINGS + [Binding("n", "new", "New"), Binding("o", "ops", "Operations"), Binding("t", "status", "Status"), Binding("a", "rule", "Add rule"), Binding("d", "del_rule", "Remove rule"),
                                          Binding("u", "member", "Add/edit member"), Binding("U", "del_member", "Remove member", show=False)]

    def _perm(self, r) -> str:
        """Effective permission on this assessment (display/convenience only; the server enforces it)."""
        u = self.app.user or {}
        if u.get("role") == "admin":
            return "approver"
        me = next((m for m in r.get("_members", []) if m["user_id"] == u.get("id")), None)
        p = me["permission"] if me else "viewer"
        cap = {"viewer": 0, "analyst": 1}.get(u.get("role"), 2)
        return PERMISSIONS[min(PERMISSIONS.index(p), cap)]

    def check_action(self, action, parameters):
        r = self.current
        if action == "new":
            return self.can("analyst")
        if not r:
            return False
        p = self._perm(r)
        if action == "ops":
            return p != "viewer" and self.can("analyst")
        if action == "status":
            return p == "approver" and self.can("approver") and bool(STATUS_TRANSITIONS[r["status"]])
        if action in ("rule", "del_rule"):
            return p == "approver" and self.can("approver") and (action == "rule" or bool(r["_rules"]))
        if action in ("member", "del_member"):
            return self.can("analyst") and (p == "approver" or r["owner_id"] == (self.app.user or {}).get("id") or self.can("admin"))
        return True

    async def fetch(self):
        ass, targets = await self.api.list_all("/assessments"), {t["id"]: t for t in await self.api.list_all("/targets")}
        rules = await self.api.list_all("/scope-rules")
        for a in ass:
            a["_target"] = targets.get(a["target_id"])
            a["_rules"] = [r for r in rules if r["assessment_id"] == a["id"]]
            try:
                a["_members"] = await self.api.get(f"/assessments/{a['id']}/members")
            except ApiError:
                a["_members"] = []
        return ass

    def detail(self, r):
        t = r.get("_target")
        authz = authorization_status(t) if t else "pending"
        hist = r.get("status_history") or []
        rules = [Text.assemble(badge("include" if x["rule_type"] == "include" else "exclude", "ok" if x["rule_type"] == "include" else "danger"), f" {x['match_type']}  ", T(x["value"]), (f"  - {safe(x['note'])}" if x.get("note") else "")) for x in r["_rules"]]
        mem = [Text.assemble(T(m["username"] or m["user_id"][:8]), "  ", (m["permission"], "cyan"), ("  (owner)" if m["is_owner"] else "", "dim")) for m in r["_members"]]
        nxt = STATUS_TRANSITIONS[r["status"]]
        parts = [Text(safe(r["name"]), style="bold"), T(r.get("description") or ""),
                 kv(("Status", badge(r["status"], STATUS.get(r["status"], "neutral"))), ("Environment", r["environment"]), ("Target", f"{t['name']} ({t['base_domain']})" if t else "?"),
                    ("Authorization", badge(authz, AUTHZ[authz])), ("Created", when(r["created_at"])), ("Your permission", self._perm(r)), ("Next status", ", ".join(nxt) or "none (final)")),
                 heading("Scope rules")]
        parts += rules or [Text("No scope rules yet. An approver must add a permitted rule before activation.", style="dim")]
        parts += [heading("Members")] + (mem or [Text("None.", style="dim")])
        parts.append(note("Keys: o operations (collect, analyze, report) · t change status · a add rule · d remove rule · u add/edit member"))
        return block(*parts)

    # ---- actions
    def action_new(self) -> None:
        async def go():
            targets = await self.api.list_all("/targets")
            if not targets:
                return self.app.notify("Register a target first (Targets).", severity="warning")
            v = await ask(self.app, FormScreen("New assessment", [F("t", "Target", "select", "", required=True, options=[(f"{t['name']} ({t['base_domain']})", t["id"]) for t in targets]),
                                                                  F("name", "Name", required=True), F("env", "Environment", "select", "staging", required=True, options=[(e, e) for e in ENVIRONMENTS]),
                                                                  F("d", "Description", "textarea")], intro="You become the owner. An approver adds scope rules and activates it."))
            if v:
                await self.api.post("/assessments", {"target_id": v["t"], "name": v["name"].strip(), "environment": v["env"], "description": v["d"].strip() or None})
                self.app.notify("Assessment created as a draft.")
        self.run(go())

    def action_ops(self) -> None:
        r = self.current
        if r:
            from ..operations import OperationsScreen
            self.app.push_screen(OperationsScreen(r), lambda _: self.action_reload())

    def action_status(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen("Change status", [F("s", "New status", "select", "", required=True, options=[(s, s) for s in STATUS_TRANSITIONS[r["status"]]])],
                                               intro=f"Currently {r['status']}. The server refuses activation without a valid authorization and a permitted scope rule."))
            if v:
                await self.api.post(f"/assessments/{r['id']}/status", {"status": v["s"]})
                self.app.notify(f"Status is now {v['s']}.")
        if r:
            self.run(go())

    def action_rule(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen("Add scope rule", [
                F("rt", "Rule type", "select", "include", required=True, options=[("Permitted (include)", "include"), ("Excluded (exclude)", "exclude")]),
                F("mt", "Match type", "select", "domain", required=True, options=[(f"{l} - {d}", k) for k, l, d in MATCH_TYPES]), F("value", "Value", required=True), F("note", "Note")],
                validate=lambda v: ({"value": m} if (m := validate_rule_value(v["mt"], v["value"])) else {}), intro="Scope is the only thing that makes an asset authorized. Exclusions always win."))
            if v:
                await self.api.post("/scope-rules", {"assessment_id": r["id"], "rule_type": v["rt"], "match_type": v["mt"], "value": v["value"].strip(), "note": v["note"].strip() or None})
                self.app.notify("Scope rule added; assets were reclassified.")
        if r:
            self.run(go())

    def action_del_rule(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen("Remove scope rule", [F("r", "Rule", "select", "", required=True, options=[(f"{x['rule_type']} {x['match_type']} {safe(x['value'])}", x["id"]) for x in r["_rules"]])]))
            if v and await ask(self.app, ConfirmScreen("Remove rule?", "Assets are reclassified immediately; removing a permitted rule can make assets 'discovered' again.", "Remove", danger=True)):
                await self.api.delete(f"/scope-rules/{v['r']}")
                self.app.notify("Rule removed.")
        if r:
            self.run(go())

    def action_member(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen("Add or change a member", [F("u", "Username", required=True), F("p", "Permission", "select", "viewer", required=True, options=[(p, p) for p in PERMISSIONS])],
                                               intro="The permission is capped by the person's global role. The owner cannot be changed."))
            if v:
                u = await self.api.get("/auth/users/lookup", username=v["u"].strip())
                await self.api.put(f"/assessments/{r['id']}/members/{u['id']}", {"permission": v["p"]})
                self.app.notify(f"{u['username']} is now {v['p']}.")
        if r:
            self.run(go())

    def action_del_member(self) -> None:
        r = self.current
        async def go():
            opts = [(f"{m['username'] or m['user_id'][:8]} ({m['permission']})", m["user_id"]) for m in r["_members"] if not m["is_owner"]]
            if not opts:
                return self.app.notify("No removable members.")
            v = await ask(self.app, FormScreen("Remove member", [F("m", "Member", "select", "", required=True, options=opts)]))
            if v:
                await self.api.delete(f"/assessments/{r['id']}/members/{v['m']}")
                self.app.notify("Member removed.")
        if r:
            self.run(go())
