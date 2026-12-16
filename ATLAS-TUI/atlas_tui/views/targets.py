from __future__ import annotations

from datetime import datetime, timezone

from rich.console import Group
from rich.text import Text
from textual.binding import Binding

from ..domain import authorization_status, day, validate_target, when
from ..fmt import AUTHZ, STATUS, T, badge, block, bullets, heading, kv, words
from ..ui import ConfirmScreen, F, FormScreen, ask
from .base import Col, ListDetailView


class TargetsView(ListDetailView):
    title = "Targets"
    notice = "A target must have a valid authorization record before an assessment can be activated. The server decides; this view shows what it will see."
    search_label = "Search targets"
    filters = {"authorization": lambda r: r["_auth"]}
    empty_title = "No targets visible to you"
    empty_hint = "Press n to register one (analysts and above)."
    columns = [Col("name", "Name", 0), Col("base_domain", "Domain", 0), Col("organization", "Organization", 100),
               Col("auth", "Authorization", 0, render=lambda r: badge(r["_auth"], AUTHZ[r["_auth"]])), Col("n", "Assess.", 90, width=8, render=lambda r: str(len(r["_assessments"])))]
    BINDINGS = ListDetailView.BINDINGS + [Binding("n", "new", "New"), Binding("e", "edit", "Edit"), Binding("D", "delete", "Delete", show=False)]

    def check_action(self, action, parameters):
        if action in ("new", "edit"):
            return self.can("analyst") if action == "new" else (self.can("analyst") and self.current is not None)
        if action == "delete":
            return self.can("admin") and self.current is not None
        return True

    async def fetch(self):
        targets, assessments, rules = await self.api.list_all("/targets"), await self.api.list_all("/assessments"), await self.api.list_all("/scope-rules")
        by_a: dict = {}
        for r in rules:
            by_a.setdefault(r["assessment_id"], []).append(r)
        for t in targets:
            t["_auth"] = authorization_status(t)
            t["_assessments"] = [dict(a, _rules=by_a.get(a["id"], [])) for a in assessments if a["target_id"] == t["id"]]
        return targets

    def detail(self, t):
        auth = kv(("Status", badge(t["_auth"], AUTHZ[t["_auth"]])), ("Reference", t.get("authorization_reference")), ("Authorized by", t.get("authorized_by")),
                  ("Valid from", day(t.get("authorization_valid_from"))), ("Valid until", day(t.get("authorization_valid_until"))))
        parts = [Text(t["name"], style="bold"), kv(("Domain", t["base_domain"]), ("Organization", t.get("organization")), ("Description", t.get("description")), ("Registered", when(t.get("created_at")))),
                 heading("Authorization"), auth]
        parts.append(heading("Assessments and scope"))
        if not t["_assessments"]:
            parts.append(Text("No assessments for this target yet.", style="dim"))
        for a in t["_assessments"]:
            inc = [r["value"] for r in a["_rules"] if r["rule_type"] == "include"]
            exc = [r["value"] for r in a["_rules"] if r["rule_type"] == "exclude"]
            parts.append(Group(Text.assemble((a["name"], "bold"), "  ", badge(a["status"], STATUS.get(a["status"], "neutral"))),
                               kv(("Permitted", T(", ".join(inc) or "none")), ("Excluded", T(", ".join(exc) or "none")))))
        parts.append(Text("Scope is defined per assessment by an approver. Finding an asset never authorizes it.", style="dim italic"))
        return block(*parts)

    def _fields(self, t=None):
        g = (lambda k, d="": (t or {}).get(k) or d)
        f = [F("name", "Name", default=g("name"), required=True), F("organization", "Organization", default=g("organization"), required=True),
             F("base_domain", "Base domain", default=g("base_domain"), required=True, hint="For example example.test - no scheme or path."),
             F("description", "Description", "textarea", default=g("description"))]
        if t is None or self.can("approver"):
            f += [F("authorization_reference", "Authorization reference", default=g("authorization_reference"), required=True),
                  F("authorized_by", "Authorized by", default=g("authorized_by"), required=True),
                  F("authorization_valid_from", "Valid from (YYYY-MM-DD)", default=day(g("authorization_valid_from")), required=True),
                  F("authorization_valid_until", "Valid until (YYYY-MM-DD)", default=day(g("authorization_valid_until")), required=True)]
        return f

    @staticmethod
    def _payload(v):
        p = {"name": v["name"].strip(), "organization": v["organization"].strip(), "base_domain": v["base_domain"].strip().lower(), "description": v["description"].strip() or None}
        for k in ("authorization_reference", "authorized_by"):
            if k in v:
                p[k] = v[k].strip()
        if "authorization_valid_from" in v:
            p["authorization_valid_from"] = v["authorization_valid_from"].strip() + "T00:00:00Z"
            p["authorization_valid_until"] = v["authorization_valid_until"].strip() + "T23:59:59Z"
        return p

    def _validate(self, v):
        full = {"authorization_reference": "x", "authorized_by": "x", "authorization_valid_from": "2000-01-01", "authorization_valid_until": "2000-01-01", **v}
        return validate_target(full)

    def action_new(self) -> None:
        async def go():
            v = await ask(self.app, FormScreen("Register target", self._fields(), validate=self._validate))
            if v:
                await self.api.post("/targets", self._payload(v))
                self.app.notify("Target registered.")
        self.run(go())

    def action_edit(self) -> None:
        t = self.current
        async def go():
            v = await ask(self.app, FormScreen(f"Edit {t['name']}", self._fields(t), validate=self._validate))
            if v:
                new = self._payload(v)
                old = {k: t.get(k) for k in new}
                old["authorization_valid_from"], old["authorization_valid_until"] = ((day(t.get(k)) + s) if t.get(k) else None for k, s in (("authorization_valid_from", "T00:00:00Z"), ("authorization_valid_until", "T23:59:59Z")))
                old["description"] = t.get("description") or None
                changed = {k: x for k, x in new.items() if x != old.get(k)}      # only changed fields, so non-approvers can still edit the rest
                if changed:
                    await self.api.patch(f"/targets/{t['id']}", changed)
                    self.app.notify("Target updated.")
        if t:
            self.run(go())

    def action_delete(self) -> None:
        t = self.current
        async def go():
            if await ask(self.app, ConfirmScreen("Delete target?", f"Delete {t['name']} ({t['base_domain']})? This is refused while assessments still use it.", "Delete", danger=True)):
                await self.api.delete(f"/targets/{t['id']}")
                self.app.notify("Target deleted.")
        if t:
            self.run(go())
