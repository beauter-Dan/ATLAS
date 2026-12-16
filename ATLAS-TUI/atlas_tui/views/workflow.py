"""Hypotheses, experiments, findings and reports."""
from __future__ import annotations

import os

from rich.text import Text
from textual.binding import Binding

from ..api import ApiError
from ..data import with_names
from ..domain import (CLASSIFICATIONS, EXPERIMENT_ACTIONS, EXPERIMENT_TYPES, EXPERIMENT_WAITING, HYPOTHESIS_STATUSES, OUTCOMES, SEVERITIES, STRATEGIES, has_role, day, when)
from ..errors import describe
from ..fmt import CLASS_TONE, CONF, EXP, INV, OUTCOME, SEV, VERIF, T, badge, block, bullets, heading, kv, note, safe, words
from ..reportfmt import pdf_available, render_json, to_markdown, to_pdf, to_renderable, write_private
from ..ui import ConfirmScreen, F, FormScreen, TextScreen, ask
from .base import Col, ListDetailView

conf = lambda r: badge(r["confidence"], CONF.get(r["confidence"], "neutral"))
HSTAT = dict(HYPOTHESIS_STATUSES)
ETYPE = {k: v for k, v, _ in EXPERIMENT_TYPES}


async def assessment_options(api) -> list[tuple[str, str]]:
    return [(f"{a['name']} ({a['status']})", a["id"]) for a in await api.list_all("/assessments")]


async def experiment_form(view, assessment_id: str = "", hypothesis_id: str = "") -> None:
    """Create an experiment (shared by Experiments and Hypotheses). Step 1 picks assessment/hypothesis/type; step 2 depends on the type."""
    api, app = view.api, view.app
    ass = await assessment_options(api)
    hyps = [(f"{h['title'][:60]}", h["id"]) for h in await api.list_all("/hypotheses") if h["status"] != "closed"]
    if not ass:
        return app.notify("No assessments available to you.", severity="warning")
    one = await ask(app, FormScreen("Plan an experiment - step 1 of 2", [
        F("assessment", "Assessment", "select", assessment_id, required=True, options=ass),
        F("hypothesis", "Hypothesis (optional)", "select", hypothesis_id, options=hyps, blank=True),
        F("type", "Type", "select", "http_status_check", required=True, options=[(f"{l} - {d}", k) for k, l, d in EXPERIMENT_TYPES])],
        intro="Experiments are read-only, rate-limited, and need approval from a person other than the requester.", submit="Next"))
    if not one:
        return
    body = {"assessment_id": one["assessment"], "experiment_type": one["type"], **({"hypothesis_id": one["hypothesis"]} if one["hypothesis"] else {})}
    if one["type"] == "access_differential":
        accts = await api.list_all("/test-accounts", assessment_id=one["assessment"])
        if len(accts) < 2:
            return app.notify("This test needs two designated test accounts with designated resources. An approver adds them in the assessment's Operations > Test accounts.", severity="warning", timeout=10)
        by = {a["label"]: a for a in accts}
        res = [(f"{u}  (owned by {a['label']})", u) for a in accts for u in a["owns_resources"]]
        if not res:
            return app.notify("No designated resources yet. Add one to a test account first.", severity="warning", timeout=10)
        def validate(v):
            e = {}
            if v["owner"] == v["other"]:
                e["other"] = "Choose two different accounts."
            elif v["url"] not in by[v["owner"]]["owns_resources"]:
                e["url"] = "This resource is not designated as owned by the owner account."
            elif v["url"] in by[v["other"]]["owns_resources"]:
                e["url"] = "The other account also owns this resource, so access would not be a violation."
            return e
        two = await ask(app, FormScreen("Access differential - step 2 of 2", [
            F("owner", "Owner account (should be able to read it)", "select", accts[0]["label"], required=True, options=[(a["label"], a["label"]) for a in accts]),
            F("other", "Other account (should be refused)", "select", accts[1]["label"], required=True, options=[(a["label"], a["label"]) for a in accts]),
            F("url", "Designated test resource", "select", res[0][1], required=True, options=res),
            F("rollback", "Rollback plan", "textarea", "Read-only GETs on designated synthetic test resources; nothing to restore.", required=True)], validate=validate,
            intro="Sends exactly three GET requests to the resource: as the owner, as the other account, and with no credentials. Nothing is created or changed, and credentials are only sent to this resource.",
            submit="Create"))
        if not two:
            return
        body.update(parameters={"url": two["url"], "owner": two["owner"], "other": two["other"]}, rollback_plan=two["rollback"].strip(), rate_limit_per_minute=12, max_requests=3)
    else:
        def validate(v):
            e = {}
            if not v["url"].startswith(("http://", "https://")):
                e["url"] = "Enter an absolute http:// or https:// URL."
            for k, lo, hi in (("rate", 1, 30), ("max_requests", 1, 5)):
                if not v[k].isdigit() or not lo <= int(v[k]) <= hi:
                    e[k] = f"Enter a whole number from {lo} to {hi}."
            return e
        two = await ask(app, FormScreen("Plan an experiment - step 2 of 2", [
            F("url", "URL to request", required=True, placeholder="https://example.test/", hint="Must be inside the assessment's permitted scope. Read-only GET; redirects are never followed."),
            *([F("headers", "Headers to check", hint="Comma separated, e.g. content-security-policy, x-frame-options")] if one["type"] == "header_review" else []),
            F("rate", "Rate limit per minute (1-30)", default="6", required=True), F("max_requests", "Max requests (1-5)", default="1", required=True),
            F("rollback", "Rollback plan", "textarea", "Read-only request; no state to restore.", required=True)], validate=validate, submit="Create"))
        if not two:
            return
        params = {"url": two["url"].strip()}
        if one["type"] == "header_review":
            params["headers_of_interest"] = [h.strip() for h in two["headers"].split(",") if h.strip()]
        body.update(parameters=params, rollback_plan=two["rollback"].strip(), rate_limit_per_minute=int(two["rate"]), max_requests=int(two["max_requests"]))
    await api.post("/experiments", body)
    app.notify("Experiment created as a draft. Submit it for approval when ready.")


class HypothesesView(ListDetailView):
    title = "Hypotheses"
    notice = "A hypothesis is a research question, not a finding. Nothing here has been confirmed."
    search_label = "Search hypotheses"
    filters = {"status": lambda r: r["status"], "confidence": lambda r: r["confidence"], "category": lambda r: r["category"], "strategy": lambda r: r["strategy"],
               "outcome": lambda r: r.get("outcome") or "open", "assessment": lambda r: r["_assessment"]}
    empty_title = "No hypotheses yet"
    empty_hint = "Use 'Generate hypotheses' in an assessment's Operations."
    columns = [Col("t", "Hypothesis", 0, render=lambda r: r["title"]), Col("c", "Category", 100, render=lambda r: words(r["category"])), Col("conf", "Confidence", 70, render=conf),
               Col("st", "Strategy", 115, render=lambda r: words(r["strategy"])),
               Col("o", "Outcome", 90, render=lambda r: badge(r["outcome"], OUTCOME.get(r["outcome"], "neutral")) if r.get("outcome") else Text("-")),
               Col("s", "Status", 0, render=lambda r: HSTAT.get(r["status"], r["status"]))]
    BINDINGS = ListDetailView.BINDINGS + [Binding("s", "status", "Set status"), Binding("p", "plan", "Plan experiment"), Binding("u", "resolve", "Record outcome")]

    def check_action(self, action, parameters):
        if action in ("status", "plan", "resolve"):
            r = self.current
            return bool(r) and self.can("analyst") and (action != "plan" or r["status"] != "closed")
        return True

    async def fetch(self):
        return await with_names(self.api, "/hypotheses")

    def detail(self, r):
        return block(Text(safe(r["title"]), style="bold"), note("This is a hypothesis, not a finding. Nothing here has been confirmed."),
                     kv(("Strategy", words(r["strategy"])), ("Category", words(r["category"])), ("Origin", "generated by rules" if r["origin"] == "rule_engine" else r["origin"]), ("Confidence", conf(r)),
                        ("Status", HSTAT.get(r["status"], r["status"])), ("Outcome", badge(r["outcome"], OUTCOME.get(r["outcome"], "neutral")) if r.get("outcome") else Text("not tested yet", style="dim")),
                        ("Outcome rationale", r.get("outcome_rationale") or None), ("Security property", r["invariant_id"][:8] if r.get("invariant_id") else None), ("Assessment", r["_assessment"])),
                     heading("Reasoning"), T(r["reasoning"]), heading("Safe validation approach"), T(r["safe_validation_approach"]),
                     note("Experiments are read-only, rate-limited, and need approval from a person other than the requester."),
                     heading("Assumptions"), bullets(r["assumptions"]), heading("Missing evidence"), bullets(r["missing_evidence"]),
                     heading("Evidence for"), bullets([e[:8] for e in r["supporting_evidence_ids"]], "No evidence ids (a hypothesis must cite evidence)."),
                     heading("Evidence against"), bullets([e[:8] for e in r.get("contradicting_evidence_ids", [])], "None found. Absence of contradicting evidence is not proof."),
                     note("An outcome records what testing showed. Only a human-classified finding validates a hypothesis."))

    def action_status(self) -> None:
        r = self.current
        async def go():
            v = await ask(self.app, FormScreen("Change status", [F("status", "Status", "select", r["status"], required=True, options=[(l, k) for k, l in HYPOTHESIS_STATUSES])]))
            if v and v["status"] != r["status"]:
                await self.api.patch(f"/hypotheses/{r['id']}", {"status": v["status"]})
                self.app.notify("Status updated.")
        if r:
            self.run(go())

    def action_plan(self) -> None:
        r = self.current
        if r:
            self.run(experiment_form(self, r["assessment_id"], r["id"]), then_reload=False)

    def action_resolve(self) -> None:
        r = self.current
        async def go():
            ev = await self.api.list_all("/evidence", assessment_id=r["assessment_id"])
            def validate(v):
                if not v["rationale"].strip():
                    return {"rationale": "Enter a rationale."}
                if v["outcome"] == "confirmed" and not v["evidence"]:
                    return {"evidence": "A confirmed outcome needs at least one evidence item."}
                return {}
            v = await ask(self.app, FormScreen("Record an outcome", [
                F("outcome", "Outcome", "select", r.get("outcome") or "inconclusive", required=True, options=[(l, k) for k, l in OUTCOMES]),
                F("rationale", "Rationale", "textarea", required=True, hint="What you tested or reviewed and what it showed."),
                F("evidence", "Evidence", "checks", [], options=[(f"[{e['verification_status']}] {safe(e['description'])[:70]} ({e['id'][:8]})", e["id"]) for e in ev])],
                validate=validate, intro="This does not create a finding. Record a finding separately, from verified evidence."))
            if v:
                await self.api.post(f"/hypotheses/{r['id']}/resolve", {"outcome": v["outcome"], "rationale": v["rationale"].strip(), "evidence_ids": v["evidence"]})
                self.app.notify("Outcome recorded.")
        if r:
            self.run(go())


class ExperimentsView(ListDetailView):
    title = "Experiments"
    notice = "Read-only, rate-limited checks that need approval from a person other than the requester. Running is the only action that sends a request to a target."
    search_label = "Search experiments"
    filters = {"status": lambda r: r["status"], "type": lambda r: r["experiment_type"], "assessment": lambda r: r["_assessment"]}
    empty_title = "No experiments yet"
    empty_hint = "Press n to plan one (analysts and above)."
    columns = [Col("type", "Experiment", 0, render=lambda r: ETYPE.get(r["experiment_type"], r["experiment_type"])), Col("url", "URL", 0, render=lambda r: r["parameters"].get("url", "")),
               Col("s", "Status", 0, render=lambda r: badge(words(r["status"]), EXP.get(r["status"], "neutral"))), Col("a", "Assessment", 110, render=lambda r: r["_assessment"])]
    BINDINGS = ListDetailView.BINDINGS + [Binding("n", "new", "New"), Binding("s", "act('submit')", "Submit"), Binding("a", "act('approve')", "Approve"), Binding("x", "act('reject')", "Reject"),
                                          Binding("R", "act('run')", "Run"), Binding("b", "act('rollback')", "Roll back")]

    def _allowed(self, r) -> set[str]:
        mine = bool(self.app.user) and r.get("requested_by") == self.app.user["id"]
        return {a for a, _, role in EXPERIMENT_ACTIONS.get(r["status"], []) if has_role(self.app.user, role) and not (mine and a in ("approve", "reject"))}   # separation of duties

    def check_action(self, action, parameters):
        if action == "new":
            return self.can("analyst")
        if action == "act":
            r = self.current
            return bool(r) and parameters[0] in self._allowed(r)
        return True

    async def fetch(self):
        return await with_names(self.api, "/experiments")

    def detail(self, r):
        p = r["parameters"]
        mine = bool(self.app.user) and r.get("requested_by") == self.app.user["id"]
        acts = [l for a, l, _ in EXPERIMENT_ACTIONS.get(r["status"], []) if a in self._allowed(r)]
        parts = [Text(ETYPE.get(r["experiment_type"], r["experiment_type"]), style="bold"), T(p.get("url", "")), badge(words(r["status"]), EXP.get(r["status"], "neutral")), note(EXPERIMENT_WAITING.get(r["status"], ""))]
        if mine and r["status"] == "pending_approval":
            parts.append(note("You requested this experiment, so a different approver must approve it.", "warn"))
        parts += [Text("Actions: " + (", ".join(acts) or "none available to you"), style="cyan"),
                  kv(("Assessment", r["_assessment"]), ("Method", p.get("method", "GET")), ("Headers", ", ".join(p.get("headers_of_interest", []))) if r["experiment_type"] == "header_review" else ("Headers", ""),
                     ("Created", day(r["created_at"])), ("Approved", day(r.get("approved_at")))),
                  heading("Safety limits"), kv(("Max requests", str(r["max_requests"])), ("Rate limit", f"{r['rate_limit_per_minute']} per minute"), ("Rollback plan", r["rollback_plan"])),
                  heading("Result")]
        res = r["result"]
        if res and res.get("verdict"):
            obs = res["observed"]
            parts += [Text.assemble("Security property: ", badge(res["verdict"], INV.get(res["verdict"], "neutral"))), bullets(res["reasons"]),
                      kv(*[(w.title(), f"HTTP {o['status']}, {o['bytes']} bytes" + ("  (same content as the owner)" if o["same_content_as_owner"] and w != "owner" else "")) for w, o in obs.items()]),
                      note("Statuses and content hashes only; response bodies and credentials are never stored.")]
        else:
            parts.append(T(render_json(res)) if res else Text("No result yet.", style="dim"))
        return block(*parts)

    def action_new(self) -> None:
        self.run(experiment_form(self))

    def action_act(self, action: str) -> None:
        r = self.current
        if not r or action not in self._allowed(r):
            return
        async def go():
            if action == "run":
                n = 1 if r["experiment_type"] == "header_review" else 3 if r["experiment_type"] == "access_differential" else r["max_requests"]
                body = Text.assemble(f"This will send up to {n} read-only request(s) to\n", (safe(r["parameters"].get("url", "")), "bold"),
                                     ("\n\nTwo of the requests carry a test account's credential: it is sent only to this designated resource." if r["experiment_type"] == "access_differential" else ""),
                                     "\n\nScope and authorization are re-checked now; the run is refused if either has changed.")
                if not await ask(self.app, ConfirmScreen("Run experiment?", body, "Send request", danger=True)):
                    return
            elif action in ("reject", "rollback"):
                if not await ask(self.app, ConfirmScreen(f"{action.title()} experiment?", "This cannot be undone.", action.title(), danger=action == "reject")):
                    return
            try:
                if action == "run":
                    self.app.notify("Running. Experiments are rate-limited, so this can take up to a minute…", timeout=6)
                await self.api.post(f"/experiments/{r['id']}/{action}", timeout=180 if action == "run" else None)
                self.app.notify(f"Experiment {action} done.")
            except ApiError as e:
                self.fail(e)           # the state may have changed under us: reload shows the latest
        self.run(go())


class FindingsView(ListDetailView):
    title = "Findings"
    notice = "Confirming a vulnerability needs an approver on the assessment AND at least one human-verified evidence item. AI can never confirm a finding."
    search_label = "Search findings"
    filters = {"class": lambda r: r["classification"], "severity": lambda r: r.get("severity") or "", "assessment": lambda r: r["_assessment"]}
    empty_title = "No findings yet"
    empty_hint = "Press n to record one from verified evidence."
    columns = [Col("t", "Finding", 0, render=lambda r: r["title"]), Col("c", "Classification", 0, render=lambda r: badge(words(r["classification"]), CLASS_TONE.get(r["classification"], "neutral"))),
               Col("sev", "Severity", 70, render=lambda r: badge(r["severity"], SEV.get(r["severity"], "neutral")) if r.get("severity") else Text("-")), Col("a", "Assessment", 120, render=lambda r: r["_assessment"])]
    BINDINGS = ListDetailView.BINDINGS + [Binding("n", "new", "New"), Binding("c", "classify", "Classify"), Binding("v", "verify", "Verify evidence"), Binding("x", "dispute", "Dispute evidence")]

    def check_action(self, action, parameters):
        if action == "new":
            return self.can("analyst")
        if action in ("classify", "verify", "dispute"):
            return bool(self.current) and self.can("analyst")
        return True

    async def fetch(self):
        rows = await with_names(self.api, "/findings")
        for r in rows:
            ev = []
            for eid in r["evidence_ids"]:
                try:
                    ev.append(await self.api.get(f"/evidence/{eid}"))
                except ApiError:
                    ev.append({"id": eid, "description": "(not found or no access)", "verification_status": "unverified", "confidence": "low", "collection_source": "", "reference": ""})
            r["_evidence"] = ev
        return rows

    def detail(self, r):
        ev = [Text.assemble(badge(e["verification_status"], VERIF.get(e["verification_status"], "neutral")), " ", T(e["description"]), "\n   ", T(f"{e['collection_source']} · {e['reference']} · {e['id'][:8]}", "dim")) for e in r["_evidence"]]
        parts = [Text(safe(r["title"]), style="bold"), T(r["description"]),
                 kv(("Classification", badge(words(r["classification"]), CLASS_TONE.get(r["classification"], "neutral"))), ("Severity", r.get("severity") or "Not set"), ("Rationale", r["rationale"] or "None recorded"), ("Assessment", r["_assessment"])),
                 heading("Evidence")]
        parts += ev or [Text("No evidence is attached to this finding.", style="dim")]
        parts.append(note("Evidence is shown as collected. Treat its text as untrusted input."))
        return block(*parts)

    def action_new(self) -> None:
        async def go():
            ass = await assessment_options(self.api)
            v = await ask(self.app, FormScreen("New finding - step 1 of 2", [F("a", "Assessment", "select", "", required=True, options=ass)], submit="Next"))
            if not v:
                return
            ev = await self.api.list_all("/evidence", assessment_id=v["a"])
            opts = [(f"[{e['verification_status']}] {safe(e['description'])[:70]} ({e['id'][:8]})", e["id"]) for e in ev]
            cls = [(l, k) for k, l, _ in CLASSIFICATIONS if k != "confirmed_vulnerability"]
            w = await ask(self.app, FormScreen("New finding - step 2 of 2", [
                F("title", "Title", required=True), F("description", "Description", "textarea"), F("classification", "Classification", "select", "potential_vulnerability", required=True, options=cls,
                  hint="Create as potential, then use Classify to confirm (needs an approver and verified evidence)."),
                F("severity", "Severity", "select", "", blank=True, options=[(s, s) for s in SEVERITIES]), F("evidence", "Evidence", "checks", [], options=opts, hint="Potential/confirmed findings must cite evidence."),
                F("rationale", "Rationale", "textarea", hint="Required for false positive and insufficient evidence.")]))
            if w:
                await self.api.post("/findings", {"assessment_id": v["a"], "title": w["title"].strip(), "description": w["description"].strip(), "classification": w["classification"],
                                                  "severity": w["severity"] or None, "evidence_ids": w["evidence"], "rationale": w["rationale"].strip()})
                self.app.notify("Finding recorded.")
        self.run(go())

    def action_classify(self) -> None:
        r = self.current
        async def go():
            anyv = any(e["verification_status"] == "verified" for e in r["_evidence"])
            v = await ask(self.app, FormScreen("Change classification", [
                F("c", "Classification", "select", r["classification"], required=True, options=[(l, k) for k, l, _ in CLASSIFICATIONS]),
                F("s", "Severity", "select", r.get("severity") or "", blank=True, options=[(s, s) for s in SEVERITIES]),
                F("r", "Rationale", "textarea", r["rationale"], hint="Required for false positive, insufficient evidence and confirmation.")],
                intro="" if anyv else "Note: no evidence is verified yet. Confirming needs at least one verified item and an approver."))
            if v:
                await self.api.post(f"/findings/{r['id']}/classify", {"classification": v["c"], "severity": v["s"] or None, "rationale": v["r"].strip()})
                self.app.notify("Classification saved.")
        if r:
            self.run(go())

    def _evidence_action(self, status: str) -> None:
        r = self.current
        async def go():
            ev = [e for e in r["_evidence"] if e["verification_status"] != status]
            if not ev:
                return self.app.notify(f"No evidence to mark {status}.")
            v = await ask(self.app, FormScreen(f"Mark evidence {status}", [F("e", "Evidence", "select", ev[0]["id"], required=True, options=[(f"{safe(e['description'])[:70]} ({e['id'][:8]})", e["id"]) for e in ev])],
                                               intro="Only mark evidence verified after you have checked it yourself."))
            if v:
                await self.api.post(f"/evidence/{v['e']}/verify", {"status": status})
                self.app.notify(f"Evidence marked {status}.")
        if r:
            self.run(go())

    def action_verify(self):
        self._evidence_action("verified")

    def action_dispute(self):
        self._evidence_action("disputed")


class ReportsView(ListDetailView):
    title = "Reports"
    notice = "Reports are snapshots. Export as JSON, Markdown, or the server's HTML. Files are written readable by you only."
    search_label = "Search reports"
    filters = {"assessment": lambda r: r["_assessment"]}
    empty_title = "No reports yet"
    empty_hint = "Press g to generate one (analysts and above)."
    columns = [Col("a", "Assessment", 0, render=lambda r: r["_assessment"]), Col("when", "Generated", 0, render=lambda r: when(r["created_at"])), Col("f", "Format", 90, render=lambda r: r["format"]),
               Col("n", "Findings", 80, render=lambda r: str(sum(len(v) for v in r["content"].get("findings", {}).values())))]
    BINDINGS = ListDetailView.BINDINGS + [Binding("g", "generate", "Generate"), Binding("o", "view", "Read"), Binding("e", "export", "Export")]

    def check_action(self, action, parameters):
        if action == "generate":
            return self.can("analyst")
        return bool(self.current) if action in ("view", "export") else True

    async def fetch(self):
        return await with_names(self.api, "/reports")

    def detail(self, r):
        return block(to_renderable(r["content"]))

    def action_view(self) -> None:
        r = self.current
        if r:
            self.app.push_screen(TextScreen(f"Report - {r['_assessment']}", to_renderable(r["content"]), [("e", "Export", self.action_export)]))

    def action_generate(self) -> None:
        async def go():
            ass = await assessment_options(self.api)
            v = await ask(self.app, FormScreen("Generate report", [F("a", "Assessment", "select", "", required=True, options=ass)], submit="Generate"))
            if v:
                await self.api.post(f"/assessments/{v['a']}/reports")
                self.app.notify("Report created.")
        self.run(go())

    def action_export(self) -> None:
        r = self.current
        async def go():
            default = f"atlas-report-{r['id'][:8]}"
            v = await ask(self.app, FormScreen("Export report", [
                F("fmt", "Format", "select", "md", required=True, options=[("Markdown (.md)", "md"), ("JSON (.json)", "json"), ("HTML from the server (.html)", "html")] + ([("PDF (.pdf)", "pdf")] if pdf_available() else []),
                  hint="" if pdf_available() else "PDF needs: pip install 'atlas-tui[pdf]'"),
                F("path", "Save to (folder or file path)", default="./", required=True, hint=f"A folder gets '{default}.<ext>'. Existing files are never overwritten without asking.")]))
            if not v:
                return
            ext = v["fmt"]
            data = to_markdown(r["content"]) if ext == "md" else render_json(r["content"]) if ext == "json" else to_pdf(r["content"]) if ext == "pdf" else await self.api.request("GET", f"/reports/{r['id']}/html", raw=True)
            path = os.path.expanduser(v["path"].strip())
            if os.path.isdir(path) or path.endswith(os.sep):
                path = os.path.join(path, f"{default}.{ext}")
            try:
                out = write_private(path, data)
            except FileExistsError:
                if not await ask(self.app, ConfirmScreen("Overwrite file?", path, "Overwrite", danger=True)):
                    return
                out = write_private(path, data, overwrite=True)
            except OSError as e:
                return self.app.notify(f"Could not write the file: {e.strerror}", severity="error")
            self.app.notify(f"Saved {out}", timeout=10)
        if r:
            self.run(go(), then_reload=False)
