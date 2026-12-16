"""Controlled, non-destructive experiments. Only whitelisted read-only types exist."""
import re, time
from datetime import datetime, timezone
from urllib.parse import urlparse
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.enums import ROLE_LEVEL
from app.core.errors import ApiError
import hashlib
from app.models import Assessment, Experiment, Hypothesis, Invariant, User
from app.services import accounts, collectors, netguard, normalize, scope
from app.services.audit import audit

ALLOWED_HEADERS = {"accept", "user-agent", "x-request-id", "accept-language"}
FORBIDDEN_PARAM_KEYS = re.compile(r"password|secret|token|cookie|authorization|api[_-]?key|session", re.I)
SYNTH_EMAIL = re.compile(r"^[^@\s]+@([a-z0-9\-]+\.)*(test|example|invalid|localhost|example\.(com|org|net))$", re.I)
EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", re.I)
LONG_DIGITS = re.compile(r"\b\d{9,19}\b")


def validate_synthetic(data) -> None:
    def walk(v):
        if isinstance(v, dict):
            for k, x in v.items():
                if FORBIDDEN_PARAM_KEYS.search(str(k)):
                    raise ApiError(422, "unsafe_synthetic_data", f"Key '{k}' not allowed in synthetic data")
                walk(x)
        elif isinstance(v, list):
            [walk(x) for x in v]
        elif isinstance(v, str):
            for m in re.finditer(r"[^@\s]+@[^@\s]+", v):
                if not SYNTH_EMAIL.match(m.group(0)):
                    raise ApiError(422, "unsafe_synthetic_data", "Emails must use reserved domains (.test, example.*)")
            if LONG_DIGITS.search(v):
                raise ApiError(422, "unsafe_synthetic_data", "Long digit sequences (card/ID-like) are not allowed")
    walk(data or {})


def validate_params(db: Session, a: Assessment, etype: str, params: dict) -> None:
    if FORBIDDEN_PARAM_KEYS.search(" ".join(params.keys())):
        raise ApiError(422, "unsafe_parameters", "Credentials/session material cannot be experiment parameters")
    url = params.get("url")
    if not url or not url.startswith(("http://", "https://")):
        raise ApiError(422, "invalid_parameters", "parameters.url (absolute http/https URL) is required")
    if params.get("method", "GET").upper() not in ("GET", "HEAD"):
        raise ApiError(422, "invalid_parameters", "Only GET/HEAD are permitted (non-destructive)")
    bad = [h for h in params.get("headers", {}) if h.lower() not in ALLOWED_HEADERS]
    if bad:
        raise ApiError(422, "invalid_parameters", f"Headers not allowed: {bad}")
    if etype == "header_review" and not params.get("headers_of_interest"):
        raise ApiError(422, "invalid_parameters", "headers_of_interest is required for header_review")
    if etype == "access_differential":
        if a.environment == "production":
            raise ApiError(422, "production_forbidden", "Differential access tests never run against production")
        if params.get("headers"):
            raise ApiError(422, "invalid_parameters", "access_differential sends only the test accounts' own credentials")
        owner, other = accounts.by_label(db, a.id, params.get("owner", "")), accounts.by_label(db, a.id, params.get("other", ""))
        if owner.id == other.id:
            raise ApiError(422, "invalid_parameters", "owner and other must be different test accounts")
        ctx = netguard.ScopeContext(None, "experiment_validate", collectors.get_transports())
        norm = netguard.authorize_url(db, a.id, url, ctx)[2]
        if norm not in (owner.owns_resources or []):
            raise ApiError(422, "resource_not_designated", "url must be a resource designated as owned by the 'owner' test account")
        if norm in (other.owns_resources or []):
            raise ApiError(422, "invalid_parameters", "the resource is also designated as owned by the 'other' account, so access is not a violation")
        if params.get("invariant_id") and not (db.get(Invariant, params["invariant_id"]) and db.get(Invariant, params["invariant_id"]).assessment_id == a.id):
            raise ApiError(422, "invalid_parameters", "invariant_id is not in this assessment")


def create(db: Session, data: dict, user: User) -> Experiment:
    a = db.get(Assessment, data["assessment_id"])
    if not a:
        raise ApiError(404, "not_found", "Assessment not found")
    if not (data.get("rollback_plan") or "").strip():
        raise ApiError(422, "rollback_required", "A rollback plan is required")
    validate_params(db, a, data["experiment_type"], data.get("parameters") or {})
    validate_synthetic(data.get("synthetic_data"))
    if data.get("hypothesis_id"):
        h = db.get(Hypothesis, data["hypothesis_id"])
        if not h or h.assessment_id != a.id:
            raise ApiError(422, "invalid_hypothesis", "Hypothesis not in this assessment")
    if data["experiment_type"] == "access_differential" and data.get("max_requests", 3) < 3:
        raise ApiError(422, "invalid_parameters", "access_differential needs max_requests of at least 3 (owner, other, anonymous)")
    if a.environment == "production":
        data["max_requests"] = min(data.get("max_requests", 3), 3)
        data["rate_limit_per_minute"] = min(data.get("rate_limit_per_minute", 6), 6)
    ctx = netguard.ScopeContext(user.id, "experiment_create", collectors.get_transports())
    data["parameters"] = {**data["parameters"], "url": netguard.require_url(db, a.id, data["parameters"]["url"], ctx)}
    ctx.flush(db, a.id)
    e = Experiment(**data, requested_by=user.id, status="draft")
    db.add(e); db.flush()
    audit(db, actor_id=user.id, action="experiment.create", resource_type="experiment", resource_id=e.id, assessment_id=a.id)
    return e


def _transition(db, e: Experiment, user, frm: set, to: str, action: str):
    if e.status not in frm:
        raise ApiError(409, "invalid_state", f"Cannot {action} an experiment in state '{e.status}'")
    prev, e.status = e.status, to
    audit(db, actor_id=user.id, action=f"experiment.{action}", resource_type="experiment", resource_id=e.id,
          assessment_id=e.assessment_id, details={"from": prev, "to": to})


def submit(db, e, user):
    _transition(db, e, user, {"draft"}, "pending_approval", "submit")


def approve(db, e, user):
    if ROLE_LEVEL[user.role] < ROLE_LEVEL["approver"]:
        raise ApiError(403, "forbidden", "Approver role required")
    if e.requested_by == user.id:
        raise ApiError(403, "separation_of_duties", "Requester cannot approve their own experiment")
    _transition(db, e, user, {"pending_approval"}, "approved", "approve")
    e.approved_by, e.approved_at = user.id, datetime.now(timezone.utc)


def reject(db, e, user):
    if ROLE_LEVEL[user.role] < ROLE_LEVEL["approver"]:
        raise ApiError(403, "forbidden", "Approver role required")
    _transition(db, e, user, {"pending_approval"}, "rejected", "reject")


def run(db: Session, e: Experiment, user: User):
    if e.status != "approved" or not e.approved_by:
        raise ApiError(409, "approval_required", "Experiment must be approved by a human before it can run")
    a = db.get(Assessment, e.assessment_id)
    url = e.parameters["url"]
    ctx = netguard.ScopeContext(user.id, "experiment_run", collectors.get_transports())
    netguard.require_url(db, a.id, url, ctx)  # scope/authorization re-checked NOW; raises (and audits) if denied
    _transition(db, e, user, {"approved"}, "running", "run")
    e.started_at = datetime.now(timezone.utc)
    gap = 60.0 / e.rate_limit_per_minute if get_settings().env != "test" else 0
    results = []
    try:
        if e.experiment_type == "access_differential":
            _run_differential(db, e, a, url, ctx, gap)
        else:
            for i in range(1 if e.experiment_type == "header_review" else e.max_requests):
                if i:
                    time.sleep(gap)
                r = netguard.safe_fetch(db, a.id, url, ctx, max_redirects=0)  # never follows redirects in experiments
                if r.get("blocked"):
                    raise RuntimeError(f"blocked mid-run: {r['reason']}")
                results.append({"status": r["status"], "headers": r["headers"], "redirect": r.get("redirect")})
            if e.experiment_type == "header_review":
                want = [h.lower() for h in e.parameters["headers_of_interest"]]
                e.result = {"requests": 1, "present": {h: results[0]["headers"].get(h) for h in want if h in results[0]["headers"]},
                            "absent": [h for h in want if h not in results[0]["headers"]]}
            else:
                e.result = {"requests": len(results), "statuses": [r["status"] for r in results]}
            if results[0]["redirect"]:
                e.result["redirect"] = results[0]["redirect"]
            e.status = "completed"
            ob = normalize.record(db, assessment_id=a.id, asset_id=None, category="experiment_result",
                                  source=f"experiment:{e.id}", reference=f"{e.parameters.get('method', 'GET')} {netguard.safe_url(url)}",
                                  confidence="high", description=f"Experiment {e.id} ({e.experiment_type}) result: {e.result}",
                                  payload=e.result)
            e.result = {**e.result, "evidence_id": ob.evidence_id}
    except Exception as ex:
        e.status, e.result = "failed", {"error": f"{type(ex).__name__}: {ex}"}
    ctx.flush(db, a.id)
    e.finished_at = datetime.now(timezone.utc)
    audit(db, actor_id=user.id, action="experiment.finish", resource_type="experiment", resource_id=e.id,
          assessment_id=a.id, details={"status": e.status})
    if e.hypothesis_id and e.status == "completed":
        h = db.get(Hypothesis, e.hypothesis_id)
        if h and h.status == "open":
            h.status = "experiment_planned"


DENY = {401, 403, 404}


def _digest(r: dict) -> dict:
    body = (r.get("body") or "").encode("utf-8", "replace")
    return {"status": r["status"], "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "redirect": bool(r.get("redirect"))}


def judge(owner: dict, other: dict, anon: dict) -> tuple[str, list[str]]:
    """Pure decision rule (unit-tested). Only identical content counts as a violation; anything murkier is inconclusive."""
    if not 200 <= owner["status"] < 300:
        return "inconclusive", [f"the owner account could not read its own resource (HTTP {owner['status']}); the test cannot say anything"]
    reasons, violated = [], False
    for who, r in (("other account", other), ("anonymous caller", anon)):
        if 200 <= r["status"] < 300:
            if r["sha256"] == owner["sha256"]:
                violated = True
                reasons.append(f"{who} received the same content as the owner (HTTP {r['status']}, {r['bytes']} bytes)")
            else:
                reasons.append(f"{who} received HTTP {r['status']} with different content; review manually")
        elif r["status"] not in DENY:
            reasons.append(f"{who} received HTTP {r['status']}, which is not a clear denial")
    if violated:
        return "violated", reasons
    return ("holds", ["both the other account and the anonymous caller were denied"]) if not reasons else ("inconclusive", reasons)


def _run_differential(db: Session, e: Experiment, a: Assessment, url: str, ctx, gap: float):
    owner, other = accounts.by_label(db, a.id, e.parameters["owner"]), accounts.by_label(db, a.id, e.parameters["other"])
    seen = {}
    for i, (who, headers) in enumerate((("owner", accounts.request_headers(owner)), ("other", accounts.request_headers(other)), ("anonymous", None))):
        if i:
            time.sleep(gap)
        r = netguard.safe_fetch(db, a.id, url, ctx, max_redirects=0, headers=headers)
        if r.get("blocked"):
            raise RuntimeError(f"blocked mid-run: {r['reason']}")
        seen[who] = _digest(r)
    verdict, reasons = judge(seen["owner"], seen["other"], seen["anonymous"])
    e.result = {"requests": 3, "verdict": verdict, "reasons": reasons, "owner_account": owner.label, "other_account": other.label,
                "observed": {w: {"status": d["status"], "bytes": d["bytes"], "same_content_as_owner": d["sha256"] == seen["owner"]["sha256"]} for w, d in seen.items()}}
    e.status = "completed"
    ob = normalize.record(db, assessment_id=a.id, asset_id=None, category="experiment_result", source=f"experiment:{e.id}",
                          reference=f"GET {netguard.safe_url(url)} as {owner.label}/{other.label}/anonymous", confidence="high",
                          description=f"Access-differential test {e.id}: invariant {verdict}. " + "; ".join(reasons), payload=e.result)
    e.result = {**e.result, "evidence_id": ob.evidence_id}
    _apply_outcome(db, e, verdict, reasons, ob.evidence_id)


def invariant_for_url(db: Session, aid: str, url: str) -> Invariant | None:
    """The ownership property that covers this resource: 'GET /orders/1002' -> 'ownership:GET /orders/{order_id}'."""
    path = urlparse(url).path
    param = re.compile(r"\{\w+\}|:\w+|<[\w:]+>")
    for i in db.scalars(select(Invariant).where(Invariant.assessment_id == aid, Invariant.category == "authorization_ownership", Invariant.key.like("ownership:GET %")).order_by(Invariant.key)).all():
        segs = i.key.split(" ", 1)[1].strip("/").split("/")
        rx = "^/" + "/".join("[^/]+" if param.fullmatch(x) else re.escape(x) for x in segs) + "$"
        if re.match(rx, path):
            return i
    return None


def _apply_outcome(db: Session, e: Experiment, verdict: str, reasons: list[str], evidence_id: str) -> None:
    """Record what the test established. This resolves the invariant and the hypothesis OUTCOME only: a human still classifies any finding.

    Monotonic by design: a violation is sticky (a pass on a different resource must never clear it), and automation can CONFIRM a
    hypothesis but never DISPROVE one: a single passing resource does not rule out a broader weakness, so that stays a human call."""
    summary = "; ".join(reasons)[:2000]
    inv = db.get(Invariant, e.parameters["invariant_id"]) if e.parameters.get("invariant_id") else None
    h = db.get(Hypothesis, e.hypothesis_id) if e.hypothesis_id else None
    if not inv and h and h.invariant_id:
        inv = db.get(Invariant, h.invariant_id)
    if not inv:
        inv = invariant_for_url(db, e.assessment_id, e.parameters["url"])
    if inv:
        inv.result_evidence_ids = sorted({*(inv.result_evidence_ids or []), evidence_id})
        if verdict == "violated" or (verdict == "holds" and inv.state in ("untested", "inconclusive", "holds")) or (verdict == "inconclusive" and inv.state == "untested"):
            inv.state, inv.rationale = verdict, summary
            inv.resolved_by, inv.resolved_at = e.approved_by, datetime.now(timezone.utc)
    if h:
        if verdict == "violated":
            h.outcome, h.outcome_rationale = "confirmed", summary
        elif h.outcome != "confirmed":
            h.outcome = "inconclusive"
            h.outcome_rationale = (summary + ". " if verdict == "inconclusive" else "No violation on the tested resource: " + summary + ". ") + "This does not rule the hypothesis out elsewhere; a person decides whether it is disproven."


def rollback(db, e, user):
    _transition(db, e, user, {"approved", "running", "completed", "failed"}, "rolled_back", "rollback")
    e.result = {**(e.result or {}), "rollback": "Executed rollback plan: " + e.rollback_plan[:500],
                "note": "Experiments are read-only; rollback records closure and discards synthetic data."}
    e.synthetic_data = {}
