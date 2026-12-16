"""Passive discovery strategies. They only read evidence ATLAS already holds; nothing here contacts a target.

* invariants      - security properties that should always hold, derived from observed structure
* cross-layer     - hypotheses that only appear when routes, API descriptions and database tables are read together
* configuration   - weak TLS / missing headers, turned into hypotheses with their evidence
A hypothesis is never a finding: each lists assumptions, missing evidence and (new) contradicting evidence."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import ApiEndpoint, ApplicationRoute, DatabaseSchema, DatabaseTable, Evidence, Invariant

PARAM = re.compile(r"\{\w+\}|:\w+|<[\w:]+>")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_VER = re.compile(r"^v\d+$", re.I)
KEY_HEADERS = ("strict-transport-security", "content-security-policy")
WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def resource_of(path: str) -> str:
    """'/api/v1/orders/{order_id}/cancel' -> 'order'. Plural/singular are treated alike so a route and its table meet."""
    segs = [s for s in path.strip("/").split("/") if s and not PARAM.fullmatch(s) and not _VER.match(s) and s.lower() != "api"]
    if not segs:
        return ""
    r = segs[0].lower()
    return r[:-1] if len(r) > 3 and r.endswith("s") else r


def _norm(path: str) -> str:
    return PARAM.sub("{}", path)


def _h(*a, **k):
    from app.services.hypotheses import _h as make
    return make(*a, **k)


# ------------------------------------------------------------------ invariants
def _upsert_invariant(db: Session, aid: str, key: str, statement: str, category: str, subject: str, basis: list[str], origin="derived") -> bool:
    if db.scalar(select(Invariant.id).where(Invariant.assessment_id == aid, Invariant.key == key[:300])):
        return False
    try:
        with db.begin_nested():
            db.add(Invariant(assessment_id=aid, key=key[:300], statement=statement, category=category, subject=subject[:300],
                             basis_evidence_ids=sorted({b for b in basis if b}), origin=origin))
            db.flush()
        return True
    except IntegrityError:
        return False


def inventory(db: Session, aid: str) -> dict[str, dict]:
    """resource -> {'routes': [...], 'apis': [...], 'tables': [...]} across the layers ATLAS has seen."""
    inv: dict[str, dict] = {}
    slot = lambda r: inv.setdefault(r, {"routes": [], "apis": [], "tables": []})
    for r in db.scalars(select(ApplicationRoute).where(ApplicationRoute.assessment_id == aid)).all():
        if (res := resource_of(r.path)):
            slot(res)["routes"].append(r)
    for a in db.scalars(select(ApiEndpoint).where(ApiEndpoint.assessment_id == aid)).all():
        if (res := resource_of(a.path)):
            slot(res)["apis"].append(a)
    schemas = {s.id: s for s in db.scalars(select(DatabaseSchema).where(DatabaseSchema.assessment_id == aid)).all()}
    for t in db.scalars(select(DatabaseTable).where(DatabaseTable.schema_id.in_(list(schemas) or [""]))).all():
        res = t.name.lower().split(".")[-1]
        res = res[:-1] if len(res) > 3 and res.endswith("s") else res
        slot(res)["tables"].append((t, schemas[t.schema_id]))
    return inv


def derive_invariants(db: Session, aid: str) -> int:
    n = 0
    inv = inventory(db, aid)
    for res, layers in inv.items():
        for r in layers["routes"]:
            if r.method in MUTATING:
                n += _upsert_invariant(db, aid, f"auth.required:{r.method} {r.path}", f"{r.method} {r.path} must only succeed for an authenticated caller.",
                                       "authentication", r.path, [r.evidence_id])
            if PARAM.search(r.path):
                n += _upsert_invariant(db, aid, f"ownership:{r.method} {r.path}", f"{r.method} {r.path} must only return or change a record the caller is authorized to access.",
                                       "authorization_ownership", r.path, [r.evidence_id] + [t[1].evidence_id for t in layers["tables"]])
        ops = {(r.method, _norm(r.path)) for r in layers["routes"]} | {(a.method, _norm(a.path)) for a in layers["apis"]}
        if len(ops) >= 2:
            ev = [r.evidence_id for r in layers["routes"]] + [a.evidence_id for a in layers["apis"]]
            n += _upsert_invariant(db, aid, f"consistency:{res}", f"Every operation on '{res}' enforces the same authentication and ownership rules.",
                                   "consistency", res, ev)
        for t, s in layers["tables"]:
            if t.sensitivity in ("confidential", "restricted"):
                n += _upsert_invariant(db, aid, f"exposure:{s.name}.{t.name}", f"Data from table {t.name} ({t.sensitivity}) is never returned to a caller who is not entitled to it.",
                                       "data_exposure", t.name, [s.evidence_id])
    return n


# ------------------------------------------------------------------ cross-layer correlation
def cross_layer_candidates(db: Session, aid: str) -> list[dict]:
    out = []
    for res, L in inventory(db, aid).items():
        routes, apis, tables = L["routes"], L["apis"], L["tables"]
        owner_tables = [(t, s) for t, s in tables if t.ownership_columns]
        # 1) the same resource is guarded differently by different operations (the 'ownership enforced inconsistently' pattern)
        guarded = [r for r in routes if r.auth_required is True]
        unclear = [r for r in routes if r.auth_required is not True and (r.method in MUTATING or PARAM.search(r.path))]
        if guarded and unclear:
            ev = [r.evidence_id for r in unclear] + [t[1].evidence_id for t in owner_tables]
            cites = ", ".join(f"{r.method} {r.path}" for r in unclear[:4])
            out.append(_h("authentication_authorization_boundary", f"Operations on '{res}' appear to enforce authentication inconsistently",
                          f"{len(guarded)} operation(s) on '{res}' show an authentication check while {cites} show none, and all of them reach the same resource"
                          + (f" (owner-scoped table {owner_tables[0][0].name})" if owner_tables else "") + ". Guards that differ between operations on one resource are a common source of access-control gaps.",
                          ev + [r.evidence_id for r in guarded[:1]], ["The resource is shared by these operations", "No gateway-level policy applies the same rule to all of them"],
                          ["Handler source or middleware for the unguarded operations", "Runtime behaviour with designated test accounts"],
                          "medium" if owner_tables else "low",
                          "Review the unguarded handlers first. Then plan an approved access-differential experiment with two designated test accounts against a designated test resource.",
                          strategy="cross_layer", contra=[r.evidence_id for r in guarded], inv=f"consistency:{res}"))
        # 2) documentation promises security that the analysed code does not show
        for a in apis:
            if not a.auth_scheme:
                continue
            match = [r for r in routes if r.method == a.method and _norm(r.path) == _norm(a.path)]
            if match and all(r.auth_required is not True for r in match):
                out.append(_h("api_trust_assumptions", f"{a.method} {a.path} documents a security requirement the source does not show",
                              f"The public API description declares '{a.auth_scheme}' for this operation, but static analysis found no authentication check on the matching route. Either enforcement lives elsewhere (gateway, middleware) or the documentation overstates it.",
                              [a.evidence_id] + [r.evidence_id for r in match], ["Enforcement is in the application layer"], ["Gateway/middleware configuration"], "low",
                              "Compare the gateway policy with the documentation; confirm in staging with an approved unauthenticated status check.",
                              strategy="cross_layer", contra=[], inv=f"auth.required:{a.method} {match[0].path}"))
        # 3) sensitive data reachable through operations the public description does not mention
        sens = [(t, s) for t, s in tables if t.sensitivity in ("confidential", "restricted")]
        documented = {(a.method, _norm(a.path)) for a in apis}
        undocumented = [r for r in routes if apis and (r.method, _norm(r.path)) not in documented]
        if sens and undocumented:
            out.append(_h("architectural_inconsistencies", f"Sensitive '{res}' data is reachable through operations the API description omits",
                          f"Table {sens[0][0].name} is classified {sens[0][0].sensitivity}, and {len(undocumented)} source route(s) on '{res}' are absent from the published API description (for example {undocumented[0].method} {undocumented[0].path}). Operations outside the documented surface are reviewed less.",
                          [s[1].evidence_id for s in sens[:1]] + [r.evidence_id for r in undocumented[:3]] + [a.evidence_id for a in apis[:1]],
                          ["The omitted operations are externally reachable"], ["Gateway exposure rules", "Whether the routes are internal-only"], "medium",
                          "Ask the owner whether the routes are internal and confirm exposure by configuration review; no traffic needed.",
                          strategy="cross_layer", inv=f"exposure:{sens[0][1].name}.{sens[0][0].name}"))
    return out


# ------------------------------------------------------------------ configuration analysis
def _parse_dt(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def configuration_candidates(db: Session, aid: str, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    out = []
    for ev in db.scalars(select(Evidence).where(Evidence.assessment_id == aid, Evidence.category == "tls_configuration")).all():
        p, host = ev.payload or {}, (ev.reference or "").replace("tls://", "").split(":")[0]
        if p.get("protocol") in WEAK_TLS:
            out.append(_h("protocol_interpretation_differences", f"{host} negotiated a deprecated TLS version ({p['protocol']})",
                          "A protocol version with known weaknesses was negotiated. Clients and middleboxes may also downgrade to it.", [ev.id],
                          ["The negotiated version is what ordinary clients get"], ["Server TLS configuration", "Whether a CDN terminates TLS in front"], "medium",
                          "Review the TLS configuration; no further testing needed.", strategy="configuration"))
        if p.get("verified") is False:
            out.append(_h("third_party_dependencies", f"{host} presented a certificate that did not verify",
                          f"Chain verification failed ({str(p.get('verify_error') or 'unspecified')[:160]}). Clients may reject it or users may be trained to click through warnings.", [ev.id],
                          ["The failure is not specific to this probe's trust store"], ["Certificate chain and intermediate configuration"], "medium",
                          "Check the certificate chain with the owner.", strategy="configuration"))
        exp = _parse_dt(p.get("not_after"))
        if exp and exp < now + timedelta(days=30):
            state = "has expired" if exp < now else "expires within 30 days"
            out.append(_h("third_party_dependencies", f"Certificate for {host} {state}", f"The certificate's end date is {exp.date()}.", [ev.id],
                          ["No automated renewal is in place"], ["Renewal process"], "medium", "Confirm renewal arrangements with the owner.", strategy="configuration"))
    for ev in db.scalars(select(Evidence).where(Evidence.assessment_id == aid, Evidence.category == "http_security_headers")).all():
        miss = [h for h in (ev.payload or {}).get("missing", []) if h in KEY_HEADERS]
        if miss:
            out.append(_h("architectural_inconsistencies", f"Security headers missing on {ev.reference}: {', '.join(miss)}",
                          "Browser-enforced protections are not requested by the server. Their absence is a hardening gap, not proof of an exploitable flaw.", [ev.id],
                          ["Headers are not added by another layer for real users"], ["Edge/CDN configuration"], "low",
                          "Review header configuration; an approved header-review experiment can re-check it.", strategy="configuration"))
    return out
