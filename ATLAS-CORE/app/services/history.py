"""Historical analysis: compare an assessment with an earlier one of the same target and flag what got worse."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.models import ApiEndpoint, ApplicationRoute, Asset, Assessment, Evidence, Technology

PARAM = re.compile(r"\{\w+\}|:\w+|<[\w:]+>")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _check(db: Session, cur: str, prev: str) -> tuple[Assessment, Assessment]:
    a, b = db.get(Assessment, cur), db.get(Assessment, prev)
    if not a or not b:
        raise ApiError(404, "not_found", "Assessment not found")
    if cur == prev:
        raise ApiError(422, "invalid_comparison", "Choose a different assessment to compare against")
    if a.target_id != b.target_id:
        raise ApiError(422, "different_target", "Only assessments of the same target can be compared")
    return a, b


def _snap(db: Session, aid: str) -> dict:
    n = lambda p: PARAM.sub("{}", p)
    routes = {(r.method, n(r.path)): r for r in db.scalars(select(ApplicationRoute).where(ApplicationRoute.assessment_id == aid)).all()}
    apis = {(a.method, n(a.path)): a for a in db.scalars(select(ApiEndpoint).where(ApiEndpoint.assessment_id == aid)).all()}
    tech = {(t.name, t.version) for t in db.scalars(select(Technology).where(Technology.assessment_id == aid)).all()}
    assets = {x.value for x in db.scalars(select(Asset).where(Asset.assessment_id == aid)).all()}
    hdr = {}
    for ev in db.scalars(select(Evidence).where(Evidence.assessment_id == aid, Evidence.category == "http_security_headers")).all():
        hdr[ev.reference] = (set((ev.payload or {}).get("missing", [])), ev.id)
    return {"routes": routes, "apis": apis, "tech": tech, "assets": assets, "headers": hdr}


def compare(db: Session, cur: str, prev: str) -> dict:
    a, b = _check(db, cur, prev)
    c, p = _snap(db, cur), _snap(db, prev)
    fmt = lambda k: f"{k[0]} {k[1]}"
    d = {"current": {"id": a.id, "name": a.name}, "previous": {"id": b.id, "name": b.name},
         "routes_added": sorted(fmt(k) for k in c["routes"].keys() - p["routes"].keys()), "routes_removed": sorted(fmt(k) for k in p["routes"].keys() - c["routes"].keys()),
         "auth_regressions": sorted(fmt(k) for k in c["routes"].keys() & p["routes"].keys() if p["routes"][k].auth_required is True and c["routes"][k].auth_required is not True),
         "auth_improvements": sorted(fmt(k) for k in c["routes"].keys() & p["routes"].keys() if p["routes"][k].auth_required is not True and c["routes"][k].auth_required is True),
         "api_added": sorted(fmt(k) for k in c["apis"].keys() - p["apis"].keys()), "api_removed": sorted(fmt(k) for k in p["apis"].keys() - c["apis"].keys()),
         "api_security_lost": sorted(fmt(k) for k in c["apis"].keys() & p["apis"].keys() if p["apis"][k].auth_scheme and not c["apis"][k].auth_scheme),
         "technologies_added": sorted(f"{n} {v or ''}".strip() for n, v in c["tech"] - p["tech"]), "technologies_removed": sorted(f"{n} {v or ''}".strip() for n, v in p["tech"] - c["tech"]),
         "assets_added": sorted(c["assets"] - p["assets"]), "assets_removed": sorted(p["assets"] - c["assets"]),
         "header_regressions": sorted(f"{ref}: {h}" for ref in c["headers"].keys() & p["headers"].keys() for h in (c["headers"][ref][0] - p["headers"][ref][0]))}
    d["summary"] = {k: len(v) for k, v in d.items() if isinstance(v, list)}
    return d


def candidates(db: Session, cur: str, prev: str) -> list[dict]:
    """Hypotheses for what is new or worse. They cite only CURRENT-assessment evidence; the previous assessment is named in the reasoning."""
    from app.services.hypotheses import _h
    a, b = _check(db, cur, prev)
    c, p = _snap(db, cur), _snap(db, prev)
    out = []
    for k in sorted(c["routes"].keys() & p["routes"].keys()):
        if p["routes"][k].auth_required is True and c["routes"][k].auth_required is not True:
            r = c["routes"][k]
            out.append(_h("authentication_authorization_boundary", f"{k[0]} {r.path}: authentication check no longer detected since '{b.name}'",
                          f"In the earlier assessment '{b.name}' this route showed an authentication check; in '{a.name}' it does not. A removed or bypassed check is the kind of change that introduces access-control weaknesses.",
                          [r.evidence_id], ["The analysed code is comparable between the two assessments"], ["Change history for this handler", "Middleware changes between the two versions"], "medium",
                          "Review the change history for this handler and middleware; then plan an approved unauthenticated status check in staging.", strategy="historical",
                          inv=f"auth.required:{r.method} {r.path}"))
    for k in sorted(c["routes"].keys() - p["routes"].keys()):
        r = c["routes"][k]
        if r.method in MUTATING:
            out.append(_h("architectural_inconsistencies", f"New state-changing route {r.method} {r.path} since '{b.name}'",
                          f"This route was not present in '{b.name}'. New state-changing routes deserve review before they reach production.",
                          [r.evidence_id], ["The route is reachable by clients"], ["Design review of the new route", "Test coverage"], "low",
                          "Review the route's authorization and ownership checks.", strategy="historical", inv=f"auth.required:{r.method} {r.path}"))
    for k in sorted(c["apis"].keys() & p["apis"].keys()):
        if p["apis"][k].auth_scheme and not c["apis"][k].auth_scheme:
            x = c["apis"][k]
            out.append(_h("api_trust_assumptions", f"{x.method} {x.path}: documented security requirement removed since '{b.name}'",
                          f"The API description used to declare '{p['apis'][k].auth_scheme}' for this operation and no longer does.", [x.evidence_id],
                          ["The removal reflects a real change in enforcement"], ["Whether enforcement moved to a gateway"], "medium",
                          "Ask the owner whether the requirement was dropped intentionally.", strategy="historical"))
    for ref in sorted(c["headers"].keys() & p["headers"].keys()):
        lost = c["headers"][ref][0] - p["headers"][ref][0]
        if lost:
            out.append(_h("architectural_inconsistencies", f"Security headers regressed on {ref}: {', '.join(sorted(lost))} (present in '{b.name}')",
                          "Headers sent in the earlier assessment are missing now.", [c["headers"][ref][1]], ["The change is not caused by a different probe path"],
                          ["Deployment or edge configuration change"], "medium", "Compare edge configuration between the two deployments.", strategy="historical"))
    return out
