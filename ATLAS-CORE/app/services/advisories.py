"""Known-vulnerability intelligence from advisory data the operator imports (no network lookups).
A match on version alone is never a finding: the hypothesis lists the advisory's conditions as missing evidence."""
from __future__ import annotations

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import enums as E
from app.core.errors import ApiError
from app.models import Advisory, Technology

_NUM = re.compile(r"\d+")


def parse_version(v) -> tuple[int, ...]:
    core = re.split(r"[-+~ ]", str(v).strip().lstrip("vV"), maxsplit=1)[0]
    return tuple(int(x) for x in _NUM.findall(core)) or (0,)


def _cmp(a, b) -> int:
    a, b = list(a), list(b)
    n = max(len(a), len(b))
    a += [0] * (n - len(a)); b += [0] * (n - len(b))
    return (a > b) - (a < b)


def in_range(version: str, rng: dict) -> bool:
    v = parse_version(version)
    lo, fixed, last = rng.get("introduced"), rng.get("fixed"), rng.get("last_affected")
    if lo is not None and _cmp(v, parse_version(lo)) < 0:
        return False
    if fixed is not None and _cmp(v, parse_version(fixed)) >= 0:
        return False
    if last is not None and _cmp(v, parse_version(last)) > 0:
        return False
    return True


def affected(version: str | None, ranges: list[dict]) -> bool:
    return bool(version) and any(in_range(version, r) for r in ranges or [])


def import_items(db: Session, items: list[dict], user) -> dict:
    if not items or len(items) > 1000:
        raise ApiError(422, "invalid_advisories", "Provide 1-1000 advisories per import")
    created = updated = 0
    for i, it in enumerate(items):
        aid_, prod = str(it.get("advisory_id", "")).strip(), str(it.get("product", "")).strip().lower()
        rngs = it.get("ranges") or []
        if not aid_ or len(aid_) > 100 or not prod or len(prod) > 200 or not isinstance(rngs, list) or not rngs:
            raise ApiError(422, "invalid_advisories", f"item {i}: advisory_id, product and at least one range are required")
        for r in rngs:
            if not isinstance(r, dict) or not set(r) <= {"introduced", "fixed", "last_affected"} or not set(r):
                raise ApiError(422, "invalid_advisories", f"item {i}: a range may only use introduced / fixed / last_affected")
        sev = it.get("severity")
        if sev is not None and sev not in E.SEVERITIES:
            raise ApiError(422, "invalid_advisories", f"item {i}: severity must be one of {E.SEVERITIES}")
        row = db.scalar(select(Advisory).where(Advisory.advisory_id == aid_, Advisory.product == prod))
        vals = dict(ranges=rngs, summary=str(it.get("summary", ""))[:2000], severity=sev, conditions=str(it.get("conditions", ""))[:2000],
                    reference=str(it.get("reference", ""))[:500], source=str(it.get("source", "import"))[:100], imported_by=user.id)
        if row:
            for k, v in vals.items():
                setattr(row, k, v)
            updated += 1
        else:
            db.add(Advisory(advisory_id=aid_, product=prod, **vals))
            created += 1
    db.flush()
    return {"created": created, "updated": updated}


def candidates(db: Session, aid: str) -> list[dict]:
    from app.services.hypotheses import _h
    ads = db.scalars(select(Advisory)).all()
    if not ads:
        return []
    by_product: dict[str, list[Advisory]] = {}
    for a in ads:
        by_product.setdefault(a.product, []).append(a)
    out = []
    for t in db.scalars(select(Technology).where(Technology.assessment_id == aid)).all():
        for a in by_product.get(t.name.strip().lower(), []):
            if not affected(t.version, a.ranges):
                continue
            cond = a.conditions.strip()
            out.append(_h("third_party_dependencies", f"{a.advisory_id}: {t.name} {t.version} falls in an affected range",
                          f"Advisory {a.advisory_id} ({a.severity or 'severity not given'}): {a.summary or 'no summary supplied'}. The version disclosed by the target is inside the advisory's affected range.",
                          [t.evidence_id], ["The disclosed version is the version actually running (no backported fix, no proxy rewriting the header)",
                                             *( [f"Advisory conditions hold: {cond}"] if cond else [] )],
                          ["Actual installed version", *( ["Whether the advisory's preconditions apply to this deployment"] if cond else [] )],
                          "low" if cond or t.confidence == "low" else "medium",
                          "Confirm the real version and whether the preconditions apply with the system owner; no active testing is implied by a version match.",
                          strategy="known_vulnerability"))
    return out
