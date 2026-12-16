"""Effectiveness metrics. Deliberately NOT 'number of vulnerabilities reported': what matters is how many reports turned out to be
real, how many were noise, which strategy produced the result, how fast, and how much of the intended security surface was tested."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Assessment, AuditLog, Finding, Hypothesis, Invariant

CLASSES = ["confirmed_vulnerability", "potential_vulnerability", "informational_observation", "false_positive", "insufficient_evidence"]


def _ratio(a: int, b: int):
    return round(a / b, 4) if b else None


def _utc(d: datetime | None):
    return d if d is None or d.tzinfo else d.replace(tzinfo=timezone.utc)


def compute(db: Session, aids: list[str], now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    aids = list(aids)
    if not aids:
        aids = [""]
    findings = db.scalars(select(Finding).where(Finding.assessment_id.in_(aids))).all()
    hyps = db.scalars(select(Hypothesis).where(Hypothesis.assessment_id.in_(aids))).all()
    invs = db.scalars(select(Invariant).where(Invariant.assessment_id.in_(aids))).all()
    by_hyp = {h.id: h for h in hyps}
    cls = Counter(f.classification for f in findings)
    reported, confirmed, fp = len(findings), cls["confirmed_vulnerability"], cls["false_positive"]

    def resolved(h):      # 'inconclusive' is a result but not a resolution
        return h.outcome in ("confirmed", "disproven") or h.status in ("validated", "refuted")

    strat: dict[str, dict] = {}
    slot = lambda s: strat.setdefault(s, {"hypotheses": 0, "resolved": 0, "confirmed": 0, "disproven": 0, "inconclusive": 0, "findings": 0, "confirmed_findings": 0})
    for h in hyps:
        d = slot(h.strategy)
        d["hypotheses"] += 1
        d["resolved"] += resolved(h)
        for o in ("confirmed", "disproven", "inconclusive"):
            d[o] += h.outcome == o
    for f in findings:
        d = slot(by_hyp[f.hypothesis_id].strategy if f.hypothesis_id in by_hyp else "manual")
        d["findings"] += 1
        d["confirmed_findings"] += f.classification == "confirmed_vulnerability"

    # time: hypothesis -> human confirmation (from the audit trail), and assessment hours per confirmed finding
    classify = {}
    for r in db.scalars(select(AuditLog).where(AuditLog.assessment_id.in_(aids), AuditLog.action == "finding.classify").order_by(AuditLog.timestamp)).all():
        if (r.details or {}).get("classification") == "confirmed_vulnerability":
            classify.setdefault(r.resource_id, _utc(r.timestamp))
    hours = [(classify[f.id] - _utc(by_hyp[f.hypothesis_id].created_at)).total_seconds() / 3600
             for f in findings if f.id in classify and f.hypothesis_id in by_hyp]
    ass = db.scalars(select(Assessment).where(Assessment.id.in_(aids))).all()
    spent = sum(max(((_utc(a.updated_at) if getattr(a, "updated_at", None) else now) - _utc(a.created_at)).total_seconds(), 0) for a in ass) / 3600 if ass else 0
    dups = 0
    for r in db.scalars(select(AuditLog).where(AuditLog.assessment_id.in_(aids), AuditLog.action.in_(["hypotheses.generate", "analysis.historical", "advisories.match"]))).all():
        dups += int((r.details or {}).get("skipped_duplicates", 0))

    st, cat = Counter(i.state for i in invs), {}
    for i in invs:
        c = cat.setdefault(i.category, {"total": 0, "tested": 0, "holds": 0, "violated": 0, "inconclusive": 0})
        c["total"] += 1
        c["tested"] += i.state != "untested"
        if i.state != "untested":
            c[i.state] += 1
    return {
        "assessments": len([a for a in aids if a]),
        "findings": {"reported": reported, "by_classification": {c: cls[c] for c in CLASSES}, "confirmed": confirmed, "false_positive": fp,
                     "confirmed_rate": _ratio(confirmed, reported), "false_positive_rate": _ratio(fp, reported)},
        "hypotheses": {"total": len(hyps), "resolved": sum(map(resolved, hyps)), "resolved_rate": _ratio(sum(map(resolved, hyps)), len(hyps)),
                       "by_outcome": {o: sum(h.outcome == o for h in hyps) for o in ("confirmed", "disproven", "inconclusive")}},
        "by_strategy": strat,
        "invariants": {"total": len(invs), "by_state": {s: st[s] for s in ("untested", "holds", "violated", "inconclusive")},
                       "coverage": _ratio(len(invs) - st["untested"], len(invs)), "by_category": cat},
        "efficiency": {"duplicates_eliminated": dups, "median_hours_hypothesis_to_confirmation": round(median(hours), 3) if hours else None,
                       "assessment_hours_per_confirmed_finding": round(spent / confirmed, 3) if confirmed else None},
    }
