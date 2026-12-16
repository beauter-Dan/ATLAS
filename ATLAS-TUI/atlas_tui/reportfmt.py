"""Render a stored report (JSON content) as terminal text, Markdown or HTML-free plain text. Everything is sanitized."""
from __future__ import annotations

import json
import os

from rich.console import Group
from rich.text import Text

from .fmt import CLASS_TONE, SEV, T, badge, bullets, heading, kv, safe, words

ORDER = ["confirmed_vulnerability", "potential_vulnerability", "informational_observation", "insufficient_evidence", "false_positive"]


def _findings(c):
    return [(k, f) for k in ORDER for f in c.get("findings", {}).get(k, [])]


def _pct(x):
    return "n/a" if x is None else f"{round(x * 100)}%"


def to_markdown(c: dict) -> str:
    a, t = c["assessment"], c["target"]
    L = [f"# {safe(a['name'])}", "", f"*{safe(c['disclaimer'])}*", "", f"- Target: {safe(t['name'])} ({safe(t['base_domain'])})", f"- Authorization: {safe(t.get('authorization_reference') or 'n/a')} by {safe(t.get('authorized_by') or 'n/a')}",
         f"- Status: {a['status']} · Environment: {a['environment']} · Generated: {safe(c['generated_at'])}", "", "## Scope rules", ""]
    L += [f"- {r['rule_type']} {r['match_type']}: `{safe(r['value'])}`" for r in c["scope_rules"]] or ["- none"]
    L += ["", "## Findings", ""]
    L += [f"- **{words(k)}** [{f.get('severity') or 'no severity'}] {safe(f['title'])} (evidence: {', '.join(f['evidence_ids']) or 'none'})" for k, f in _findings(c)] or ["- none"]
    L += ["", "## Hypotheses (unconfirmed)", ""] + ([f"- [{h['confidence']}] {safe(h['title'])} ({h['status']}; {words(h.get('strategy') or 'rule')}"
                                                          + (f"; outcome: {h['outcome']}" if h.get('outcome') else "") + ")" for h in c["hypotheses"]] or ["- none"])
    L += ["", "## Security properties (invariants)", ""] + ([f"- [{i['state']}] {safe(i['statement'])}" for i in c.get("invariants", [])] or ["- none"])
    m = c.get("metrics")
    if m:
        f = m["findings"]
        L += ["", "## Effectiveness", "", f"- Findings reported: {f['reported']}, confirmed: {f['confirmed']}, false positives: {f['false_positive']}",
              f"- Hypotheses resolved: {m['hypotheses']['resolved']} of {m['hypotheses']['total']}",
              f"- Security-property coverage: {_pct(m['invariants']['coverage'])} ({m['invariants']['total']} properties)"]
    L += ["", "## Assets", ""] + ([f"- {safe(x['value'])} ({words(x['asset_type'])}, {x['scope_state']})" for x in c["assets"]] or ["- none"])
    L += ["", "## Technologies", ""] + ([f"- {safe(x['name'])} {safe(x.get('version') or '')} [{x['confidence']}]" for x in c["technologies"]] or ["- none"])
    L += ["", "## Application routes", ""] + ([f"- {x['method']} {safe(x['path'])} auth={x['auth_required'] if x['auth_required'] is not None else 'unknown'}" for x in c["application_routes"]] or ["- none"])
    L += ["", "## API endpoints", ""] + ([f"- {x['method']} {safe(x['path'])} documented={x['documented']}" for x in c["api_endpoints"]] or ["- none"])
    L += ["", "## Databases", ""] + ([f"- {safe(d['name'])} ({d['technology']}, {d['technology_confidence']}): " + ", ".join(f"{safe(x['name'])}[{x['sensitivity']}]" for x in d["tables"]) for d in c["databases"]] or ["- none"])
    L += ["", "## Unknowns", ""] + ([f"- {safe(u)}" for u in c["unknowns"]] or ["- none"])
    g = c["architecture"]["stats"]
    L += ["", f"Architecture: {g['nodes']} assets, {g['edges']} relationships, {len(c['architecture']['trust_boundaries'])} trust-boundary crossing(s). Evidence items: {c['evidence_count']}.", ""]
    return "\n".join(L)


def to_renderable(c: dict):
    a, t = c["assessment"], c["target"]
    fl = _findings(c)
    parts = [Text(safe(a["name"]), style="bold"), Text(safe(c["disclaimer"]), style="italic dim"),
             kv(("Target", f"{t['name']} ({t['base_domain']})"), ("Authorization", f"{t.get('authorization_reference') or 'n/a'} - {t.get('authorized_by') or 'n/a'}"), ("Status", a["status"]), ("Environment", a["environment"]),
                ("Generated", c["generated_at"]), ("Evidence items", str(c["evidence_count"]))), heading("Scope rules"),
             bullets([f"{r['rule_type']} {r['match_type']}: {r['value']}" for r in c["scope_rules"]], "none"), heading("Findings")]
    parts += [Text.assemble(badge(words(k), CLASS_TONE.get(k, "neutral")), " ", badge(f.get("severity") or "no severity", SEV.get(f.get("severity"), "neutral")), " ", T(f["title"])) for k, f in fl] or [Text("none", style="dim")]
    parts += [heading("Hypotheses (unconfirmed)"), bullets([f"[{h['confidence']}] {h['title']} ({h['status']}; {words(h.get('strategy') or 'rule')}" + (f"; outcome: {h['outcome']}" if h.get('outcome') else "") + ")" for h in c["hypotheses"]], "none"),
              heading("Security properties (invariants)"), bullets([f"[{i['state']}] {i['statement']}" for i in c.get("invariants", [])], "none"),
              heading("Assets"), bullets([f"{x['value']} ({words(x['asset_type'])}, {x['scope_state']})" for x in c["assets"]], "none"),
              heading("Technologies"), bullets([f"{x['name']} {x.get('version') or ''} [{x['confidence']}]" for x in c["technologies"]], "none"),
              heading("Application routes"), bullets([f"{x['method']} {x['path']}  auth={x['auth_required'] if x['auth_required'] is not None else 'unknown'}" for x in c["application_routes"]], "none"),
              heading("API endpoints"), bullets([f"{x['method']} {x['path']}  documented={x['documented']}" for x in c["api_endpoints"]], "none"),
              heading("Databases"), bullets([f"{d['name']} ({d['technology']}): " + ", ".join(f"{x['name']}[{x['sensitivity']}]" for x in d["tables"]) for d in c["databases"]], "none"),
              heading("Unknowns"), bullets(c["unknowns"], "none")]
    out = []
    for p in parts:
        out += [p, Text("")] if isinstance(p, Text) and p.style == "bold underline" else [p]
    return Group(*out)


def pdf_available() -> bool:
    try:
        import reportlab  # noqa: F401
        return True
    except ImportError:
        return False


def to_pdf(c: dict) -> bytes:
    """Render the report as a PDF (needs the optional 'reportlab' package). All text is sanitized and XML-escaped."""
    import io
    from xml.sax.saxutils import escape
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import ListFlowable, ListItem, Paragraph, SimpleDocTemplate, Spacer

    st = getSampleStyleSheet()
    P = lambda x, style="BodyText": Paragraph(escape(safe(x)), st[style])
    def L(items):
        return ListFlowable([ListItem(P(i)) for i in items] or [ListItem(P("none"))], bulletType="bullet", leftIndent=12)
    a, t, g = c["assessment"], c["target"], c["architecture"]["stats"]
    out = [P(a["name"], "Title"), P(c["disclaimer"], "Italic"), Spacer(1, 6),
           P(f"Target: {t['name']} ({t['base_domain']})"), P(f"Authorization: {t.get('authorization_reference') or 'n/a'} by {t.get('authorized_by') or 'n/a'}"),
           P(f"Status: {a['status']}  Environment: {a['environment']}  Generated: {c['generated_at']}"), P("Scope rules", "Heading2"),
           L([f"{r['rule_type']} {r['match_type']}: {r['value']}" for r in c["scope_rules"]]), P("Findings", "Heading2"),
           L([f"{words(k)} [{f.get('severity') or 'no severity'}] {f['title']} (evidence: {', '.join(f['evidence_ids']) or 'none'})" for k, f in _findings(c)]),
           P("Hypotheses (unconfirmed)", "Heading2"), L([f"[{h['confidence']}] {h['title']} ({h['status']}; {words(h.get('strategy') or 'rule')}" + (f"; outcome: {h['outcome']}" if h.get('outcome') else "") + ")" for h in c["hypotheses"]]),
           P("Security properties (invariants)", "Heading2"), L([f"[{i['state']}] {i['statement']}" for i in c.get("invariants", [])]),
           P("Assets", "Heading2"), L([f"{x['value']} ({words(x['asset_type'])}, {x['scope_state']})" for x in c["assets"]]),
           P("Technologies", "Heading2"), L([f"{x['name']} {x.get('version') or ''} [{x['confidence']}]" for x in c["technologies"]]),
           P("Application routes", "Heading2"), L([f"{x['method']} {x['path']} auth={x['auth_required'] if x['auth_required'] is not None else 'unknown'}" for x in c["application_routes"]]),
           P("API endpoints", "Heading2"), L([f"{x['method']} {x['path']} documented={x['documented']}" for x in c["api_endpoints"]]),
           P("Databases", "Heading2"), L([f"{d['name']} ({d['technology']}): " + ", ".join(f"{x['name']}[{x['sensitivity']}]" for x in d["tables"]) for d in c["databases"]]),
           P("Unknowns", "Heading2"), L(c["unknowns"]),
           Spacer(1, 6), P(f"Architecture: {g['nodes']} assets, {g['edges']} relationships, {len(c['architecture']['trust_boundaries'])} trust-boundary crossing(s). Evidence items: {c['evidence_count']}.")]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title=safe(a["name"]), author="ATLAS").build(out)
    return buf.getvalue()


def write_private(path: str, data: str | bytes, overwrite: bool = False) -> str:
    """Write a file readable only by the current user. Refuses to overwrite unless asked."""
    path = os.path.abspath(os.path.expanduser(path))
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w", **({} if isinstance(data, bytes) else {"encoding": "utf-8"})) as fh:
        fh.write(data)
    return path


def render_json(c: dict) -> str:
    return json.dumps(c, indent=2, default=str)
