"""Constants and pure helpers mirroring the backend rules. The server stays authoritative; this is for display and early validation."""
from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime, timezone

ROLES = ["viewer", "analyst", "approver", "admin"]
ROLE_LEVEL = {r: i for i, r in enumerate(ROLES)}
PERMISSIONS = ["viewer", "analyst", "approver"]


def has_role(user: dict | None, role: str) -> bool:
    return bool(user) and ROLE_LEVEL.get(user.get("role"), -1) >= ROLE_LEVEL[role]


STATUS_TRANSITIONS = {"draft": ["active", "archived"], "active": ["paused", "completed"], "paused": ["active", "completed", "archived"],
                      "completed": ["archived"], "archived": []}
ENVIRONMENTS = ["test", "staging", "production"]
EXPERIMENT_TYPES = [("http_status_check", "HTTP status check", "One read-only GET; records the status code."),
                    ("access_differential", "Access differential", "Three read-only GETs on a designated test resource: as its owner, as another test account, and with no credentials."),
                    ("header_review", "Header review", "One read-only GET; records which of the listed response headers are present.")]
# status -> [(action, label, minimum role)]
EXPERIMENT_ACTIONS = {
    "draft": [("submit", "Submit for approval", "analyst")],
    "pending_approval": [("approve", "Approve", "approver"), ("reject", "Reject", "approver")],
    "approved": [("run", "Run", "analyst"), ("rollback", "Roll back", "analyst")],
    "running": [("rollback", "Roll back", "analyst")], "completed": [("rollback", "Roll back", "analyst")],
    "failed": [("rollback", "Roll back", "analyst")], "rejected": [], "rolled_back": [],
}
EXPERIMENT_WAITING = {
    "draft": "Draft. Submit it for approval when it is ready.",
    "pending_approval": "Waiting for approval by a person other than the requester.",
    "approved": "Approved. Nothing has been sent yet; running it sends read-only request(s) to the target.",
    "running": "Running.", "completed": "Finished. You can roll it back to close it out and discard its synthetic data.",
    "failed": "The run failed; see the result. Nothing further will be sent.", "rejected": "Rejected. It cannot be run.",
    "rolled_back": "Rolled back and closed.",
}
CLASSIFICATIONS = [("confirmed_vulnerability", "Confirmed vulnerability", "danger"), ("potential_vulnerability", "Potential vulnerability", "warn"),
                   ("informational_observation", "Informational observation", "info"), ("false_positive", "False positive", "neutral"),
                   ("insufficient_evidence", "Insufficient evidence", "neutral")]
STRATEGIES = [("rule", "Rule"), ("configuration", "Configuration"), ("cross_layer", "Cross-layer"), ("state_machine", "State machine"), ("historical", "Historical"),
              ("known_vulnerability", "Known vulnerability"), ("differential", "Differential"), ("manual", "Manual")]
INVARIANT_STATES = ["untested", "holds", "violated", "inconclusive"]
OUTCOMES = [("confirmed", "Confirmed (testing supports it)"), ("disproven", "Disproven"), ("inconclusive", "Inconclusive")]
ACCOUNT_KINDS = [("bearer", "Bearer token (Authorization header)"), ("cookie", "Session cookie"), ("header", "Custom header (e.g. an API key)")]
SEVERITIES = ["info", "low", "medium", "high", "critical"]
HYPOTHESIS_STATUSES = [("open", "Open"), ("experiment_planned", "Experiment planned"), ("validated", "Validated"), ("refuted", "Refuted"), ("closed", "Closed")]
COLLECTORS = [("rdap", "Domain registration (RDAP)", "third-party lookup; does not contact the target", False),
              ("dns", "DNS records", "asks a DNS resolver; does not contact the target", False),
              ("ct", "Certificate transparency", "third-party lookup; does not contact the target", False),
              ("tls", "TLS configuration", "connects to the target", True),
              ("http", "HTTP response metadata", "sends a GET request to the target", True),
              ("api_docs", "Public API descriptions", "sends a few GET requests to well-known paths on the target", True)]
CONTACTS_TARGET = {k for k, _, _, c in COLLECTORS if c}
AGENTS = [("reconnaissance", "Reconnaissance analyst"), ("architecture", "Architecture analyst"), ("application", "Application analyst"),
          ("security_research", "Security research analyst"), ("evidence_validation", "Evidence validation analyst"), ("reporting", "Reporting analyst")]
RECON_CATEGORIES = {"domain_registration", "dns_records", "certificate_transparency", "http_response_metadata", "http_security_headers",
                    "tls_configuration", "technology_fingerprint", "browser_resources", "api_documentation"}
SCOPE_STATES = [("authorized", "Authorized"), ("discovered", "Discovered, not authorized"), ("excluded", "Excluded")]
MATCH_TYPES = [("domain", "Domain (exact)", "example.test - only this host, not its subdomains"), ("wildcard", "Wildcard", "*.example.test - subdomains, not the apex"),
               ("ip", "IP address", "203.0.113.7"), ("cidr", "IP range (CIDR)", "203.0.113.0/24"),
               ("url_prefix", "URL prefix", "https://example.test/admin - that path and below")]
ZONES = {"public_internet": "Public internet", "application": "Application", "data": "Data stores", "external_third_party": "Third parties", "unknown": "Unclassified"}
DB_TECHS = ["", "postgresql", "mysql", "sqlite", "sqlserver"]
MAX_FILES, MAX_CHARS = 2000, 5_000_000      # mirror the server's upload caps

HOST = re.compile(r"^(?=.{1,255}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _utc(s: str) -> datetime:
    s = s.replace("Z", "+00:00")
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def authorization_status(raw: dict, now: datetime | None = None) -> str:
    """authorized | pending | expired (mirrors the server rule; the backend has no 'revoked' state)."""
    now = now or datetime.now(timezone.utc)
    if not all(raw.get(k) for k in ("authorization_reference", "authorized_by", "authorization_valid_from", "authorization_valid_until")):
        return "pending"
    if now < _utc(raw["authorization_valid_from"]):
        return "pending"
    if now > _utc(raw["authorization_valid_until"]):
        return "expired"
    return "authorized"


def day(iso: str | None) -> str:
    return str(iso)[:10] if iso else ""


def when(iso: str | None) -> str:
    return str(iso).replace("T", " ")[:16] if iso else ""


def validate_target(f: dict) -> dict[str, str]:
    e: dict[str, str] = {}
    if not f["name"].strip():
        e["name"] = "Enter a target name."
    if not f["organization"].strip():
        e["organization"] = "Enter the organization that owns the target."
    d = f["base_domain"].strip()
    if not d:
        e["base_domain"] = "Enter the base domain, for example example.test."
    elif not HOST.match(d):
        e["base_domain"] = "Enter a valid domain name without a scheme or path."
    for k, msg in (("authorization_reference", "Enter the authorization reference."), ("authorized_by", "Enter who granted authorization.")):
        if not f[k].strip():
            e[k] = msg
    for k in ("authorization_valid_from", "authorization_valid_until"):
        if not DATE.match(f[k].strip()):
            e[k] = "Use the date format YYYY-MM-DD."
    if not e.get("authorization_valid_from") and not e.get("authorization_valid_until") and f["authorization_valid_until"] < f["authorization_valid_from"]:
        e["authorization_valid_until"] = "The end date must be on or after the start date."
    return e


def validate_rule_value(match: str, raw: str) -> str:
    v = raw.strip().lower()
    if not v:
        return "Enter a value."
    if len(v) > 500:
        return "Use 500 characters or fewer."
    try:
        if match == "domain" and not HOST.match(v):
            return "Enter a host name such as example.test (no scheme, path or wildcard)."
        if match == "wildcard" and not (v.startswith("*.") and HOST.match(v[2:])):
            return "Use the form *.example.test."
        if match == "ip":
            ipaddress.ip_address(v)
        if match == "cidr":
            ipaddress.ip_network(v, strict=False)
    except ValueError:
        return "Enter an IP address." if match == "ip" else "Enter a range such as 203.0.113.0/24."
    if match == "url_prefix" and not re.match(r"^https?://\S+$", v):
        return "Start with http:// or https://."
    return ""


SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".mypy_cache", "dist", "build"}


def read_text_files(paths: list[str]) -> tuple[dict[str, str], list[str]]:
    """Read files/directories locally (nothing is sent until the user confirms). Returns ({relpath: text}, skipped names)."""
    files: dict[str, str] = {}
    skipped: list[str] = []
    total = 0
    todo: list[tuple[str, str]] = []
    for p in paths:
        p = os.path.expanduser(p.strip())
        if not p:
            continue
        if os.path.isdir(p):
            base = os.path.abspath(p)
            for root, dirs, names in os.walk(base):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
                for n in sorted(names):
                    full = os.path.join(root, n)
                    todo.append((full, os.path.relpath(full, os.path.dirname(base))))
        elif os.path.isfile(p):
            todo.append((p, os.path.basename(p)))
        else:
            raise ValueError(f"Not found: {p}")
        if len(todo) > MAX_FILES:
            raise ValueError(f"Too many files (more than {MAX_FILES}). Select a narrower folder.")
    for full, rel in todo:
        if os.path.getsize(full) > MAX_CHARS:
            skipped.append(rel)
            continue
        with open(full, "rb") as fh:
            raw = fh.read()
        if b"\x00" in raw:
            skipped.append(rel)          # binary: not source code
            continue
        text = raw.decode("utf-8", errors="replace")
        total += len(text)
        if total > MAX_CHARS:
            raise ValueError("The selected files are too large (limit 5,000,000 characters in total).")
        files[rel[:500]] = text
    return files, skipped


def split_second_factor(raw: str) -> tuple[str | None, str | None]:
    """One input box for both factors: a 6-digit number is an authenticator code, anything else is a recovery code."""
    v = raw.replace(" ", "").strip()
    if not v:
        return None, None
    return (v, None) if v.isdigit() and len(v) <= 8 else (None, v)
