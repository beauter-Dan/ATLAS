"""Rendering helpers. Everything that came from a target or the network is untrusted:
it is stripped of control characters and only ever added as plain text, never parsed as markup."""
from __future__ import annotations

import re
from typing import Iterable

from rich.console import Group
from rich.table import Table
from rich.text import Text

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe(s) -> str:
    """Remove terminal control/escape and bidi-override characters (keeps newline and tab)."""
    return _CTRL.sub("", "" if s is None else str(s)).replace("\x1b", "")


def T(s, style: str = "") -> Text:
    return Text(safe(s), style=style)


def cell(s, style: str = "") -> Text:
    return Text(safe(s).replace("\n", " "), style=style, no_wrap=True, overflow="ellipsis")


TONES = {"ok": "bold black on green", "warn": "bold black on yellow", "danger": "bold white on red", "info": "bold black on cyan", "neutral": "black on grey70"}


def badge(label, tone: str = "neutral") -> Text:
    return Text(f" {safe(label)} ", style=TONES.get(tone, TONES["neutral"]))


CONF = {"low": "neutral", "medium": "warn", "high": "ok"}
VERIF = {"verified": "ok", "unverified": "neutral", "disputed": "danger"}
SCOPE = {"authorized": "ok", "discovered": "warn", "excluded": "danger"}
SENS = {"restricted": "danger", "confidential": "warn", "internal": "neutral", "public": "ok"}
EXP = {"draft": "neutral", "pending_approval": "warn", "approved": "info", "running": "info", "completed": "ok", "failed": "danger", "rejected": "danger", "rolled_back": "neutral"}
AUTHZ = {"authorized": "ok", "pending": "warn", "expired": "danger"}
STATUS = {"draft": "neutral", "active": "ok", "paused": "warn", "completed": "info", "archived": "neutral"}
SEV = {"info": "neutral", "low": "info", "medium": "warn", "high": "danger", "critical": "danger"}
CLASS_TONE = {"confirmed_vulnerability": "danger", "potential_vulnerability": "warn", "informational_observation": "info",
              "false_positive": "neutral", "insufficient_evidence": "neutral"}
INV = {"holds": "ok", "violated": "danger", "inconclusive": "warn", "untested": "neutral"}
OUTCOME = {"confirmed": "danger", "disproven": "ok", "inconclusive": "warn"}
KIND = {"direct_observation": ("ok", "Observed"), "inference": ("info", "Inference"), "hypothesis": ("warn", "Hypothesis"), "unknown": ("neutral", "Unknown"),
        "confirmed": ("danger", "Confirmed")}


def words(s) -> str:
    return safe(s).replace("_", " ")


def kv(*pairs: tuple[str, object]) -> Table:
    t = Table.grid(padding=(0, 2))
    t.add_column(style="dim", no_wrap=True)
    t.add_column(overflow="fold")
    for k, v in pairs:
        t.add_row(k, v if isinstance(v, (Text, Table, Group)) else T(v) if v not in (None, "") else Text("-", style="dim"))
    return t


def heading(s: str) -> Text:
    return Text(s, style="bold underline")


def bullets(items: Iterable, empty: str = "None recorded.") -> Group | Text:
    items = list(items)
    if not items:
        return Text(empty, style="dim")
    return Group(*[Text.assemble("• ", T(i)) for i in items])


def note(s: str, tone: str = "dim") -> Text:
    return Text(s, style="italic dim" if tone == "dim" else "bold yellow")


def block(*parts) -> Group:
    out = []
    for p in parts:
        out += [p, Text("")]
    return Group(*out[:-1]) if out else Group()


def bar(pct: int, width: int = 20) -> Text:
    pct = max(0, min(100, int(pct or 0)))
    n = round(width * pct / 100)
    return Text.assemble(("█" * n, "green"), ("░" * (width - n), "grey50"), f" {pct}%")
