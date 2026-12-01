from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal

MAX_LINE = 160
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"  # DCS/SOS/PM/APC
    r"|\x1b[@-Z\\-_]"  # other 2-byte escapes
)
_NEWLINES = re.compile(r"[\r\n\t\v\f\u0085\u2028\u2029]+")


def sanitise(s: object, cap: int | None = MAX_LINE) -> str:
    """Make untrusted text safe to print: no escapes, control/format chars or newlines; capped."""
    text = _ANSI.sub("", str(s))
    text = _NEWLINES.sub(" ", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co"))
    text = text.strip()
    if cap is not None and len(text) > cap:
        text = text[: cap - 1] + "…"
    return text


class Severity(StrEnum):
    LOW = "low"
    MED = "med"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


_SEVERITY_ORDER = [Severity.LOW, Severity.MED, Severity.HIGH, Severity.CRITICAL]


class Verdict(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class Mode(StrEnum):
    STANDARD = "standard"
    DEEP = "deep"


Source = Literal["static", "identity", "judge", "sandbox", "gate", "trust"]
TargetKind = Literal["npm", "pypi", "git", "local", "remote", "docker"]
ArtifactType = Literal["mcp", "skill", "plugin", "unknown"]


@dataclass
class Finding:
    rule: str
    severity: Severity
    source: Source
    evidence: str
    file: str | None = None
    line: int | None = None
    id: str = ""  # assigned by store


@dataclass(frozen=True)
class Target:
    kind: TargetKind
    raw: str
    name: str = ""
    version: str | None = None
    url: str | None = None
    path: str | None = None
    origin: str | None = None  # a scannable temp copy's real path (gate._materialize): trust and labels use it


@dataclass
class ToolInfo:
    name: str
    description: str
    input_schema: dict | None = None


@dataclass
class PackageMeta:
    name: str
    repo_url: str | None = None
    created_at: datetime | None = None


@dataclass
class Fetched:
    target: Target
    resolved_version: str
    root: Path | None
    content_hash: str
    artifact_type: ArtifactType
    meta: PackageMeta
    remote_tools: list[ToolInfo]
    findings: list[Finding]
    cleanup: Callable[[], None]


RECOMMENDATIONS = ("keep", "keep-with-care", "dont-install", "cant-tell")  # spec §4a
ASSESSMENTS = ("false-alarm", "expected", "real")


@dataclass
class Assessment:
    """The reviewer's take on one counted finding, grounded in a quoted line of the cited file."""
    finding_id: str
    assessment: str  # one of ASSESSMENTS
    why: str
    quote: str
    file: str
    line: int


@dataclass
class Advice:
    """Claude's recommendation (advice, not a verdict). It never changes the verdict, findings or approval."""
    recommendation: str  # one of RECOMMENDATIONS
    summary: str
    per_finding: list[Assessment] = field(default_factory=list)
    reason: str = ""  # why it is cant-tell (timeout, failed check...), or why a recommendation was capped

    @classmethod
    def cant_tell(cls, reason: str) -> "Advice":
        return cls("cant-tell", "", [], reason)


@dataclass
class ScanReport:
    key: str
    target: Target
    resolved_version: str
    mode: Mode
    verdict: Verdict
    findings: list[Finding]
    scanned_at: datetime
    diff_summary: str | None = None
    advice: Advice | None = None


def trust_name(t: Target) -> str:
    """The name trusted snapshots are filed under for a target."""
    if t.kind in ("npm", "pypi", "docker"):
        return f"{t.kind}:{t.name}"
    if t.kind in ("git", "remote"):
        return f"{t.kind}:{t.url or t.raw}"
    return f"local:{t.origin or t.path or t.raw}"


def provisional_finding_id(key: str, f: Finding, ordinal: int) -> str:
    """The id put_report will give this finding unless it collides (then put_report remaps the advice)."""
    mat = f"{key}\0{f.rule}\0{f.file}\0{f.line}\0{f.evidence}\0{ordinal}"
    return "F" + hashlib.sha256(mat.encode()).hexdigest()[:6]
