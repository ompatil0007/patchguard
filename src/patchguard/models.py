from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum

class Severity(str, Enum):
    CRITICAL = "critical"; HIGH = "high"; MEDIUM = "medium"; LOW = "low"; INFO = "info"
    @property
    def rank(self) -> int:
        return {"critical":5,"high":4,"medium":3,"low":2,"info":1}[self.value]
    @property
    def weight(self) -> int:
        return {"critical":40,"high":25,"medium":10,"low":3,"info":1}[self.value]

@dataclass
class DiffLine:
    kind: str  # add | del | context
    content: str
    new_lineno: int | None = None
    old_lineno: int | None = None

@dataclass
class FileDiff:
    path: str
    old_path: str | None = None
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False
    lines: list[DiffLine] = field(default_factory=list)
    @property
    def additions(self) -> int: return sum(1 for l in self.lines if l.kind=="add")
    @property
    def deletions(self) -> int: return sum(1 for l in self.lines if l.kind=="del")
    @property
    def added_lines(self) -> list[DiffLine]: return [l for l in self.lines if l.kind=="add"]

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    path: str
    line: int | None
    message: str
    suggestion: str
    snippet: str = ""
    confidence: float = 0.9
    source: str = "rule"
    cwe: str = ""
    reference: str = ""
    def to_dict(self) -> dict:
        d = asdict(self); d["severity"] = self.severity.value; return d

@dataclass
class ReviewResult:
    files: list[FileDiff]
    findings: list[Finding]
    risk_score: int
    verdict: str  # approve | comment | request_changes
    summary: str
    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict, "risk_score": self.risk_score, "summary": self.summary,
            "files": [{"path":f.path,"additions":f.additions,"deletions":f.deletions,
                       "is_new":f.is_new,"is_deleted":f.is_deleted,"is_binary":f.is_binary} for f in self.files],
            "findings": [f.to_dict() for f in self.findings],
            "counts": {s.value: sum(1 for f in self.findings if f.severity==s) for s in Severity},
        }
