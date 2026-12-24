"""Finding model shared by every check."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    id: str
    title: str
    severity: str = "info"
    category: str = "general"
    target: str = ""
    evidence: str = ""
    reproduce: str = ""
    remediation: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITY_ORDER:
            self.severity = "info"

    def to_dict(self):
        return asdict(self)
