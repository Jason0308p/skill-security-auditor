from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    evidence: str = ""


@dataclass
class ScanReport:
    target: str
    findings: list[Finding] = field(default_factory=list)
    _finding_limit: int | None = field(default=None, repr=False)
    _finding_limit_hit: bool = field(default=False, repr=False)

    @property
    def risk_level(self) -> str:
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        return max(
            (item.severity for item in self.findings),
            key=lambda severity: order[severity],
            default="info",
        )
