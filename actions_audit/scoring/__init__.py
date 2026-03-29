from __future__ import annotations

from dataclasses import dataclass

from actions_audit.models import Finding, Severity

_SEVERITY_ORDER = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]

_SEVERITY_WEIGHTS = {
    Severity.INFO: 1.0,
    Severity.LOW: 2.0,
    Severity.MEDIUM: 5.0,
    Severity.HIGH: 8.0,
    Severity.CRITICAL: 10.0,
}


@dataclass
class ScoringResult:
    findings: list[Finding]
    severity: Severity | None
    score: float
    source_file: str = ""


def score_findings(findings: list[Finding], source_file: str = "") -> ScoringResult:
    deduplicated = _deduplicate(findings)
    severity = _max_severity(deduplicated)
    score = _calculate_score(deduplicated)
    return ScoringResult(
        findings=deduplicated,
        severity=severity,
        score=score,
        source_file=source_file,
    )


def _deduplicate(findings: list[Finding]) -> list[Finding]:
    best: dict[tuple[str, str, str], Finding] = {}
    for f in findings:
        key = (f.rule_id, f.file_path, f.message)
        if key not in best or _SEVERITY_ORDER.index(f.severity) > _SEVERITY_ORDER.index(best[key].severity):
            best[key] = f
    return list(best.values())


def _max_severity(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max(findings, key=lambda f: _SEVERITY_ORDER.index(f.severity)).severity


def _calculate_score(findings: list[Finding]) -> float:
    if not findings:
        return 0.0
    return sum(_SEVERITY_WEIGHTS[f.severity] for f in findings)
