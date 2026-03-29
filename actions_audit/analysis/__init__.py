from __future__ import annotations

from pathlib import Path

from actions_audit.ir import build_ir
from actions_audit.loader import load_workflows
from actions_audit.models import Finding
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import UnpinnedActionRule
from actions_audit.rules.permissions import ExcessivePermissionsRule
from actions_audit.rules.shell import CurlPipeBashRule, UnsafeInterpolationRule
from actions_audit.rules.triggers import PullRequestTargetMisuseRule
from actions_audit.scoring import ScoringResult, score_findings
from actions_audit.trust import annotate_trust

_RULES = [
    PullRequestTargetMisuseRule(),
    ExcessivePermissionsRule(),
    UnpinnedActionRule(),
    CurlPipeBashRule(),
    UnsafeInterpolationRule(),
]


def analyze_repo(repo_path: Path) -> list[ScoringResult]:
    workflow_files = load_workflows(repo_path)
    results: list[ScoringResult] = []
    for wf_file in workflow_files:
        findings = _analyze_file(wf_file.content, str(wf_file.path))
        results.append(score_findings(findings, source_file=str(wf_file.path)))
    return results


def _analyze_file(content: str, source_file: str) -> list[Finding]:
    workflow = parse_workflow(content)
    ir = build_ir(workflow, source_file=source_file)
    ir = annotate_trust(ir)
    findings: list[Finding] = []
    for rule in _RULES:
        findings.extend(rule.evaluate(ir))
    return findings
