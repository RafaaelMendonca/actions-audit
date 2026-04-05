from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from actions_audit.ir import build_ir
from actions_audit.loader import load_workflows
from actions_audit.models import Finding
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import (
    CachePoisoningRule,
    CheckoutPersistCredentialsRule,
    HardcodedContainerCredentialsRule,
    SecretsInheritRule,
    UnpinnedActionRule,
)
from actions_audit.rules.permissions import (
    ExcessivePermissionsRule,
    MissingPermissionsDeclarationRule,
)
from actions_audit.rules.runners import SelfHostedRunnerRule
from actions_audit.rules.shell import (
    ActionsAllowUnsecureCommandsRule,
    CurlPipeBashRule,
    GithubEnvInjectionRule,
    SecretsBulkExposureRule,
    SecretsInRunRule,
    UnsafeInterpolationRule,
)
from actions_audit.rules.triggers import (
    PullRequestTargetMisuseRule,
    SpoofableActorConditionRule,
    UnsoundContainsFilterRule,
    WorkflowRunArtifactPoisoningRule,
    WorkflowRunMissingForkCheckRule,
)
from actions_audit.scoring import ScoringResult, score_findings
from actions_audit.trust import annotate_trust

_RULES = [
    PullRequestTargetMisuseRule(),
    ExcessivePermissionsRule(),
    UnpinnedActionRule(),
    CurlPipeBashRule(),
    UnsafeInterpolationRule(),
    GithubEnvInjectionRule(),
    ActionsAllowUnsecureCommandsRule(),
    SecretsInRunRule(),
    SecretsBulkExposureRule(),
    CheckoutPersistCredentialsRule(),
    CachePoisoningRule(),
    WorkflowRunArtifactPoisoningRule(),
    WorkflowRunMissingForkCheckRule(),
    UnsoundContainsFilterRule(),
    SpoofableActorConditionRule(),
    MissingPermissionsDeclarationRule(),
    SelfHostedRunnerRule(),
    HardcodedContainerCredentialsRule(),
    SecretsInheritRule(),
]


@dataclass
class AnalysisResult:
    scoring_results: list[ScoringResult]
    warnings: list[str] = field(default_factory=list)


def analyze_repo(repo_path: Path) -> AnalysisResult:
    load_result = load_workflows(repo_path)
    scoring_results: list[ScoringResult] = []
    for wf_file in load_result.files:
        findings = _analyze_file(wf_file.content, str(wf_file.path))
        scoring_results.append(score_findings(findings, source_file=str(wf_file.path)))
    return AnalysisResult(scoring_results=scoring_results, warnings=load_result.warnings)


def _analyze_file(content: str, source_file: str) -> list[Finding]:
    workflow = parse_workflow(content)
    ir = build_ir(workflow, source_file=source_file)
    ir = annotate_trust(ir)
    findings: list[Finding] = []
    for rule in _RULES:
        findings.extend(rule.evaluate(ir))
    return findings
