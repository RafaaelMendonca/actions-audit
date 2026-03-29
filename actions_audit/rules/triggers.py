"""
Regra AA001 — PullRequestTargetMisuse.

Detecta uso perigoso de pull_request_target com checkout de código do fork,
que pode resultar em execução de código não confiável com token privilegiado.
"""
from __future__ import annotations

from actions_audit.ir import WorkflowIR
from actions_audit.models import Finding, Severity

_FORK_REF_PATTERNS: frozenset[str] = frozenset({
    "github.event.pull_request.head.sha",
    "github.event.pull_request.head.ref",
    "github.head_ref",
})

_CHECKOUT_ACTION_PREFIX = "actions/checkout"


class PullRequestTargetMisuseRule:
    id = "AA001"
    severity = Severity.HIGH

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        if not any(t.event == "pull_request_target" for t in ir.triggers):
            return []

        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "action":
                    continue
                if not step.content.startswith(_CHECKOUT_ACTION_PREFIX):
                    continue
                ref_value = step.with_inputs.get("ref", "")
                if any(pattern in ref_value for pattern in _FORK_REF_PATTERNS):
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            f"pull_request_target faz checkout de código do fork usando ref "
                            f"não confiável '{ref_value}'. Isso permite que PRs externos "
                            "executem código com acesso ao token privilegiado do repositório."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings
