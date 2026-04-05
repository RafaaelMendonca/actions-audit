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


# ---------------------------------------------------------------------------
# AA009 — WorkflowRunArtifactPoisoning
# ---------------------------------------------------------------------------

import re as _re

_DOWNLOAD_ARTIFACT_PREFIX = "actions/download-artifact"


class WorkflowRunArtifactPoisoningRule:
    id = "AA009"
    severity = Severity.HIGH

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        has_workflow_run = any(t.event == "workflow_run" for t in ir.triggers)
        if not has_workflow_run:
            return []

        findings: list[Finding] = []
        for job in ir.jobs:
            step_types = [s.type for s in job.steps]
            action_names = [
                (s.content.split("@")[0] if "@" in s.content else s.content)
                for s in job.steps if s.type == "action"
            ]
            has_download = any(n == _DOWNLOAD_ARTIFACT_PREFIX for n in action_names)
            has_run = "run" in step_types

            if has_download and has_run:
                findings.append(Finding(
                    rule_id=self.id,
                    severity=self.severity,
                    message=(
                        "workflow_run com download de artifact e execução de script. "
                        "Um fork pode envenenar o artifact em execução anterior, "
                        "injetando código malicioso no workflow privilegiado. "
                        "Trate todo conteúdo de artifact como não-confiável e sanitize antes de usar."
                    ),
                    file_path=ir.source_file,
                ))

        return findings


# ---------------------------------------------------------------------------
# AA012 — WorkflowRunMissingForkCheck
# ---------------------------------------------------------------------------

_FORK_CHECK_PATTERN = _re.compile(
    r"head_repository\.fork",
    _re.IGNORECASE,
)


class WorkflowRunMissingForkCheckRule:
    id = "AA012"
    severity = Severity.MEDIUM

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        has_workflow_run = any(t.event == "workflow_run" for t in ir.triggers)
        if not has_workflow_run:
            return []

        # Verifica se algum job ou step tem condição de verificação de fork
        for job in ir.jobs:
            if job.if_condition and _FORK_CHECK_PATTERN.search(job.if_condition):
                return []
            for step in job.steps:
                if step.if_condition and _FORK_CHECK_PATTERN.search(step.if_condition):
                    return []

        return [Finding(
            rule_id=self.id,
            severity=self.severity,
            message=(
                "workflow_run sem verificação de fork. "
                "Este trigger executa com os secrets do repositório base mas é "
                "disparado por runs de forks. Adicione uma condição "
                "'if: github.event.workflow_run.head_repository.fork == false' "
                "para restringir a execução privilegiada."
            ),
            file_path=ir.source_file,
        )]


# ---------------------------------------------------------------------------
# AA018 — UnsoundContainsFilter
# ---------------------------------------------------------------------------

_CONTAINS_RE = _re.compile(r"\bcontains\s*\(", _re.IGNORECASE)
_REF_OR_ACTOR_RE = _re.compile(
    r"github\.(ref|actor|event\.ref)\b",
    _re.IGNORECASE,
)


class UnsoundContainsFilterRule:
    id = "AA018"
    severity = Severity.LOW

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            if self._is_unsafe(job.if_condition):
                findings.append(self._finding(ir.source_file))
            for step in job.steps:
                if self._is_unsafe(step.if_condition):
                    findings.append(self._finding(ir.source_file))

        return findings

    @staticmethod
    def _is_unsafe(condition: str | None) -> bool:
        if not condition:
            return False
        return bool(_CONTAINS_RE.search(condition) and _REF_OR_ACTOR_RE.search(condition))

    def _finding(self, source_file: str) -> Finding:
        return Finding(
            rule_id=self.id,
            severity=self.severity,
            message=(
                "contains() usado para filtrar github.ref ou github.actor é bypassável. "
                "Substring matching permite que um atacante crie um branch cujo nome "
                "satisfaz a condição (ex: 'refs/heads/notmain' passa em contains(github.ref, 'main')). "
                "Use comparação exata com '==' em vez de contains()."
            ),
            file_path=source_file,
        )


# ---------------------------------------------------------------------------
# AA019 — SpoofableActorCondition
# ---------------------------------------------------------------------------

_ACTOR_IN_IF_RE = _re.compile(r"github\.actor", _re.IGNORECASE)


class SpoofableActorConditionRule:
    id = "AA019"
    severity = Severity.LOW

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            if self._has_actor(job.if_condition):
                findings.append(self._finding(ir.source_file))
            for step in job.steps:
                if self._has_actor(step.if_condition):
                    findings.append(self._finding(ir.source_file))

        return findings

    @staticmethod
    def _has_actor(condition: str | None) -> bool:
        if not condition:
            return False
        return bool(_ACTOR_IN_IF_RE.search(condition))

    def _finding(self, source_file: str) -> Finding:
        return Finding(
            rule_id=self.id,
            severity=self.severity,
            message=(
                "github.actor usado como gate de segurança em condição if: é falsificável. "
                "Em triggers pull_request_target e workflow_run, o actor pode ser manipulado. "
                "Use github.event.pull_request.user.login ou verifique o autor via API "
                "com autenticação adequada em vez de depender de github.actor."
            ),
            file_path=source_file,
        )
