"""
Regra AA016 — SelfHostedRunner.

Detecta uso de runners self-hosted, que são máquinas persistentes e
acessíveis a código de PRs de forks, diferente dos runners efêmeros do GitHub.
"""
from __future__ import annotations

from actions_audit.ir import WorkflowIR
from actions_audit.models import Finding, Severity

_SELF_HOSTED = "self-hosted"


class SelfHostedRunnerRule:
    id = "AA016"
    severity = Severity.MEDIUM

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            if _SELF_HOSTED in job.runs_on:
                findings.append(Finding(
                    rule_id=self.id,
                    severity=self.severity,
                    message=(
                        "Runner self-hosted detectado. Runners self-hosted são persistentes: "
                        "código de PRs de forks pode ler credenciais em cache, acessar "
                        "metadados de instância cloud (AWS IMDSv1, GCP metadata) e "
                        "se mover lateralmente na rede interna. "
                        "Use runners efêmeros hospedados pelo GitHub ou "
                        "restrinja o trigger para não aceitar PRs de forks."
                    ),
                    file_path=ir.source_file,
                ))

        return findings
