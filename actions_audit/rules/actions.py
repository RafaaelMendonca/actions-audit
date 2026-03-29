"""
Regra AA003 — UnpinnedAction.

Detecta uso de actions externas referenciadas por tag mutável ou nome de branch
em vez de commit SHA imutável de 40 caracteres hexadecimais.
"""
from __future__ import annotations

import re

from actions_audit.ir import WorkflowIR
from actions_audit.models import Finding, Severity

# SHA completo: exatamente 40 caracteres hexadecimais
_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)


def _is_pinned_sha(ref: str) -> bool:
    return bool(_SHA_RE.match(ref))


def _is_local_action(uses: str) -> bool:
    return uses.startswith("./")


class UnpinnedActionRule:
    id = "AA003"
    severity = Severity.MEDIUM

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "action":
                    continue
                uses = step.content
                if _is_local_action(uses):
                    continue

                if "@" not in uses:
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            f"Action '{uses}' não possui referência de versão. "
                            "Fixe a action por commit SHA completo (40 caracteres hex)."
                        ),
                        file_path=ir.source_file,
                    ))
                    continue

                ref = uses.split("@", 1)[1]
                if not _is_pinned_sha(ref):
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            f"Action '{uses}' está referenciada por '{ref}' (tag ou branch mutável). "
                            "Use um commit SHA completo (40 caracteres hex) para garantir imutabilidade."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings
