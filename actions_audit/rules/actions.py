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
    severity = Severity.HIGH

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


# ---------------------------------------------------------------------------
# AA008 — CheckoutPersistCredentials
# ---------------------------------------------------------------------------


class CheckoutPersistCredentialsRule:
    id = "AA008"
    severity = Severity.HIGH

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "action":
                    continue
                uses = step.content
                # Detecta qualquer variante de actions/checkout (com ou sem ref)
                action_name = uses.split("@")[0] if "@" in uses else uses
                if action_name != "actions/checkout":
                    continue
                # persist-credentials padrão é true; só é seguro se explicitamente false
                if step.with_inputs.get("persist-credentials", "true").lower() != "false":
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            "actions/checkout sem 'persist-credentials: false'. "
                            "Por padrão, o token GITHUB_TOKEN é armazenado em disco e "
                            "pode ser lido por código malicioso em steps subsequentes. "
                            "Adicione 'with: persist-credentials: false' quando o token "
                            "não for necessário após o checkout."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings


# ---------------------------------------------------------------------------
# AA017 — CachePoisoning
# ---------------------------------------------------------------------------

_POISONABLE_TRIGGERS = frozenset({"release", "push"})
_CACHE_ACTION_PREFIX = "actions/cache"


class CachePoisoningRule:
    id = "AA017"
    severity = Severity.LOW

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        trigger_events = {t.event for t in ir.triggers}
        if not trigger_events & _POISONABLE_TRIGGERS:
            return []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "action":
                    continue
                action_name = step.content.split("@")[0] if "@" in step.content else step.content
                if action_name == _CACHE_ACTION_PREFIX:
                    return [Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            "Cache restaurado em workflow de release ou push. "
                            "Um cache envenenado por PR de fork em execução anterior "
                            "pode introduzir código malicioso na build de produção. "
                            "Considere desabilitar o cache em workflows privilegiados "
                            "ou usar restore-keys restritos."
                        ),
                        file_path=ir.source_file,
                    )]

        return []
