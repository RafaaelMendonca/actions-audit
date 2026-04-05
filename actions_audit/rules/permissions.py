"""
Regra AA002 — ExcessivePermissions.

Detecta workflows ou jobs com permissões mais amplas do que o necessário,
como permissions: write-all ou múltiplos escopos com acesso de escrita.
"""
from __future__ import annotations

from actions_audit.ir import WorkflowIR
from actions_audit.models import Finding, Severity


class ExcessivePermissionsRule:
    id = "AA002"
    severity = Severity.MEDIUM

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        # Verifica permissões no nível do workflow
        if ir.permissions:
            finding = self._check_permissions(ir.permissions, "workflow", ir.source_file)
            if finding:
                findings.append(finding)

        # Verifica permissões no nível de cada job
        for job in ir.jobs:
            if job.permissions:
                finding = self._check_permissions(
                    job.permissions, f"job '{job.id}'", ir.source_file
                )
                if finding:
                    findings.append(finding)

        return findings

    def _check_permissions(
        self, permissions: dict[str, str], context: str, file_path: str
    ) -> Finding | None:
        # Detecta write-all normalizado (DT-001)
        if permissions.get("all") == "write":
            return Finding(
                rule_id=self.id,
                severity=self.severity,
                message=(
                    f"Permissões excessivas no {context}: 'write-all' concede escrita em "
                    "todos os escopos. Declare apenas as permissões mínimas necessárias."
                ),
                file_path=file_path,
            )

        # Detecta qualquer escopo com acesso de escrita
        write_scopes = [scope for scope, level in permissions.items() if level == "write"]
        if write_scopes:
            scopes_str = ", ".join(write_scopes)
            return Finding(
                rule_id=self.id,
                severity=self.severity,
                message=(
                    f"Permissões excessivas no {context}: escopos com escrita detectados "
                    f"({scopes_str}). Verifique se 'write' é realmente necessário."
                ),
                file_path=file_path,
            )

        return None


# ---------------------------------------------------------------------------
# AA015 — MissingPermissionsDeclaration
# ---------------------------------------------------------------------------


class MissingPermissionsDeclarationRule:
    id = "AA015"
    severity = Severity.MEDIUM

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        if not ir.permissions_declared:
            return [Finding(
                rule_id=self.id,
                severity=self.severity,
                message=(
                    "Workflow sem declaração explícita de 'permissions:'. "
                    "Isso herda silenciosamente as permissões padrão da organização, "
                    "que podem incluir write em contents, packages ou deployments. "
                    "Declare 'permissions: {}' no nível do workflow e adicione apenas "
                    "as permissões mínimas necessárias por job."
                ),
                file_path=ir.source_file,
            )]
        return []
