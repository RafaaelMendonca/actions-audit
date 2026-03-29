"""
Regras AA004 e AA005 — CurlPipeBash e UnsafeInterpolation.

AA004: Detecta execução de scripts baixados da internet sem verificação de integridade.
AA005: Detecta interpolação direta de dados não confiáveis em comandos shell.
"""
from __future__ import annotations

import re

from actions_audit.ir import WorkflowIR
from actions_audit.models import Finding, Severity, TrustLevel

# ---------------------------------------------------------------------------
# AA004 — CurlPipeBash
# ---------------------------------------------------------------------------

# Corresponde a: (curl|wget) [flags...] <url> | (bash|sh|python|python3)
# A URL deve começar com http:// ou https:// para distinguir de arquivos locais
_CURL_PIPE_RE = re.compile(
    r"\b(curl|wget)\b[^\|]*https?://[^\|]*\|\s*(bash|sh|python3?)\b",
    re.IGNORECASE,
)


class CurlPipeBashRule:
    id = "AA004"
    severity = Severity.HIGH

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "run":
                    continue
                if _CURL_PIPE_RE.search(step.content):
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            "Script baixado da internet executado sem verificação de integridade "
                            "(curl/wget | bash/sh/python). Salve o script, verifique o checksum "
                            "e então execute."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings


# ---------------------------------------------------------------------------
# AA005 — UnsafeInterpolation
# ---------------------------------------------------------------------------


class UnsafeInterpolationRule:
    id = "AA005"
    severity = Severity.CRITICAL

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "run":
                    continue
                if step.trust_level == TrustLevel.UNTRUSTED:
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            "Interpolação direta de dado não confiável em comando shell "
                            "(ex: título/corpo de PR, conteúdo de issue). "
                            "Use uma variável de ambiente intermediária via 'env:' para evitar injeção de comandos."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings
