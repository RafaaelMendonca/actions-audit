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


# ---------------------------------------------------------------------------
# AA006 — GithubEnvInjection
# ---------------------------------------------------------------------------

# Detecta escrita em $GITHUB_ENV ou $GITHUB_PATH
_GITHUB_ENV_WRITE_RE = re.compile(
    r">>\s*\$\{?GITHUB_ENV\}?|>>\s*\"\$\{?GITHUB_ENV\}?\"",
    re.IGNORECASE,
)
_GITHUB_PATH_WRITE_RE = re.compile(
    r">>\s*\$\{?GITHUB_PATH\}?|>>\s*\"\$\{?GITHUB_PATH\}?\"",
    re.IGNORECASE,
)


class GithubEnvInjectionRule:
    id = "AA006"
    severity = Severity.CRITICAL

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        for job in ir.jobs:
            for step in job.steps:
                if step.type != "run":
                    continue
                if step.trust_level != TrustLevel.UNTRUSTED:
                    continue
                content = step.content
                if _GITHUB_ENV_WRITE_RE.search(content) or _GITHUB_PATH_WRITE_RE.search(content):
                    findings.append(Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        message=(
                            "Dado não confiável escrito em $GITHUB_ENV ou $GITHUB_PATH. "
                            "Isso permite injeção de variáveis de ambiente em steps subsequentes. "
                            "Nunca escreva dados não confiáveis nessas variáveis especiais."
                        ),
                        file_path=ir.source_file,
                    ))

        return findings


# ---------------------------------------------------------------------------
# AA007 — ActionsAllowUnsecureCommands
# ---------------------------------------------------------------------------


class ActionsAllowUnsecureCommandsRule:
    id = "AA007"
    severity = Severity.CRITICAL

    def evaluate(self, ir: WorkflowIR) -> list[Finding]:
        findings: list[Finding] = []

        if self._has_flag(ir.env):
            findings.append(self._finding(ir.source_file))
            return findings

        for job in ir.jobs:
            if self._has_flag(job.env):
                findings.append(self._finding(ir.source_file))
                continue
            for step in job.steps:
                if self._has_flag(step.env):
                    findings.append(self._finding(ir.source_file))

        return findings

    @staticmethod
    def _has_flag(env: dict[str, str]) -> bool:
        for key, value in env.items():
            if key.upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and value.lower() == "true":
                return True
        return False

    def _finding(self, source_file: str) -> Finding:
        return Finding(
            rule_id=self.id,
            severity=self.severity,
            message=(
                "ACTIONS_ALLOW_UNSECURE_COMMANDS=true reabilita comandos de workflow "
                "deprecados (CVE-2020-15228). Isso permite injeção de variáveis de ambiente "
                "via '::set-env::' por qualquer step que imprima dados controlados pelo usuário. "
                "Remova esta flag e use $GITHUB_ENV com dados sanitizados."
            ),
            file_path=source_file,
        )
