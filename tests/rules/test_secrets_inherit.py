"""
Testes para AA014 — SecretsInheritRule.

Detecta secrets: inherit em chamadas de workflow reutilizável, que passa
todos os secrets disponíveis ao workflow chamado, violando o princípio
do menor privilégio.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import SecretsInheritRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_SECRETS_EXPLÍCITOS_EM_JOB_CALL,
    WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL,
    WORKFLOW_SEM_JOB_REUSAVEL,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return SecretsInheritRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_secrets_inherit_em_job_reusavel(self):
        findings = _avaliar(WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL)
        assert len(findings) >= 1

    def test_detecta_secrets_inherit_em_multiplos_jobs(self):
        yaml = """\
name: Multiplos jobs com secrets inherit
on: push
permissions:
  contents: read
jobs:
  build:
    uses: ./.github/workflows/build.yml
    secrets: inherit
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets: inherit
"""
        findings = _avaliar(yaml)
        assert len(findings) == 2


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_secrets_explícitos(self):
        findings = _avaliar(WORKFLOW_SECRETS_EXPLÍCITOS_EM_JOB_CALL)
        assert len(findings) == 0

    def test_nao_detecta_workflow_sem_job_reusavel(self):
        findings = _avaliar(WORKFLOW_SEM_JOB_REUSAVEL)
        assert len(findings) == 0

    def test_nao_detecta_workflow_limpo(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA014(self):
        findings = _avaliar(WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL)
        assert findings[0].rule_id == "AA014"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_secrets_inherit(self):
        findings = _avaliar(WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL)
        msg = findings[0].message.lower()
        assert "inherit" in msg or "secret" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_SECRETS_INHERIT_EM_JOB_CALL)
        assert isinstance(findings[0], Finding)
