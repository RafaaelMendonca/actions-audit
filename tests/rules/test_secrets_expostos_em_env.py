"""
Testes para AA013 — SecretsBulkExposureRule.

Detecta ${{ toJson(secrets) }} ou ${{ secrets }} em env:,
que expõe todos os secrets do repositório de uma vez.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import SecretsBulkExposureRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_SECRET_ESPECIFICO_EM_ENV_SEGURO,
    WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB,
    WORKFLOW_TOJSON_SECRETS_EM_ENV_STEP,
    WORKFLOW_TOJSON_SECRETS_EM_ENV_WORKFLOW,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return SecretsBulkExposureRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_tojson_secrets_em_env_do_job(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB)
        assert len(findings) >= 1

    def test_detecta_tojson_secrets_em_env_do_step(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_STEP)
        assert len(findings) >= 1

    def test_detecta_tojson_secrets_em_env_do_workflow(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_WORKFLOW)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_secret_especifico_em_env(self):
        findings = _avaliar(WORKFLOW_SECRET_ESPECIFICO_EM_ENV_SEGURO)
        assert len(findings) == 0

    def test_nao_detecta_env_sem_secrets(self):
        yaml = """\
name: Env sem secrets
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      NODE_ENV: production
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_workflow_limpo(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA013(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB)
        assert findings[0].rule_id == "AA013"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_tojson_ou_secrets(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB)
        msg = findings[0].message.lower()
        assert "tojson" in msg or "secret" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB)
        assert isinstance(findings[0], Finding)
