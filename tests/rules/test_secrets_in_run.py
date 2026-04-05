"""
Testes para AA010 — SecretsInRunRule.

Detecta ${{ secrets.X }} interpolado diretamente em run: steps.
Secrets devem ser passados via variável de ambiente (env:), não interpolados.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import SecretsInRunRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_SECRET_DIRETO_EM_RUN,
    WORKFLOW_SECRET_EM_ARGUMENTO_DE_COMANDO,
    WORKFLOW_SECRET_EM_WITH_DE_ACTION,
    WORKFLOW_SECRET_VIA_ENV_SEGURO,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return SecretsInRunRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_secret_direto_em_run_simples(self):
        findings = _avaliar(WORKFLOW_SECRET_DIRETO_EM_RUN)
        assert len(findings) >= 1

    def test_detecta_secret_em_argumento_de_comando(self):
        findings = _avaliar(WORKFLOW_SECRET_EM_ARGUMENTO_DE_COMANDO)
        assert len(findings) >= 1

    def test_detecta_qualquer_nome_de_secret(self):
        yaml = """\
name: Secret qualquer
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo ${{ secrets.MINHA_CHAVE_SECRETA }}
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_secret_via_variavel_env(self):
        findings = _avaliar(WORKFLOW_SECRET_VIA_ENV_SEGURO)
        assert len(findings) == 0

    def test_nao_detecta_secret_em_with_de_action_step(self):
        findings = _avaliar(WORKFLOW_SECRET_EM_WITH_DE_ACTION)
        assert len(findings) == 0

    def test_nao_detecta_run_sem_secrets(self):
        yaml = """\
name: Run sem secrets
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello world"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA010(self):
        findings = _avaliar(WORKFLOW_SECRET_DIRETO_EM_RUN)
        assert findings[0].rule_id == "AA010"

    def test_severidade_e_high(self):
        findings = _avaliar(WORKFLOW_SECRET_DIRETO_EM_RUN)
        assert findings[0].severity == Severity.HIGH

    def test_mensagem_menciona_secrets_ou_env(self):
        findings = _avaliar(WORKFLOW_SECRET_DIRETO_EM_RUN)
        msg = findings[0].message.lower()
        assert "secret" in msg or "env" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_SECRET_DIRETO_EM_RUN)
        assert isinstance(findings[0], Finding)
