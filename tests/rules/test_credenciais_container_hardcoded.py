"""
Testes para AA011 — HardcodedContainerCredentialsRule.

Detecta credenciais plaintext em container: ou services:, que ficam
expostas no YAML do repositório e em logs de execução.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import HardcodedContainerCredentialsRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED,
    WORKFLOW_CONTAINER_COM_CREDENCIAIS_SECRET,
    WORKFLOW_SEM_CONTAINER,
    WORKFLOW_SERVICO_COM_CREDENCIAIS_HARDCODED,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return HardcodedContainerCredentialsRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_credencial_hardcoded_em_container(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED)
        assert len(findings) >= 1

    def test_detecta_credencial_hardcoded_em_servico(self):
        findings = _avaliar(WORKFLOW_SERVICO_COM_CREDENCIAIS_HARDCODED)
        assert len(findings) >= 1

    def test_detecta_senha_plaintext_em_container(self):
        yaml = """\
name: Senha plaintext
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: registry.io/app:latest
      credentials:
        username: admin
        password: supersecret
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_credencial_via_secret(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_SECRET)
        assert len(findings) == 0

    def test_nao_detecta_container_sem_credenciais(self):
        yaml = """\
name: Container sem credenciais
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: ubuntu:22.04
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_workflow_sem_container(self):
        findings = _avaliar(WORKFLOW_SEM_CONTAINER)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA011(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED)
        assert findings[0].rule_id == "AA011"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_credenciais_ou_container(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED)
        msg = findings[0].message.lower()
        assert "credencial" in msg or "container" in msg or "password" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_CONTAINER_COM_CREDENCIAIS_HARDCODED)
        assert isinstance(findings[0], Finding)
