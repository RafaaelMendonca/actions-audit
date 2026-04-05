"""
Testes para AA018 — UnsoundContainsFilterRule.

Detecta uso de contains() em condições if: para filtrar github.ref ou
github.actor, que é bypassável por nomes de branch/usuário com substring.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.triggers import UnsoundContainsFilterRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB,
    WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_STEP,
    WORKFLOW_SEM_CONTAINS_CONDITION,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return UnsoundContainsFilterRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_contains_github_ref_em_if_de_job(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB)
        assert len(findings) >= 1

    def test_detecta_contains_github_ref_em_if_de_step(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_STEP)
        assert len(findings) >= 1

    def test_detecta_contains_github_actor_em_if(self):
        yaml = """\
name: contains actor
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
        if: contains(github.actor, 'bot')
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_igualdade_direta_em_if(self):
        findings = _avaliar(WORKFLOW_SEM_CONTAINS_CONDITION)
        assert len(findings) == 0

    def test_nao_detecta_workflow_sem_if_condicional(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0

    def test_nao_detecta_contains_sem_github_ref_ou_actor(self):
        yaml = """\
name: contains seguro
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "ok"
        if: contains(github.event.label.name, 'deploy')
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA018(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB)
        assert findings[0].rule_id == "AA018"

    def test_severidade_e_low(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB)
        assert findings[0].severity == Severity.LOW

    def test_mensagem_menciona_contains(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB)
        assert "contains" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_CONTAINS_REF_BYPASSAVEL_EM_JOB)
        assert isinstance(findings[0], Finding)
