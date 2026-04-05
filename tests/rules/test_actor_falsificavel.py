"""
Testes para AA019 — SpoofableActorConditionRule.

Detecta github.actor usado como gate de segurança em condições if:,
que é falsificável em triggers pull_request_target e workflow_run.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.triggers import SpoofableActorConditionRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB,
    WORKFLOW_ACTOR_COMO_CONDICAO_EM_STEP,
    WORKFLOW_SEM_ACTOR_COMO_GATE,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return SpoofableActorConditionRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_github_actor_em_if_de_job(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB)
        assert len(findings) >= 1

    def test_detecta_github_actor_em_if_de_step(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_STEP)
        assert len(findings) >= 1

    def test_detecta_contains_com_github_actor(self):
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
    def test_nao_detecta_workflow_sem_actor_em_if(self):
        findings = _avaliar(WORKFLOW_SEM_ACTOR_COMO_GATE)
        assert len(findings) == 0

    def test_nao_detecta_workflow_limpo(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA019(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB)
        assert findings[0].rule_id == "AA019"

    def test_severidade_e_low(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB)
        assert findings[0].severity == Severity.LOW

    def test_mensagem_menciona_actor(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB)
        assert "actor" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_ACTOR_COMO_CONDICAO_EM_JOB)
        assert isinstance(findings[0], Finding)
