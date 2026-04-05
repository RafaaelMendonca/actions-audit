"""
Testes para AA012 — WorkflowRunMissingForkCheckRule.

Detecta workflows workflow_run sem verificação de
github.event.workflow_run.head_repository.fork, que executa código
privilegiado em resposta a runs iniciadas por forks.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.triggers import WorkflowRunMissingForkCheckRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_WORKFLOW_RUN_COM_CONDICAO_FORK_EM_JOB,
    WORKFLOW_WORKFLOW_RUN_COM_CONDICAO_FORK_EM_STEP,
    WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return WorkflowRunMissingForkCheckRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_workflow_run_sem_verificacao_de_fork(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK)
        assert len(findings) >= 1

    def test_detecta_workflow_run_multiplos_jobs_sem_fork_check(self):
        yaml = """\
name: workflow_run multiplos jobs
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make build
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_workflow_run_com_fork_check_em_job(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_CONDICAO_FORK_EM_JOB)
        assert len(findings) == 0

    def test_nao_detecta_workflow_run_com_fork_check_em_step(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_CONDICAO_FORK_EM_STEP)
        assert len(findings) == 0

    def test_nao_detecta_push_sem_fork_check(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA012(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK)
        assert findings[0].rule_id == "AA012"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_fork_ou_workflow_run(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK)
        msg = findings[0].message.lower()
        assert "fork" in msg or "workflow_run" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_CONDICAO_FORK)
        assert isinstance(findings[0], Finding)
