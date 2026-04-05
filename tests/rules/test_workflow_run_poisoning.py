"""
Testes para AA009 — WorkflowRunArtifactPoisoningRule.

Detecta workflows workflow_run que fazem download de artifacts e
executam scripts, permitindo que um fork envenenado o artifact injete código.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.triggers import WorkflowRunArtifactPoisoningRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_PUSH_COM_ARTIFACT_E_RUN,
    WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN,
    WORKFLOW_WORKFLOW_RUN_SEM_RUN_STEP,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return WorkflowRunArtifactPoisoningRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_workflow_run_com_artifact_e_execucao(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN)
        assert len(findings) >= 1

    def test_detecta_combinacao_download_e_script_diferente(self):
        yaml = """\
name: workflow_run artifact processing
on:
  workflow_run:
    workflows: [Build]
    types: [completed]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@9bc31d5cae31bce3e29ff5974f8a20e8f46c7e09
        with:
          name: pr-metadata
      - run: |
          PR_NUMBER=$(cat pr_number.txt)
          gh pr comment $PR_NUMBER --body "Build OK"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_workflow_run_sem_run_step(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_SEM_RUN_STEP)
        assert len(findings) == 0

    def test_nao_detecta_push_com_artifact_e_run(self):
        findings = _avaliar(WORKFLOW_PUSH_COM_ARTIFACT_E_RUN)
        assert len(findings) == 0

    def test_nao_detecta_workflow_run_sem_artifact(self):
        yaml = """\
name: workflow_run sem artifact
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - run: echo "workflow completed"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA009(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN)
        assert findings[0].rule_id == "AA009"

    def test_severidade_e_high(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN)
        assert findings[0].severity == Severity.HIGH

    def test_mensagem_menciona_workflow_run_ou_artifact(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN)
        msg = findings[0].message.lower()
        assert "workflow_run" in msg or "artifact" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_WORKFLOW_RUN_COM_ARTIFACT_E_RUN)
        assert isinstance(findings[0], Finding)
