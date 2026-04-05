"""
Testes para AA007 — ActionsAllowUnsecureCommandsRule.

Detecta ACTIONS_ALLOW_UNSECURE_COMMANDS=true que reabilita comandos
de workflow deprecados (CVE-2020-15228), permitindo injeção via stdout.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import ActionsAllowUnsecureCommandsRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_SEM_UNSECURE_COMMANDS,
    WORKFLOW_UNSECURE_COMMANDS_FALSE,
    WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV,
    WORKFLOW_UNSECURE_COMMANDS_NO_STEP_ENV,
    WORKFLOW_UNSECURE_COMMANDS_NO_WORKFLOW_ENV,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return ActionsAllowUnsecureCommandsRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_flag_no_env_do_job(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV)
        assert len(findings) >= 1

    def test_detecta_flag_no_env_do_step(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_STEP_ENV)
        assert len(findings) >= 1

    def test_detecta_flag_no_env_do_workflow(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_WORKFLOW_ENV)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_flag_ausente(self):
        findings = _avaliar(WORKFLOW_SEM_UNSECURE_COMMANDS)
        assert len(findings) == 0

    def test_nao_detecta_flag_com_valor_false(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_FALSE)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA007(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV)
        assert findings[0].rule_id == "AA007"

    def test_severidade_e_critical(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV)
        assert findings[0].severity == Severity.CRITICAL

    def test_mensagem_menciona_unsecure_commands(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV)
        assert "unsecure" in findings[0].message.lower() or "inseguro" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV)
        assert isinstance(findings[0], Finding)
