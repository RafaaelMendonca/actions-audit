"""
Testes para AA006 — GithubEnvInjectionRule.

Detecta dados não-confiáveis escritos em $GITHUB_ENV ou $GITHUB_PATH,
o que permite injeção de variáveis de ambiente em steps subsequentes.
"""
from __future__ import annotations

import pytest

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import GithubEnvInjectionRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_GITHUB_ENV_INJECAO_HEAD_REF,
    WORKFLOW_GITHUB_ENV_INJECAO_ISSUE,
    WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR,
    WORKFLOW_GITHUB_ENV_VALOR_CONFIAVEL,
    WORKFLOW_GITHUB_ENV_VALOR_ESTATICO,
    WORKFLOW_GITHUB_PATH_INJECAO,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return GithubEnvInjectionRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_titulo_pr_injetado_em_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR)
        assert len(findings) >= 1

    def test_detecta_head_ref_injetado_em_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_HEAD_REF)
        assert len(findings) >= 1

    def test_detecta_injecao_em_github_path(self):
        findings = _avaliar(WORKFLOW_GITHUB_PATH_INJECAO)
        assert len(findings) >= 1

    def test_detecta_issue_title_injetado_em_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_ISSUE)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_valor_confiavel_em_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_VALOR_CONFIAVEL)
        assert len(findings) == 0

    def test_nao_detecta_valor_estatico_em_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_VALOR_ESTATICO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA006(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR)
        assert findings[0].rule_id == "AA006"

    def test_severidade_e_critical(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR)
        assert findings[0].severity == Severity.CRITICAL

    def test_mensagem_menciona_github_env(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR)
        msg = findings[0].message.lower()
        assert "github_env" in msg or "github_path" in msg or "injeção" in msg or "injecao" in msg

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR)
        assert isinstance(findings[0], Finding)
