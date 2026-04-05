"""
Testes para AA017 — CachePoisoningRule.

Detecta workflows de release/push que restauram caches que podem ter
sido envenenados por PRs de forks em execuções anteriores.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import CachePoisoningRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_CACHE_EM_PR_WORKFLOW,
    WORKFLOW_CACHE_EM_PUSH_WORKFLOW,
    WORKFLOW_CACHE_EM_RELEASE_WORKFLOW,
    WORKFLOW_SEM_CACHE_EM_RELEASE,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return CachePoisoningRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_cache_em_workflow_release(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_RELEASE_WORKFLOW)
        assert len(findings) >= 1

    def test_detecta_cache_em_workflow_push(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_PUSH_WORKFLOW)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_cache_em_pull_request(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_PR_WORKFLOW)
        assert len(findings) == 0

    def test_nao_detecta_release_sem_cache(self):
        findings = _avaliar(WORKFLOW_SEM_CACHE_EM_RELEASE)
        assert len(findings) == 0

    def test_nao_detecta_workflow_sem_cache(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA017(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_RELEASE_WORKFLOW)
        assert findings[0].rule_id == "AA017"

    def test_severidade_e_low(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_RELEASE_WORKFLOW)
        assert findings[0].severity == Severity.LOW

    def test_mensagem_menciona_cache(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_RELEASE_WORKFLOW)
        assert "cache" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_CACHE_EM_RELEASE_WORKFLOW)
        assert isinstance(findings[0], Finding)
