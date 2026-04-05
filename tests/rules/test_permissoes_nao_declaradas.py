"""
Testes para AA015 — MissingPermissionsDeclarationRule.

Detecta workflows sem declaração explícita de permissions:, que herdam
silenciosamente as permissões padrão da organização (pode ser write-all).
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.permissions import MissingPermissionsDeclarationRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_MINIMAL,
    WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return MissingPermissionsDeclarationRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_workflow_sem_declaracao_de_permissoes(self):
        findings = _avaliar(WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES)
        assert len(findings) >= 1

    def test_detecta_workflow_minimal_sem_permissoes(self):
        findings = _avaliar(WORKFLOW_MINIMAL)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_workflow_com_permissoes_read(self):
        from tests.conftest import WORKFLOW_LIMPO
        findings = _avaliar(WORKFLOW_LIMPO)
        assert len(findings) == 0

    def test_nao_detecta_workflow_com_write_all(self):
        from tests.conftest import WORKFLOW_PERMISSOES_WRITE_ALL
        # AA002 cuida do excesso de permissões; AA015 apenas verifica se há declaração
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert len(findings) == 0

    def test_nao_detecta_workflow_com_permissoes_vazias_explicitas(self):
        yaml = """\
name: Permissoes vazias explicitas
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA015(self):
        findings = _avaliar(WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES)
        assert findings[0].rule_id == "AA015"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_permissions(self):
        findings = _avaliar(WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES)
        assert "permissions" in findings[0].message.lower() or "permiss" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_SEM_DECLARACAO_DE_PERMISSOES)
        assert isinstance(findings[0], Finding)
