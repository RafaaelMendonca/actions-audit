"""
Testes para a regra ExcessivePermissions (AA002).

Detecta permissões mais amplas do que o necessário em workflows ou jobs.

Funcionalidade coberta: seção 6.1 do FUNCIONALIDADES.md
"""
from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.permissions import ExcessivePermissionsRule
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_MINIMAL,
    WORKFLOW_PERMISSOES_JOB_EXCESSIVAS,
    WORKFLOW_PERMISSOES_MINIMAL,
    WORKFLOW_PERMISSOES_MULTIPLAS_WRITE,
    WORKFLOW_PERMISSOES_READ_ESPECIFICAS,
    WORKFLOW_PERMISSOES_WRITE_ALL,
    WORKFLOW_SEM_PERMISSOES,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return ExcessivePermissionsRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_permissions_write_all(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert len(findings) >= 1

    def test_detecta_multiplos_escopos_write(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_MULTIPLAS_WRITE)
        assert len(findings) >= 1

    def test_detecta_permissoes_excessivas_em_nivel_de_job(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_JOB_EXCESSIVAS)
        assert len(findings) >= 1

    def test_detecta_contents_write_desnecessario(self):
        yaml = """\
name: Contents write desnecessário
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "apenas leitura necessária"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_permissoes_somente_leitura(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_MINIMAL)
        assert len(findings) == 0

    def test_nao_detecta_permissoes_read_em_multiplos_escopos(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_READ_ESPECIFICAS)
        assert len(findings) == 0

    def test_nao_detecta_sem_permissoes_declaradas(self):
        """Ausência de permissions usa o default do GitHub (não é excesso explícito)."""
        findings = _avaliar(WORKFLOW_SEM_PERMISSOES)
        assert len(findings) == 0

    def test_nao_detecta_workflow_limpo(self):
        yaml = """\
name: Limpo
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_finding_contem_rule_id_correto(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert any(f.rule_id == "AA002" for f in findings)

    def test_finding_tem_severidade_medium_ou_superior(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        niveis_aceitaveis = (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        for f in findings:
            assert f.severity in niveis_aceitaveis

    def test_finding_contem_mensagem_descritiva(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert len(findings) > 0
        assert len(findings[0].message) > 10

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert all(isinstance(f, Finding) for f in findings)
