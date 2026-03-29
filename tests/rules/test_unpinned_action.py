"""
Testes para a regra UnpinnedAction (AA003).

Detecta uso de actions referenciadas por tag mutável ou nome de branch
em vez de commit SHA imutável.

Funcionalidade coberta: seção 6.1 do FUNCIONALIDADES.md
"""
from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import UnpinnedActionRule
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_ACTION_FIXADA_SHA,
    WORKFLOW_ACTION_LOCAL,
    WORKFLOW_ACTION_NAO_FIXADA_BRANCH,
    WORKFLOW_ACTION_NAO_FIXADA_TAG,
    WORKFLOW_MULTIPLAS_ACTIONS_FIXADAS,
    WORKFLOW_MULTIPLAS_ACTIONS_NAO_FIXADAS,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return UnpinnedActionRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_action_referenciada_por_tag_de_versao(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_TAG)
        assert len(findings) >= 1

    def test_detecta_action_referenciada_por_nome_de_branch(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_BRANCH)
        assert len(findings) >= 1

    def test_detecta_multiplas_actions_nao_fixadas(self):
        findings = _avaliar(WORKFLOW_MULTIPLAS_ACTIONS_NAO_FIXADAS)
        # deve gerar um finding por action não fixada
        assert len(findings) >= 3

    def test_detecta_action_com_tag_latest(self):
        yaml = """\
name: Tag latest
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@latest
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_detecta_action_sem_nenhuma_referencia(self):
        yaml = """\
name: Action sem ref
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_action_fixada_por_sha_completo(self):
        findings = _avaliar(WORKFLOW_ACTION_FIXADA_SHA)
        assert len(findings) == 0

    def test_nao_detecta_action_local(self):
        """Ações locais (./.github/actions/...) não precisam de SHA."""
        findings = _avaliar(WORKFLOW_ACTION_LOCAL)
        assert len(findings) == 0

    def test_nao_detecta_multiplas_actions_fixadas_por_sha(self):
        findings = _avaliar(WORKFLOW_MULTIPLAS_ACTIONS_FIXADAS)
        assert len(findings) == 0


class TestValidacaoDoSha:
    def test_sha_deve_ter_40_caracteres_hexadecimais(self):
        """SHA curto não é considerado fixado."""
        yaml = """\
name: SHA curto
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc123
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_sha_com_40_chars_hexadecimais_e_aceito(self):
        yaml = """\
name: SHA completo
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_finding_contem_rule_id_correto(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_TAG)
        assert any(f.rule_id == "AA003" for f in findings)

    def test_finding_contem_referencia_da_action_na_mensagem(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_TAG)
        assert any("actions/checkout" in f.message or "@v4" in f.message for f in findings)

    def test_finding_tem_severidade_medium_ou_superior(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_TAG)
        niveis_aceitaveis = (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        for f in findings:
            assert f.severity in niveis_aceitaveis

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_ACTION_NAO_FIXADA_TAG)
        assert all(isinstance(f, Finding) for f in findings)
