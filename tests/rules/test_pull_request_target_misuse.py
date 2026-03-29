"""
Testes para a regra PullRequestTargetMisuse (AA001).

Detecta uso perigoso de pull_request_target com execução de código do fork.

Funcionalidade coberta: seção 6.1 do FUNCIONALIDADES.md
"""
from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.triggers import PullRequestTargetMisuseRule
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_MINIMAL,
    WORKFLOW_PR_COMUM_SEGURO,
    WORKFLOW_PRT_SEGURO,
    WORKFLOW_PRT_VULNERAVEL,
    WORKFLOW_PRT_VULNERAVEL_HEAD_REF,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return PullRequestTargetMisuseRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_prt_com_checkout_do_head_sha_do_fork(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL)
        assert len(findings) >= 1

    def test_detecta_prt_com_github_head_ref_no_checkout(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL_HEAD_REF)
        assert len(findings) >= 1

    def test_detecta_prt_com_checkout_e_execucao_de_codigo(self):
        yaml = """\
name: PRT com checkout e execução
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm test
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_prt_sem_checkout_de_codigo_do_fork(self):
        findings = _avaliar(WORKFLOW_PRT_SEGURO)
        assert len(findings) == 0

    def test_nao_detecta_pull_request_comum(self):
        findings = _avaliar(WORKFLOW_PR_COMUM_SEGURO)
        assert len(findings) == 0

    def test_nao_detecta_trigger_push(self):
        findings = _avaliar(WORKFLOW_MINIMAL)
        assert len(findings) == 0

    def test_nao_detecta_prt_somente_com_acoes_de_api(self):
        """PRT usando apenas GitHub API (sem checkout de código) é seguro."""
        yaml = """\
name: PRT seguro - apenas API
on:
  pull_request_target:
jobs:
  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@abc123def456abc123def456abc123def456abc1
        with:
          script: |
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              body: 'Obrigado pelo PR!'
            })
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_finding_contem_rule_id_correto(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL)
        assert any(f.rule_id == "AA001" for f in findings)

    def test_finding_tem_severidade_alta_ou_critica(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL)
        for f in findings:
            assert f.severity in (Severity.HIGH, Severity.CRITICAL)

    def test_finding_contem_mensagem_descritiva(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL)
        assert len(findings) > 0
        assert len(findings[0].message) > 10

    def test_finding_contem_caminho_do_arquivo(self):
        ir = annotate_trust(build_ir(parse_workflow(WORKFLOW_PRT_VULNERAVEL), source_file="ci.yml"))
        findings = PullRequestTargetMisuseRule().evaluate(ir)
        assert any(f.file_path == "ci.yml" for f in findings)

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_PRT_VULNERAVEL)
        assert all(isinstance(f, Finding) for f in findings)
