"""
Testes para a regra UnsafeInterpolation (AA005).

Detecta interpolação direta de dados não confiáveis (título/corpo de PR,
conteúdo de issues) em comandos shell, permitindo injeção de comandos.

Funcionalidade coberta: seção 6.1 do FUNCIONALIDADES.md
"""
from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import UnsafeInterpolationRule
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_INTERPOLACAO_CORPO_ISSUE,
    WORKFLOW_INTERPOLACAO_CORPO_PR,
    WORKFLOW_INTERPOLACAO_HEAD_REF,
    WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV,
    WORKFLOW_INTERPOLACAO_SEGURA_CONTEXTO_CONFIAVEL,
    WORKFLOW_INTERPOLACAO_TITULO_PR,
    WORKFLOW_MINIMAL,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return UnsafeInterpolationRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_titulo_pr_direto_em_run(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_TITULO_PR)
        assert len(findings) >= 1

    def test_detecta_corpo_pr_direto_em_run(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_CORPO_PR)
        assert len(findings) >= 1

    def test_detecta_titulo_issue_direto_em_run(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_CORPO_ISSUE)
        assert len(findings) >= 1

    def test_detecta_github_head_ref_direto_em_run(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_HEAD_REF)
        assert len(findings) >= 1

    def test_detecta_corpo_issue_direto_em_run(self):
        yaml = """\
name: Corpo de issue em run
on:
  issues:
    types: [opened]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.body }}"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_detecta_interpolacao_em_script_multiline(self):
        yaml = """\
name: Multiline com interpolação
on:
  pull_request:
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "iniciando"
          git checkout ${{ github.event.pull_request.head.ref }}
          make build
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_detecta_nome_de_autor_do_pr_em_run(self):
        yaml = """\
name: Nome do autor em run
on:
  pull_request:
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "PR by ${{ github.event.pull_request.user.login }}"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_interpolacao_sanitizada_via_env(self):
        """Passar o valor por env: é o padrão seguro recomendado."""
        findings = _avaliar(WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV)
        assert len(findings) == 0

    def test_nao_detecta_uso_de_github_sha_em_run(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_SEGURA_CONTEXTO_CONFIAVEL)
        assert len(findings) == 0

    def test_nao_detecta_workflow_sem_interpolacao(self):
        findings = _avaliar(WORKFLOW_MINIMAL)
        assert len(findings) == 0

    def test_nao_detecta_interpolacao_de_inputs_de_workflow_dispatch(self):
        yaml = """\
name: Inputs seguros de workflow_dispatch
on:
  workflow_dispatch:
    inputs:
      env:
        required: true
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Deploying to ${{ inputs.env }}"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_github_actor_em_run(self):
        yaml = """\
name: Actor em run (contexto confiável)
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Triggered by ${{ github.actor }}"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_finding_contem_rule_id_correto(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_TITULO_PR)
        assert any(f.rule_id == "AA005" for f in findings)

    def test_finding_tem_severidade_critical_ou_high(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_TITULO_PR)
        for f in findings:
            assert f.severity in (Severity.CRITICAL, Severity.HIGH)

    def test_finding_menciona_expressao_perigosa_na_mensagem(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_TITULO_PR)
        assert len(findings) > 0
        mensagem_combinada = " ".join(f.message for f in findings)
        assert (
            "pull_request.title" in mensagem_combinada
            or "untrusted" in mensagem_combinada.lower()
            or "interpolação" in mensagem_combinada.lower()
            or "interpolation" in mensagem_combinada.lower()
        )

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_INTERPOLACAO_TITULO_PR)
        assert all(isinstance(f, Finding) for f in findings)
