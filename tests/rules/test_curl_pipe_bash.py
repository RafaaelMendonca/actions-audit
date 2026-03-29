"""
Testes para a regra CurlPipeBash (AA004).

Detecta execução de scripts baixados diretamente da internet sem
verificação de integridade (curl/wget | bash/sh/python).

Funcionalidade coberta: seção 6.1 do FUNCIONALIDADES.md
"""
from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.shell import CurlPipeBashRule
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_CURL_PIPE_BASH,
    WORKFLOW_CURL_PIPE_PYTHON,
    WORKFLOW_CURL_PIPE_SH,
    WORKFLOW_CURL_SALVA_E_EXECUTA,
    WORKFLOW_CURL_SEM_PIPE,
    WORKFLOW_WGET_PIPE_BASH,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return CurlPipeBashRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_curl_pipe_bash(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_BASH)
        assert len(findings) >= 1

    def test_detecta_curl_pipe_sh(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_SH)
        assert len(findings) >= 1

    def test_detecta_wget_pipe_bash(self):
        findings = _avaliar(WORKFLOW_WGET_PIPE_BASH)
        assert len(findings) >= 1

    def test_detecta_curl_pipe_python(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_PYTHON)
        assert len(findings) >= 1

    def test_detecta_curl_com_flags_pipe_bash(self):
        yaml = """\
name: curl com flags
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://raw.githubusercontent.com/example/repo/main/install.sh | bash
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_detecta_wget_pipe_sh(self):
        yaml = """\
name: wget | sh
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: wget -O- https://install.example.com | sh
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1

    def test_detecta_padrao_em_script_multiline(self):
        yaml = """\
name: Multiline com curl pipe
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "iniciando instalação"
          curl https://install.example.com/setup.sh | bash
          echo "instalação concluída"
"""
        findings = _avaliar(yaml)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_curl_que_salva_e_executa_com_verificacao(self):
        findings = _avaliar(WORKFLOW_CURL_SALVA_E_EXECUTA)
        assert len(findings) == 0

    def test_nao_detecta_curl_que_apenas_baixa_arquivo(self):
        findings = _avaliar(WORKFLOW_CURL_SEM_PIPE)
        assert len(findings) == 0

    def test_nao_detecta_curl_para_api_json(self):
        yaml = """\
name: curl para API
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          RESPONSE=$(curl -s https://api.example.com/data)
          echo "Resposta: $RESPONSE"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_pipe_entre_comandos_locais(self):
        yaml = """\
name: pipe entre comandos locais
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cat arquivo.sh | bash
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_finding_contem_rule_id_correto(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_BASH)
        assert any(f.rule_id == "AA004" for f in findings)

    def test_finding_tem_severidade_high_ou_critical(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_BASH)
        for f in findings:
            assert f.severity in (Severity.HIGH, Severity.CRITICAL)

    def test_finding_contem_mensagem_descritiva(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_BASH)
        assert len(findings) > 0
        assert len(findings[0].message) > 10

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_CURL_PIPE_BASH)
        assert all(isinstance(f, Finding) for f in findings)
