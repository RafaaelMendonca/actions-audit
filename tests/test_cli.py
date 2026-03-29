"""
Testes para a CLI — interface de linha de comando do auditor.

Funcionalidade coberta: seção 1 do FUNCIONALIDADES.md
"""
import pytest
from typer.testing import CliRunner

from actions_audit.cli import app

from tests.conftest import (
    WORKFLOW_CURL_PIPE_BASH,
    WORKFLOW_LIMPO,
    WORKFLOW_PRT_VULNERAVEL,
    WORKFLOW_PERMISSOES_WRITE_ALL,
)

runner = CliRunner()


class TestComandoScan:
    def test_comando_scan_existe(self):
        resultado = runner.invoke(app, ["scan", "--help"])
        assert resultado.exit_code == 0

    def test_scan_com_repositorio_limpo_retorna_exit_code_zero(
        self, repo_com_workflow_unico
    ):
        resultado = runner.invoke(app, ["scan", str(repo_com_workflow_unico)])
        assert resultado.exit_code == 0

    def test_scan_com_caminho_invalido_retorna_exit_code_nao_zero(self, tmp_path):
        caminho_invalido = tmp_path / "nao_existe"
        resultado = runner.invoke(app, ["scan", str(caminho_invalido)])
        assert resultado.exit_code != 0

    def test_scan_exibe_resultado_na_saida(self, repo_com_workflow_unico):
        resultado = runner.invoke(app, ["scan", str(repo_com_workflow_unico)])
        assert len(resultado.output) > 0

    def test_scan_com_workflows_vulneraveis_retorna_exit_code_nao_zero(
        self, repo_com_workflows_vulneraveis
    ):
        resultado = runner.invoke(app, ["scan", str(repo_com_workflows_vulneraveis)])
        assert resultado.exit_code != 0

    def test_scan_menciona_findings_na_saida(self, repo_com_workflows_vulneraveis):
        resultado = runner.invoke(app, ["scan", str(repo_com_workflows_vulneraveis)])
        saida = resultado.output.lower()
        assert any(
            palavra in saida
            for palavra in ["finding", "risco", "vulnerabilidade", "aa0", "warning", "error"]
        )

    def test_scan_sem_argumentos_exibe_mensagem_de_uso(self):
        resultado = runner.invoke(app, ["scan"])
        # deve pedir o argumento obrigatório
        assert resultado.exit_code != 0

    def test_scan_repositorio_sem_workflows_retorna_exit_code_zero(
        self, repo_sem_workflows
    ):
        resultado = runner.invoke(app, ["scan", str(repo_sem_workflows)])
        assert resultado.exit_code == 0

    def test_scan_analisa_todos_os_workflows_do_repositorio(
        self, repo_com_multiplos_workflows
    ):
        resultado = runner.invoke(app, ["scan", str(repo_com_multiplos_workflows)])
        # deve processar sem erro
        assert resultado.exit_code in (0, 1)  # 0 = limpo, 1 = findings


class TestComandoExplain:
    def test_comando_explain_existe(self):
        resultado = runner.invoke(app, ["explain", "--help"])
        assert resultado.exit_code == 0

    def test_explain_com_rule_id_valido_retorna_exit_code_zero(self):
        resultado = runner.invoke(app, ["explain", "AA001"])
        assert resultado.exit_code == 0

    def test_explain_aa001_descreve_pull_request_target(self):
        resultado = runner.invoke(app, ["explain", "AA001"])
        saida = resultado.output.lower()
        assert "pull_request_target" in saida or "prt" in saida

    def test_explain_aa002_descreve_permissoes(self):
        resultado = runner.invoke(app, ["explain", "AA002"])
        saida = resultado.output.lower()
        assert "permiss" in saida or "permission" in saida

    def test_explain_aa003_descreve_action_nao_fixada(self):
        resultado = runner.invoke(app, ["explain", "AA003"])
        saida = resultado.output.lower()
        assert "pin" in saida or "fixad" in saida or "sha" in saida or "action" in saida

    def test_explain_aa004_descreve_curl_pipe_bash(self):
        resultado = runner.invoke(app, ["explain", "AA004"])
        saida = resultado.output.lower()
        assert "curl" in saida or "wget" in saida or "bash" in saida

    def test_explain_aa005_descreve_interpolacao_insegura(self):
        resultado = runner.invoke(app, ["explain", "AA005"])
        saida = resultado.output.lower()
        assert "interpolat" in saida or "interpolaç" in saida or "inject" in saida

    def test_explain_com_rule_id_inexistente_retorna_exit_code_nao_zero(self):
        resultado = runner.invoke(app, ["explain", "AA999"])
        assert resultado.exit_code != 0

    def test_explain_sem_argumentos_exibe_mensagem_de_uso(self):
        resultado = runner.invoke(app, ["explain"])
        assert resultado.exit_code != 0


class TestCodigos_de_Saida:
    def test_exit_code_zero_quando_nenhum_finding(self, repo_com_workflow_unico):
        resultado = runner.invoke(app, ["scan", str(repo_com_workflow_unico)])
        assert resultado.exit_code == 0

    def test_exit_code_nao_zero_quando_ha_findings_criticos(self, repo_root):
        wf = repo_root / ".github" / "workflows"
        (wf / "vulneravel.yml").write_text(WORKFLOW_PRT_VULNERAVEL)
        resultado = runner.invoke(app, ["scan", str(repo_root)])
        assert resultado.exit_code != 0

    def test_exit_code_nao_zero_quando_ha_findings_high(self, repo_root):
        wf = repo_root / ".github" / "workflows"
        (wf / "curl.yml").write_text(WORKFLOW_CURL_PIPE_BASH)
        resultado = runner.invoke(app, ["scan", str(repo_root)])
        assert resultado.exit_code != 0
