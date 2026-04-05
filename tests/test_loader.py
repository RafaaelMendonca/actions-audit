"""
Testes para o Loader — descoberta e carregamento de arquivos de workflow.

Funcionalidade coberta: seção 2 do FUNCIONALIDADES.md
"""
from pathlib import Path

import pytest

from actions_audit.loader import LoadResult, load_workflows
from actions_audit.models import WorkflowFile
from tests.conftest import WORKFLOW_LIMPO, WORKFLOW_MINIMAL


class TestDescobertaDeArquivos:
    def test_encontra_arquivo_yml_na_pasta_de_workflows(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert len(resultado.files) == 1

    def test_encontra_todos_os_workflows_no_repositorio(self, repo_com_multiplos_workflows):
        resultado = load_workflows(repo_com_multiplos_workflows)
        assert len(resultado.files) == 3

    def test_pasta_workflows_vazia_retorna_lista_vazia(self, repo_sem_workflows):
        resultado = load_workflows(repo_sem_workflows)
        assert resultado.files == []

    def test_repositorio_sem_pasta_github_retorna_lista_vazia(self, tmp_path):
        resultado = load_workflows(tmp_path)
        assert resultado.files == []

    def test_ignora_arquivos_que_nao_sao_yml_ou_yaml(self, repo_sem_workflows):
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        (pasta_wf / "notas.txt").write_text("não é workflow")
        (pasta_wf / "README.md").write_text("# docs")
        (pasta_wf / "ci.yml").write_text(WORKFLOW_LIMPO)
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == 1
        assert resultado.files[0].path.suffix == ".yml"

    def test_carrega_arquivo_com_extensao_yaml(self, repo_sem_workflows):
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        (pasta_wf / "ci.yaml").write_text(WORKFLOW_MINIMAL)
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == 1
        assert resultado.files[0].path.suffix == ".yaml"

    def test_carrega_yml_e_yaml_juntos(self, repo_sem_workflows):
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        (pasta_wf / "ci.yml").write_text(WORKFLOW_LIMPO)
        (pasta_wf / "deploy.yaml").write_text(WORKFLOW_MINIMAL)
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == 2
        extensoes = {f.path.suffix for f in resultado.files}
        assert extensoes == {".yml", ".yaml"}

    def test_caminho_inexistente_levanta_excecao(self, tmp_path):
        caminho_invalido = tmp_path / "nao_existe"
        with pytest.raises((FileNotFoundError, ValueError)):
            load_workflows(caminho_invalido)


class TestProtecaoOperacional:
    def test_ignora_symlinks(self, repo_sem_workflows):
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        alvo = repo_sem_workflows / "real.yml"
        alvo.write_text(WORKFLOW_MINIMAL)
        (pasta_wf / "link.yml").symlink_to(alvo)
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == 0

    def test_ignora_arquivo_acima_do_limite_de_tamanho(self, repo_sem_workflows):
        from actions_audit.loader import _MAX_FILE_SIZE_BYTES
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        arquivo_grande = pasta_wf / "ci.yml"
        arquivo_grande.write_bytes(b"x" * (_MAX_FILE_SIZE_BYTES + 1))
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == 0

    def test_processa_no_maximo_100_arquivos(self, repo_sem_workflows):
        from actions_audit.loader import _MAX_FILE_COUNT
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        for i in range(_MAX_FILE_COUNT + 10):
            (pasta_wf / f"wf_{i:04d}.yml").write_text(WORKFLOW_MINIMAL)
        resultado = load_workflows(repo_sem_workflows)
        assert len(resultado.files) == _MAX_FILE_COUNT

    def test_aviso_emitido_para_arquivo_grande(self, repo_sem_workflows):
        from actions_audit.loader import _MAX_FILE_SIZE_BYTES
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        (pasta_wf / "ci.yml").write_bytes(b"x" * (_MAX_FILE_SIZE_BYTES + 1))
        resultado = load_workflows(repo_sem_workflows)
        assert any("ci.yml" in w for w in resultado.warnings)

    def test_aviso_emitido_ao_atingir_limite_de_arquivos(self, repo_sem_workflows):
        from actions_audit.loader import _MAX_FILE_COUNT
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        for i in range(_MAX_FILE_COUNT + 10):
            (pasta_wf / f"wf_{i:04d}.yml").write_text(WORKFLOW_MINIMAL)
        resultado = load_workflows(repo_sem_workflows)
        assert any(str(_MAX_FILE_COUNT) in w for w in resultado.warnings)

    def test_sem_avisos_em_repositorio_normal(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert resultado.warnings == []


class TestRetornoDeWorkflowFile:
    def test_retorna_load_result(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert isinstance(resultado, LoadResult)

    def test_retorna_lista_de_objetos_workflow_file(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert all(isinstance(f, WorkflowFile) for f in resultado.files)

    def test_workflow_file_possui_caminho(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert resultado.files[0].path.name == "ci.yml"

    def test_caminho_retornado_e_absoluto(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert resultado.files[0].path.is_absolute()

    def test_workflow_file_possui_conteudo_yaml(self, repo_com_workflow_unico):
        resultado = load_workflows(repo_com_workflow_unico)
        assert len(resultado.files[0].content) > 0
        assert "runs-on" in resultado.files[0].content

    def test_conteudo_corresponde_ao_arquivo_em_disco(self, repo_sem_workflows):
        pasta_wf = repo_sem_workflows / ".github" / "workflows"
        (pasta_wf / "ci.yml").write_text(WORKFLOW_MINIMAL)
        resultado = load_workflows(repo_sem_workflows)
        assert resultado.files[0].content == WORKFLOW_MINIMAL

    def test_multiplos_workflows_retornam_caminhos_distintos(self, repo_com_multiplos_workflows):
        resultado = load_workflows(repo_com_multiplos_workflows)
        caminhos = [f.path for f in resultado.files]
        assert len(set(caminhos)) == len(caminhos)
