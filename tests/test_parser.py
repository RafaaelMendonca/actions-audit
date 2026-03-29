"""
Testes para o Parser — conversão de YAML em objetos Python tipados.

Funcionalidade coberta: seção 3 do FUNCIONALIDADES.md
"""
from actions_audit.parser import (
    ActionStep,
    Job,
    RunStep,
    Workflow,
    parse_workflow,
)

from tests.conftest import (
    WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV,
    WORKFLOW_LIMPO,
    WORKFLOW_MINIMAL,
    WORKFLOW_MULTIPLOS_JOBS,
    WORKFLOW_PARCIALMENTE_INVALIDO,
    WORKFLOW_PERMISSOES_MINIMAL,
    WORKFLOW_PERMISSOES_WRITE_ALL,
    WORKFLOW_PRT_VULNERAVEL,
    WORKFLOW_SCHEDULE,
    WORKFLOW_WORKFLOW_DISPATCH,
)

_WORKFLOW_SEM_NOME = """\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


class TestRetornoBasico:
    def test_retorna_objeto_workflow(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert isinstance(resultado, Workflow)

    def test_parseia_nome_do_workflow(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert resultado.name == "Minimal Workflow"

    def test_nome_ausente_e_normalizado_para_none(self):
        resultado = parse_workflow(_WORKFLOW_SEM_NOME)
        assert resultado.name is None

    def test_nao_falha_em_workflow_parcialmente_invalido(self):
        resultado = parse_workflow(WORKFLOW_PARCIALMENTE_INVALIDO)
        assert isinstance(resultado, Workflow)
        assert len(resultado.jobs) >= 1


class TestTriggers:
    def test_parseia_trigger_push(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert "push" in resultado.triggers

    def test_parseia_trigger_pull_request(self):
        resultado = parse_workflow(WORKFLOW_LIMPO)
        # WORKFLOW_LIMPO usa push, mas testamos com conteúdo específico
        wf = "on:\n  pull_request:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n"
        assert "pull_request" in parse_workflow(wf).triggers

    def test_parseia_trigger_pull_request_target(self):
        resultado = parse_workflow(WORKFLOW_PRT_VULNERAVEL)
        assert "pull_request_target" in resultado.triggers

    def test_parseia_trigger_workflow_dispatch(self):
        resultado = parse_workflow(WORKFLOW_WORKFLOW_DISPATCH)
        assert "workflow_dispatch" in resultado.triggers

    def test_parseia_trigger_schedule(self):
        resultado = parse_workflow(WORKFLOW_SCHEDULE)
        assert "schedule" in resultado.triggers


class TestJobs:
    def test_parseia_um_job(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert len(resultado.jobs) == 1

    def test_parseia_multiplos_jobs(self):
        resultado = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        assert len(resultado.jobs) == 3

    def test_parseia_id_do_job(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert resultado.jobs[0].id == "build"

    def test_jobs_retornam_instancias_de_job(self):
        resultado = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        assert all(isinstance(j, Job) for j in resultado.jobs)

    def test_parseia_dependencia_needs_entre_jobs(self):
        resultado = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        job_test = next(j for j in resultado.jobs if j.id == "test")
        assert "build" in job_test.needs

    def test_job_sem_needs_retorna_lista_vazia(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert resultado.jobs[0].needs == []


class TestSteps:
    def test_parseia_run_step(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        step = resultado.jobs[0].steps[0]
        assert isinstance(step, RunStep)

    def test_run_step_contem_comando(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        step = resultado.jobs[0].steps[0]
        assert isinstance(step, RunStep)
        assert "echo" in step.run

    def test_parseia_action_step(self):
        resultado = parse_workflow(WORKFLOW_LIMPO)
        action_steps = [s for s in resultado.jobs[0].steps if isinstance(s, ActionStep)]
        assert len(action_steps) >= 1

    def test_action_step_contem_referencia_uses(self):
        resultado = parse_workflow(WORKFLOW_LIMPO)
        action_step = next(s for s in resultado.jobs[0].steps if isinstance(s, ActionStep))
        assert action_step.uses.startswith("actions/checkout")

    def test_parseia_with_inputs_do_action_step(self):
        resultado = parse_workflow(WORKFLOW_PRT_VULNERAVEL)
        checkout = next(
            s for s in resultado.jobs[0].steps if isinstance(s, ActionStep)
        )
        assert "ref" in checkout.with_inputs

    def test_parseia_env_no_run_step(self):
        resultado = parse_workflow(WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV)
        run_step = next(
            s for s in resultado.jobs[0].steps if isinstance(s, RunStep)
        )
        assert "PR_TITLE" in run_step.env

    def test_run_step_sem_env_retorna_dict_vazio(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        step = resultado.jobs[0].steps[0]
        assert isinstance(step, RunStep)
        assert step.env == {}


class TestPermissoes:
    def test_parseia_permissoes_write_all(self):
        resultado = parse_workflow(WORKFLOW_PERMISSOES_WRITE_ALL)
        assert resultado.permissions  # não vazio

    def test_parseia_permissoes_especificas(self):
        resultado = parse_workflow(WORKFLOW_PERMISSOES_MINIMAL)
        assert resultado.permissions.get("contents") == "read"

    def test_workflow_sem_permissoes_retorna_dict_vazio(self):
        resultado = parse_workflow(WORKFLOW_MINIMAL)
        assert resultado.permissions == {}
