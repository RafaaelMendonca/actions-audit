"""
Testes para o IR (Intermediate Representation) — modelo executável do workflow.

Funcionalidade coberta: seção 4 do FUNCIONALIDADES.md
"""
from actions_audit.ir import JobNode, StepNode, TriggerNode, WorkflowIR, build_ir
from actions_audit.parser import parse_workflow

from tests.conftest import (
    WORKFLOW_LIMPO,
    WORKFLOW_MINIMAL,
    WORKFLOW_MULTIPLOS_JOBS,
    WORKFLOW_PERMISSOES_MULTIPLAS_WRITE,
    WORKFLOW_PRT_VULNERAVEL,
    WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV,
)


class TestRetornoBasico:
    def test_retorna_objeto_workflow_ir(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow, source_file="ci.yml")
        assert isinstance(ir, WorkflowIR)

    def test_ir_registra_arquivo_de_origem(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow, source_file="ci.yml")
        assert ir.source_file == "ci.yml"

    def test_source_file_padrao_e_string_vazia(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert ir.source_file == ""


class TestTriggers:
    def test_ir_contem_triggers(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert len(ir.triggers) >= 1

    def test_triggers_sao_instancias_de_trigger_node(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert all(isinstance(t, TriggerNode) for t in ir.triggers)

    def test_trigger_node_tem_evento(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert any(t.event == "push" for t in ir.triggers)

    def test_ir_captura_trigger_pull_request_target(self):
        workflow = parse_workflow(WORKFLOW_PRT_VULNERAVEL)
        ir = build_ir(workflow)
        assert any(t.event == "pull_request_target" for t in ir.triggers)


class TestJobs:
    def test_ir_contem_jobs(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert len(ir.jobs) >= 1

    def test_jobs_sao_instancias_de_job_node(self):
        workflow = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        ir = build_ir(workflow)
        assert all(isinstance(j, JobNode) for j in ir.jobs)

    def test_ir_preserva_ids_dos_jobs(self):
        workflow = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        ir = build_ir(workflow)
        ids = [j.id for j in ir.jobs]
        assert "build" in ids
        assert "test" in ids
        assert "deploy" in ids

    def test_ir_preserva_dependencias_entre_jobs(self):
        workflow = parse_workflow(WORKFLOW_MULTIPLOS_JOBS)
        ir = build_ir(workflow)
        job_test = next(j for j in ir.jobs if j.id == "test")
        assert "build" in job_test.needs

    def test_ir_preserva_permissoes_do_job(self):
        workflow = parse_workflow(WORKFLOW_PERMISSOES_MULTIPLAS_WRITE)
        ir = build_ir(workflow)
        assert ir.permissions or any(j.permissions for j in ir.jobs)


class TestSteps:
    def test_jobs_contem_steps(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert len(ir.jobs[0].steps) >= 1

    def test_steps_sao_instancias_de_step_node(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        assert all(isinstance(s, StepNode) for s in ir.jobs[0].steps)

    def test_step_node_de_run_tem_type_run(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        run_steps = [s for s in ir.jobs[0].steps if s.type == "run"]
        assert len(run_steps) >= 1

    def test_step_node_de_action_tem_type_action(self):
        workflow = parse_workflow(WORKFLOW_LIMPO)
        ir = build_ir(workflow)
        action_steps = [s for s in ir.jobs[0].steps if s.type == "action"]
        assert len(action_steps) >= 1

    def test_step_node_run_contem_conteudo_do_script(self):
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        run_step = next(s for s in ir.jobs[0].steps if s.type == "run")
        assert "echo" in run_step.content

    def test_step_node_action_contem_referencia_uses(self):
        workflow = parse_workflow(WORKFLOW_LIMPO)
        ir = build_ir(workflow)
        action_step = next(s for s in ir.jobs[0].steps if s.type == "action")
        assert "actions/checkout" in action_step.content

    def test_step_node_preserva_env(self):
        workflow = parse_workflow(WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV)
        ir = build_ir(workflow)
        steps_com_env = [s for s in ir.jobs[0].steps if s.env]
        assert len(steps_com_env) >= 1
        env_keys = list(steps_com_env[0].env.keys())
        assert "PR_TITLE" in env_keys

    def test_step_node_preserva_with_inputs(self):
        workflow = parse_workflow(WORKFLOW_PRT_VULNERAVEL)
        ir = build_ir(workflow)
        action_steps = [s for s in ir.jobs[0].steps if s.type == "action"]
        checkout = next(s for s in action_steps if "checkout" in s.content)
        assert "ref" in checkout.with_inputs


class TestTrustLevelInicial:
    def test_trust_level_inicial_e_none_antes_de_anotacao(self):
        """Trust level é None no IR bruto; só é preenchido após annotate_trust."""
        workflow = parse_workflow(WORKFLOW_MINIMAL)
        ir = build_ir(workflow)
        for trigger in ir.triggers:
            assert trigger.trust_level is None
        for job in ir.jobs:
            for step in job.steps:
                assert step.trust_level is None
