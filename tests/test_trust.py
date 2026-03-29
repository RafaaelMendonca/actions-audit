"""
Testes para o Trust Model — anotação de níveis de confiança nos nós do IR.

Funcionalidade coberta: seção 5 do FUNCIONALIDADES.md
"""
from actions_audit.ir import WorkflowIR, build_ir
from actions_audit.models import TrustLevel
from actions_audit.parser import parse_workflow
from actions_audit.trust import annotate_trust

from tests.conftest import (
    WORKFLOW_MINIMAL,
    WORKFLOW_PRT_VULNERAVEL,
    WORKFLOW_PR_COMUM_SEGURO,
    WORKFLOW_WORKFLOW_DISPATCH,
    WORKFLOW_SCHEDULE,
    WORKFLOW_INTERPOLACAO_TITULO_PR,
)

_WORKFLOW_PUSH = """\
name: Push Workflow
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "push"
"""


def _build_anotado(yaml: str) -> WorkflowIR:
    return annotate_trust(build_ir(parse_workflow(yaml)))


class TestRetornoBasico:
    def test_retorna_workflow_ir(self):
        ir = _build_anotado(WORKFLOW_MINIMAL)
        assert isinstance(ir, WorkflowIR)

    def test_todos_os_triggers_recebem_anotacao(self):
        ir = _build_anotado(WORKFLOW_MINIMAL)
        for trigger in ir.triggers:
            assert trigger.trust_level is not None

    def test_todos_os_steps_recebem_anotacao(self):
        ir = _build_anotado(WORKFLOW_MINIMAL)
        for job in ir.jobs:
            for step in job.steps:
                assert step.trust_level is not None


class TestTrusted:
    def test_workflow_dispatch_e_trusted(self):
        ir = _build_anotado(WORKFLOW_WORKFLOW_DISPATCH)
        trigger = next(t for t in ir.triggers if t.event == "workflow_dispatch")
        assert trigger.trust_level == TrustLevel.TRUSTED

    def test_push_interno_e_trusted(self):
        ir = _build_anotado(_WORKFLOW_PUSH)
        trigger = next(t for t in ir.triggers if t.event == "push")
        assert trigger.trust_level == TrustLevel.TRUSTED

    def test_schedule_e_trusted(self):
        ir = _build_anotado(WORKFLOW_SCHEDULE)
        trigger = next(t for t in ir.triggers if t.event == "schedule")
        assert trigger.trust_level == TrustLevel.TRUSTED


class TestSemiTrusted:
    def test_pull_request_e_semi_trusted(self):
        ir = _build_anotado(WORKFLOW_PR_COMUM_SEGURO)
        trigger = next(t for t in ir.triggers if t.event == "pull_request")
        assert trigger.trust_level == TrustLevel.SEMI_TRUSTED


class TestRisky:
    def test_pull_request_target_e_risky(self):
        ir = _build_anotado(WORKFLOW_PRT_VULNERAVEL)
        trigger = next(t for t in ir.triggers if t.event == "pull_request_target")
        assert trigger.trust_level == TrustLevel.RISKY


class TestUntrusted:
    def test_expressao_titulo_pr_e_untrusted(self):
        """Steps que interpolam dados de PR devem ser marcados como untrusted."""
        ir = _build_anotado(WORKFLOW_INTERPOLACAO_TITULO_PR)
        steps_com_titulo = [
            s for job in ir.jobs for s in job.steps
            if "github.event.pull_request.title" in s.content
        ]
        assert len(steps_com_titulo) >= 1
        for step in steps_com_titulo:
            assert step.trust_level == TrustLevel.UNTRUSTED

    def test_expressao_corpo_pr_e_untrusted(self):
        yaml = """\
name: test
on:
  pull_request:
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.body }}"
"""
        ir = _build_anotado(yaml)
        steps_vulneraveis = [
            s for job in ir.jobs for s in job.steps
            if "github.event.pull_request.body" in s.content
        ]
        assert all(s.trust_level == TrustLevel.UNTRUSTED for s in steps_vulneraveis)

    def test_expressao_titulo_issue_e_untrusted(self):
        yaml = """\
name: test
on:
  issues:
    types: [opened]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""
        ir = _build_anotado(yaml)
        steps_vulneraveis = [
            s for job in ir.jobs for s in job.steps
            if "github.event.issue.title" in s.content
        ]
        assert all(s.trust_level == TrustLevel.UNTRUSTED for s in steps_vulneraveis)


class TestContextosConfiaveisNaoSaoMarcadosUntrusted:
    def test_github_sha_nao_e_untrusted(self):
        yaml = """\
name: test
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.sha }}"
"""
        ir = _build_anotado(yaml)
        for job in ir.jobs:
            for step in job.steps:
                assert step.trust_level != TrustLevel.UNTRUSTED

    def test_github_ref_nao_e_untrusted(self):
        yaml = """\
name: test
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.ref }}"
"""
        ir = _build_anotado(yaml)
        for job in ir.jobs:
            for step in job.steps:
                assert step.trust_level != TrustLevel.UNTRUSTED
