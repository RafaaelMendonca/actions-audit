"""
Testes para AA016 — SelfHostedRunnerRule.

Detecta uso de runners self-hosted, que são persistentes e acessíveis
a código de PRs de forks, ao contrário dos runners efêmeros do GitHub.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.runners import SelfHostedRunnerRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_MULTIPLOS_JOBS_MISTO_RUNNERS,
    WORKFLOW_RUNNER_SELF_HOSTED_COM_LABELS,
    WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES,
    WORKFLOW_RUNNER_UBUNTU_LATEST,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return SelfHostedRunnerRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_runner_self_hosted_simples(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES)
        assert len(findings) >= 1

    def test_detecta_runner_self_hosted_com_labels_lista(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_COM_LABELS)
        assert len(findings) >= 1

    def test_detecta_self_hosted_em_um_dos_jobs(self):
        findings = _avaliar(WORKFLOW_MULTIPLOS_JOBS_MISTO_RUNNERS)
        assert len(findings) >= 1


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_ubuntu_latest(self):
        findings = _avaliar(WORKFLOW_RUNNER_UBUNTU_LATEST)
        assert len(findings) == 0

    def test_nao_detecta_windows_latest(self):
        yaml = """\
name: Windows runner
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: windows-latest
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_macos_runner(self):
        yaml = """\
name: macOS runner
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: macos-latest
    steps:
      - run: echo "ok"
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA016(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES)
        assert findings[0].rule_id == "AA016"

    def test_severidade_e_medium(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES)
        assert findings[0].severity == Severity.MEDIUM

    def test_mensagem_menciona_self_hosted(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES)
        assert "self-hosted" in findings[0].message.lower() or "self_hosted" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_RUNNER_SELF_HOSTED_SIMPLES)
        assert isinstance(findings[0], Finding)
