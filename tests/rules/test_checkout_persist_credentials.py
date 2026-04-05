"""
Testes para AA008 — CheckoutPersistCredentialsRule.

Detecta actions/checkout sem persist-credentials: false, que deixa
o token GITHUB_TOKEN em disco e acessível a código malicioso subsequente.
"""
from __future__ import annotations

from actions_audit.ir import build_ir
from actions_audit.models import Finding, Severity
from actions_audit.parser import parse_workflow
from actions_audit.rules.actions import CheckoutPersistCredentialsRule
from actions_audit.trust import annotate_trust
from tests.conftest import (
    WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_FALSE,
    WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_TRUE,
    WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS,
)


def _avaliar(yaml: str) -> list[Finding]:
    ir = annotate_trust(build_ir(parse_workflow(yaml)))
    return CheckoutPersistCredentialsRule().evaluate(ir)


class TestDeteccaoDeVulnerabilidade:
    def test_detecta_checkout_sem_persist_credentials(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS)
        assert len(findings) >= 1

    def test_detecta_checkout_com_persist_credentials_true_explicito(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_TRUE)
        assert len(findings) >= 1

    def test_detecta_multiplos_checkouts_sem_persist_credentials(self):
        yaml = """\
name: Multiplos checkouts
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: main
"""
        findings = _avaliar(yaml)
        assert len(findings) == 2


class TestAusenciaDeVulnerabilidade:
    def test_nao_detecta_checkout_com_persist_credentials_false(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_FALSE)
        assert len(findings) == 0

    def test_nao_detecta_action_que_nao_e_checkout(self):
        yaml = """\
name: Outra action
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0

    def test_nao_detecta_action_local(self):
        yaml = """\
name: Action local
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/minha-action
"""
        findings = _avaliar(yaml)
        assert len(findings) == 0


class TestQualidadeDoFinding:
    def test_rule_id_e_AA008(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS)
        assert findings[0].rule_id == "AA008"

    def test_severidade_e_high(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS)
        assert findings[0].severity == Severity.HIGH

    def test_mensagem_menciona_persist_credentials(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS)
        assert "persist-credentials" in findings[0].message.lower() or "persist_credentials" in findings[0].message.lower()

    def test_finding_e_instancia_de_finding(self):
        findings = _avaliar(WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS)
        assert isinstance(findings[0], Finding)
