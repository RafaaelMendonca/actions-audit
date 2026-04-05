"""
Testes para o Reporting Layer — formatação dos resultados em diferentes saídas.

Funcionalidade coberta: seção 9 do FUNCIONALIDADES.md
"""
import json

import pytest

from actions_audit.models import Finding, Severity
from actions_audit.reporting import CLIReporter, JSONReporter, SARIFReporter
from actions_audit.scoring import ScoringResult


def _resultado_com_findings(*findings: Finding, source_file: str = "ci.yml") -> ScoringResult:
    return ScoringResult(
        findings=list(findings),
        severity=findings[0].severity if findings else None,
        score=10.0 if findings else 0.0,
        source_file=source_file,
    )


def _finding(
    severity: Severity = Severity.HIGH,
    rule_id: str = "AA001",
    message: str = "Uso inseguro de pull_request_target",
    file_path: str = "ci.yml",
    line_number: int | None = 12,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file_path=file_path,
        line_number=line_number,
    )


class TestCLIReporter:
    def test_render_retorna_string(self):
        resultado = _resultado_com_findings(_finding())
        saida = CLIReporter().render(resultado)
        assert isinstance(saida, str)

    def test_saida_contem_mensagem_do_finding(self):
        f = _finding(message="Uso inseguro de pull_request_target")
        saida = CLIReporter().render(_resultado_com_findings(f))
        assert "pull_request_target" in saida

    def test_saida_contem_caminho_do_arquivo(self):
        f = _finding(file_path="ci.yml")
        saida = CLIReporter().render(_resultado_com_findings(f))
        assert "ci.yml" in saida

    def test_saida_contem_label_de_severidade(self):
        f = _finding(severity=Severity.CRITICAL)
        saida = CLIReporter().render(_resultado_com_findings(f))
        assert "critical" in saida.lower() or "CRITICAL" in saida

    def test_saida_contem_rule_id(self):
        f = _finding(rule_id="AA001")
        saida = CLIReporter().render(_resultado_com_findings(f))
        assert "AA001" in saida

    def test_saida_contem_numero_de_linha_quando_disponivel(self):
        f = _finding(line_number=42)
        saida = CLIReporter().render(_resultado_com_findings(f))
        assert "42" in saida

    def test_sem_findings_exibe_mensagem_de_resultado_limpo(self):
        resultado = ScoringResult(findings=[], severity=None, score=0.0)
        saida = CLIReporter().render(resultado)
        assert len(saida) > 0
        # alguma indicação de que não há problemas
        assert any(
            palavra in saida.lower()
            for palavra in ["limpo", "clean", "nenhum", "no findings", "ok", "✓", "0"]
        )

    def test_multiplos_findings_aparecem_na_saida(self):
        findings = [
            _finding(rule_id="AA001", message="Problema com PRT"),
            _finding(rule_id="AA003", message="Action não fixada"),
        ]
        saida = CLIReporter().render(_resultado_com_findings(*findings))
        assert "AA001" in saida
        assert "AA003" in saida


class TestJSONReporter:
    def test_render_retorna_json_valido(self):
        resultado = _resultado_com_findings(_finding())
        saida = JSONReporter().render(resultado)
        parsed = json.loads(saida)  # não deve levantar exceção
        assert parsed is not None

    def test_json_contem_lista_de_findings(self):
        resultado = _resultado_com_findings(_finding())
        saida = json.loads(JSONReporter().render(resultado))
        assert "findings" in saida
        assert isinstance(saida["findings"], list)

    def test_json_contem_todos_os_findings(self):
        findings = [_finding(rule_id="AA001"), _finding(rule_id="AA003")]
        saida = json.loads(JSONReporter().render(_resultado_com_findings(*findings)))
        rule_ids = [f["rule_id"] for f in saida["findings"]]
        assert "AA001" in rule_ids
        assert "AA003" in rule_ids

    def test_json_finding_contem_severidade(self):
        resultado = _resultado_com_findings(_finding(severity=Severity.CRITICAL))
        saida = json.loads(JSONReporter().render(resultado))
        assert saida["findings"][0]["severity"] == "critical"

    def test_json_finding_contem_caminho_do_arquivo(self):
        resultado = _resultado_com_findings(_finding(file_path="deploy.yml"))
        saida = json.loads(JSONReporter().render(resultado))
        assert saida["findings"][0]["file_path"] == "deploy.yml"

    def test_json_finding_contem_mensagem(self):
        resultado = _resultado_com_findings(_finding(message="Risco detectado"))
        saida = json.loads(JSONReporter().render(resultado))
        assert saida["findings"][0]["message"] == "Risco detectado"

    def test_json_contem_severidade_global(self):
        resultado = _resultado_com_findings(_finding(severity=Severity.HIGH))
        saida = json.loads(JSONReporter().render(resultado))
        assert "severity" in saida

    def test_json_lista_vazia_sem_findings(self):
        resultado = ScoringResult(findings=[], severity=None, score=0.0)
        saida = json.loads(JSONReporter().render(resultado))
        assert saida["findings"] == []


class TestSARIFReporter:
    @pytest.mark.skip(reason="SARIF planejado para fase futura")
    def test_sarif_retorna_estrutura_valida(self):
        resultado = _resultado_com_findings(_finding())
        saida = json.loads(SARIFReporter().render(resultado))
        assert saida.get("version") == "2.1.0"
        assert "runs" in saida

    @pytest.mark.skip(reason="SARIF planejado para fase futura")
    def test_sarif_contem_resultados(self):
        resultado = _resultado_com_findings(_finding())
        saida = json.loads(SARIFReporter().render(resultado))
        assert len(saida["runs"][0]["results"]) >= 1
