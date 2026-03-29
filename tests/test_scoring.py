"""
Testes para o Risk Scoring Engine — agregação e pontuação dos findings.

Funcionalidade coberta: seção 8 do FUNCIONALIDADES.md
"""
from actions_audit.models import Finding, Severity
from actions_audit.scoring import ScoringResult, score_findings


def _finding(severity: Severity, rule_id: str = "AA001", file_path: str = "ci.yml") -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=f"Finding de teste com severidade {severity.value}",
        file_path=file_path,
    )


class TestRetornoBasico:
    def test_retorna_objeto_scoring_result(self):
        resultado = score_findings([])
        assert isinstance(resultado, ScoringResult)

    def test_lista_vazia_retorna_score_zero(self):
        resultado = score_findings([])
        assert resultado.score == 0.0

    def test_lista_vazia_retorna_severidade_none(self):
        resultado = score_findings([])
        assert resultado.severity is None

    def test_resultado_contem_lista_de_findings(self):
        findings = [_finding(Severity.HIGH)]
        resultado = score_findings(findings)
        assert isinstance(resultado.findings, list)

    def test_resultado_registra_arquivo_de_origem(self):
        resultado = score_findings([], source_file="deploy.yml")
        assert resultado.source_file == "deploy.yml"


class TestCalculoDeSeveridade:
    def test_finding_critico_resulta_em_severidade_critica(self):
        resultado = score_findings([_finding(Severity.CRITICAL)])
        assert resultado.severity == Severity.CRITICAL

    def test_finding_high_resulta_em_severidade_high(self):
        resultado = score_findings([_finding(Severity.HIGH)])
        assert resultado.severity == Severity.HIGH

    def test_severidade_mais_alta_prevalece_sobre_as_demais(self):
        findings = [
            _finding(Severity.LOW),
            _finding(Severity.MEDIUM),
            _finding(Severity.CRITICAL),
            _finding(Severity.HIGH),
        ]
        resultado = score_findings(findings)
        assert resultado.severity == Severity.CRITICAL

    def test_apenas_findings_low_resulta_em_severidade_low(self):
        findings = [_finding(Severity.LOW), _finding(Severity.LOW)]
        resultado = score_findings(findings)
        assert resultado.severity == Severity.LOW

    def test_score_aumenta_com_mais_findings(self):
        resultado_1 = score_findings([_finding(Severity.HIGH)])
        resultado_3 = score_findings([_finding(Severity.HIGH)] * 3)
        assert resultado_3.score >= resultado_1.score


class TestDeduplicacao:
    def test_findings_identicos_sao_deduplicados(self):
        finding_repetido = _finding(Severity.HIGH, rule_id="AA001", file_path="ci.yml")
        resultado = score_findings([finding_repetido, finding_repetido, finding_repetido])
        # findings idênticos (mesmo rule_id + file_path) devem aparecer apenas uma vez
        rule_ids = [f.rule_id for f in resultado.findings]
        assert rule_ids.count("AA001") == 1

    def test_findings_de_arquivos_diferentes_nao_sao_deduplicados(self):
        f1 = _finding(Severity.HIGH, rule_id="AA001", file_path="ci.yml")
        f2 = _finding(Severity.HIGH, rule_id="AA001", file_path="deploy.yml")
        resultado = score_findings([f1, f2])
        assert len(resultado.findings) == 2

    def test_findings_de_regras_diferentes_nao_sao_deduplicados(self):
        f1 = _finding(Severity.HIGH, rule_id="AA001")
        f2 = _finding(Severity.HIGH, rule_id="AA002")
        resultado = score_findings([f1, f2])
        assert len(resultado.findings) == 2


class TestBreakdownPorArquivo:
    def test_findings_preservados_no_resultado(self):
        findings = [
            _finding(Severity.CRITICAL, rule_id="AA001", file_path="ci.yml"),
            _finding(Severity.HIGH, rule_id="AA003", file_path="deploy.yml"),
        ]
        resultado = score_findings(findings)
        arquivos = {f.file_path for f in resultado.findings}
        assert "ci.yml" in arquivos
        assert "deploy.yml" in arquivos
