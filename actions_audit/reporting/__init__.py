from __future__ import annotations

import json

from actions_audit.scoring import ScoringResult


class CLIReporter:
    def render(self, result: ScoringResult) -> str:
        if not result.findings:
            return "✓ Nenhum problema encontrado (0 findings)\n"

        lines: list[str] = []
        for f in result.findings:
            location = f.file_path
            if f.line_number is not None:
                location = f"{location}:{f.line_number}"
            lines.append(
                f"[{f.severity.value.upper()}] {f.rule_id} — {location}\n  {f.message}"
            )
        return "\n".join(lines) + "\n"


class JSONReporter:
    def render(self, result: ScoringResult) -> str:
        payload: dict = {
            "source_file": result.source_file,
            "severity": result.severity.value if result.severity else None,
            "score": result.score,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "message": f.message,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                }
                for f in result.findings
            ],
        }
        return json.dumps(payload, indent=2)


class SARIFReporter:
    def render(self, result: ScoringResult) -> str:
        raise NotImplementedError("SARIF planejado para fase futura")
