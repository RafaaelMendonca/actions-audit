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
        sarif_results = []
        for f in result.findings:
            sarif_result: dict = {
                "ruleId": f.rule_id,
                "level": _severity_to_sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            **(
                                {"region": {"startLine": f.line_number}}
                                if f.line_number is not None
                                else {}
                            ),
                        }
                    }
                ],
            }
            sarif_results.append(sarif_result)

        payload = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ActionAudit",
                            "informationUri": "https://github.com/actionaudit/actionaudit",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        }
        return json.dumps(payload, indent=2)


def _severity_to_sarif_level(severity: object) -> str:
    from actions_audit.models import Severity

    mapping = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "none",
    }
    return mapping.get(severity, "warning")  # type: ignore[arg-type]
