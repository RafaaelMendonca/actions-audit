from __future__ import annotations

import enum
from dataclasses import dataclass
from pathlib import Path


class Severity(enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TrustLevel(enum.Enum):
    TRUSTED = "trusted"
    SEMI_TRUSTED = "semi_trusted"
    RISKY = "risky"
    UNTRUSTED = "untrusted"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file_path: str
    line_number: int | None = None


@dataclass
class WorkflowFile:
    path: Path
    content: str
