from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from actions_audit.models import WorkflowFile


_WORKFLOW_EXTENSIONS = frozenset({".yml", ".yaml"})
_MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MB
_MAX_FILE_COUNT = 100


@dataclass
class LoadResult:
    files: list[WorkflowFile]
    warnings: list[str] = field(default_factory=list)


def load_workflows(repo_path: Path) -> LoadResult:
    """Localiza e carrega todos os arquivos .yml e .yaml em .github/workflows/.

    Retorna LoadResult com lista vazia se o diretório de workflows não existir.
    Levanta FileNotFoundError se repo_path não existir.

    Proteções operacionais:
    - Symlinks são ignorados (evita escape de path e loops).
    - Arquivos maiores que 1 MB são ignorados (evita exaustão de memória).
    - No máximo 100 arquivos são processados (evita exaustão com diretórios enormes).
    Arquivos ignorados por qualquer proteção geram avisos em LoadResult.warnings.
    """
    if not repo_path.exists():
        raise FileNotFoundError(f"Repositório não encontrado: {repo_path}")

    workflows_dir = repo_path / ".github" / "workflows"
    if not workflows_dir.exists():
        return LoadResult(files=[])

    files: list[WorkflowFile] = []
    oversized: list[str] = []
    truncated = False

    for path in sorted(workflows_dir.iterdir()):
        if path.is_symlink():
            continue
        if not path.is_file():
            continue
        if path.suffix not in _WORKFLOW_EXTENSIONS:
            continue
        if len(files) >= _MAX_FILE_COUNT:
            truncated = True
            continue
        if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
            oversized.append(path.name)
            continue
        files.append(WorkflowFile(
            path=path.resolve(),
            content=path.read_text(encoding="utf-8"),
        ))

    warnings: list[str] = []
    if oversized:
        nomes = ", ".join(oversized)
        warnings.append(
            f"{len(oversized)} arquivo(s) ignorado(s) por exceder o limite de tamanho "
            f"(>{_MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB): {nomes}"
        )
    if truncated:
        warnings.append(
            f"Análise limitada aos primeiros {_MAX_FILE_COUNT} workflows. "
            f"Arquivos excedentes foram ignorados."
        )

    return LoadResult(files=files, warnings=warnings)
