from __future__ import annotations

from pathlib import Path

from actions_audit.models import WorkflowFile


_WORKFLOW_EXTENSIONS = frozenset({".yml", ".yaml"})
_MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MB
_MAX_FILE_COUNT = 100


def load_workflows(repo_path: Path) -> list[WorkflowFile]:
    """Localiza e carrega todos os arquivos .yml e .yaml em .github/workflows/.

    Retorna lista vazia se o diretório de workflows não existir.
    Levanta FileNotFoundError se repo_path não existir.

    Proteções operacionais:
    - Symlinks são ignorados (evita escape de path e loops).
    - Arquivos maiores que 1 MB são ignorados (evita exaustão de memória).
    - No máximo 100 arquivos são processados (evita exaustão com diretórios enormes).
    """
    if not repo_path.exists():
        raise FileNotFoundError(f"Repositório não encontrado: {repo_path}")

    workflows_dir = repo_path / ".github" / "workflows"
    if not workflows_dir.exists():
        return []

    results: list[WorkflowFile] = []
    for path in sorted(workflows_dir.iterdir()):
        if len(results) >= _MAX_FILE_COUNT:
            break
        if path.is_symlink():
            continue
        if not path.is_file():
            continue
        if path.suffix not in _WORKFLOW_EXTENSIONS:
            continue
        if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
            continue
        results.append(WorkflowFile(
            path=path.resolve(),
            content=path.read_text(encoding="utf-8"),
        ))
    return results
