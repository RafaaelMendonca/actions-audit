from __future__ import annotations

from pathlib import Path

from actions_audit.models import WorkflowFile


def load_workflows(repo_path: Path) -> list[WorkflowFile]:
    """Localiza e carrega todos os arquivos .yml em .github/workflows/.

    Retorna lista vazia se o diretório de workflows não existir.
    Levanta FileNotFoundError se repo_path não existir.

    Nota: apenas .yml é suportado (não .yaml), conforme especificado em
    FUNCIONALIDADES.md seção 2.
    """
    if not repo_path.exists():
        raise FileNotFoundError(f"Repositório não encontrado: {repo_path}")

    workflows_dir = repo_path / ".github" / "workflows"
    if not workflows_dir.exists():
        return []

    return [
        WorkflowFile(
            path=path.resolve(),
            content=path.read_text(encoding="utf-8"),
        )
        for path in sorted(workflows_dir.iterdir())
        if path.is_file() and path.suffix == ".yml"
    ]
