from __future__ import annotations

from dataclasses import dataclass, field

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

# Instância de parsing compartilhada (stateless para load, segura para uso global)
_yaml = YAML(typ="safe")


# ---------------------------------------------------------------------------
# Tipos de dados do parser
# ---------------------------------------------------------------------------


@dataclass
class ActionStep:
    """Step que executa uma action externa (`uses:`)."""

    uses: str
    with_inputs: dict[str, str] = field(default_factory=dict)
    if_condition: str | None = None


@dataclass
class RunStep:
    """Step que executa um comando shell (`run:`)."""

    run: str
    env: dict[str, str] = field(default_factory=dict)
    if_condition: str | None = None


Step = ActionStep | RunStep


@dataclass
class Job:
    id: str
    runs_on: str = ""
    steps: list[Step] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    needs: list[str] = field(default_factory=list)
    secrets_inherit: bool = False
    container_credentials: dict[str, str] = field(default_factory=dict)
    services_credentials: list[dict[str, str]] = field(default_factory=list)
    if_condition: str | None = None


@dataclass
class Workflow:
    name: str | None = None
    triggers: list[str] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)
    permissions_declared: bool = False
    jobs: list[Job] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Funções de parsing internas
# ---------------------------------------------------------------------------


def _parse_triggers(raw: object) -> list[str]:
    """Normaliza o campo `on:` para lista de strings de eventos."""
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(t) for t in raw]
    if isinstance(raw, dict):
        return list(raw.keys())
    return []


def _parse_permissions(raw: object) -> dict[str, str]:
    """Normaliza o campo `permissions:` para dict[escopo, nível].

    Decisão de design: `permissions: write-all` (string) é normalizado
    para {"all": "write"} para manter a API uniforme como dict[str, str].
    """
    if isinstance(raw, str):
        if raw in ("write-all", "write_all"):
            return {"all": "write"}
        if raw in ("read-all", "read_all"):
            return {"all": "read"}
        return {}
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items() if v is not None}
    return {}


def _parse_env(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if v is not None}


def _parse_step(raw: object) -> Step | None:
    """Converte um dict de step em ActionStep ou RunStep.

    Retorna None para steps inválidos ou sem `uses`/`run`, garantindo
    tolerância a erros em workflows parcialmente malformados.
    """
    if not isinstance(raw, dict):
        return None

    uses = raw.get("uses")
    run = raw.get("run")
    if_condition = str(raw["if"]) if raw.get("if") is not None else None

    if uses and isinstance(uses, str):
        return ActionStep(
            uses=uses,
            with_inputs=_parse_env(raw.get("with")),
            if_condition=if_condition,
        )

    if run and isinstance(run, str):
        return RunStep(
            run=run,
            env=_parse_env(raw.get("env")),
            if_condition=if_condition,
        )

    return None


def _parse_jobs(raw: object) -> list[Job]:
    if not isinstance(raw, dict):
        return []

    jobs: list[Job] = []
    for job_id, job_data in raw.items():
        if not isinstance(job_data, dict):
            continue

        # needs: aceita string ou lista
        raw_needs = job_data.get("needs", [])
        if isinstance(raw_needs, str):
            needs = [raw_needs]
        elif isinstance(raw_needs, list):
            needs = [str(n) for n in raw_needs]
        else:
            needs = []

        # runs-on pode ser string ou lista
        raw_runs_on = job_data.get("runs-on", "")
        if isinstance(raw_runs_on, list):
            runs_on = " ".join(str(r) for r in raw_runs_on)
        else:
            runs_on = str(raw_runs_on)

        steps: list[Step] = []
        for step_data in job_data.get("steps") or []:
            step = _parse_step(step_data)
            if step is not None:
                steps.append(step)

        # secrets: inherit
        secrets_inherit = job_data.get("secrets") == "inherit"

        # container credentials
        container_credentials: dict[str, str] = {}
        raw_container = job_data.get("container")
        if isinstance(raw_container, dict):
            creds = raw_container.get("credentials")
            if isinstance(creds, dict):
                container_credentials = _parse_env(creds)

        # services credentials
        services_credentials: list[dict[str, str]] = []
        raw_services = job_data.get("services")
        if isinstance(raw_services, dict):
            for svc_data in raw_services.values():
                if isinstance(svc_data, dict):
                    creds = svc_data.get("credentials")
                    if isinstance(creds, dict):
                        services_credentials.append(_parse_env(creds))

        # if condition no nível do job
        job_if = str(job_data["if"]) if job_data.get("if") is not None else None

        jobs.append(
            Job(
                id=str(job_id),
                runs_on=runs_on,
                steps=steps,
                permissions=_parse_permissions(job_data.get("permissions", {})),
                env=_parse_env(job_data.get("env")),
                needs=needs,
                secrets_inherit=secrets_inherit,
                container_credentials=container_credentials,
                services_credentials=services_credentials,
                if_condition=job_if,
            )
        )

    return jobs


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------


def parse_workflow(content: str) -> Workflow:
    """Converte conteúdo YAML em um objeto Workflow tipado.

    Tolerante a erros: retorna Workflow vazio em caso de YAML inválido,
    e ignora steps malformados sem interromper a análise.
    """
    try:
        data = _yaml.load(content)
    except YAMLError:
        return Workflow()

    if not isinstance(data, dict):
        return Workflow()

    return Workflow(
        name=data.get("name") or None,
        triggers=_parse_triggers(data.get("on")),
        permissions=_parse_permissions(data.get("permissions", {})),
        permissions_declared=data.get("permissions") is not None,
        jobs=_parse_jobs(data.get("jobs")),
        env=_parse_env(data.get("env")),
    )
