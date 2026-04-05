from __future__ import annotations

from dataclasses import dataclass, field

from actions_audit.models import TrustLevel
from actions_audit.parser import ActionStep, Job, RunStep, Workflow


# ---------------------------------------------------------------------------
# Tipos do IR
# ---------------------------------------------------------------------------


@dataclass
class StepNode:
    """Representação de um step no IR.

    type: "action" para steps com `uses:`, "run" para steps com `run:`.
    content: valor de `uses` ou o script de `run`.
    trust_level: None até que annotate_trust seja chamado.
    """

    type: str
    content: str
    env: dict[str, str] = field(default_factory=dict)
    with_inputs: dict[str, str] = field(default_factory=dict)
    trust_level: TrustLevel | None = None
    if_condition: str | None = None


@dataclass
class JobNode:
    id: str
    steps: list[StepNode] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    needs: list[str] = field(default_factory=list)
    runs_on: str = ""
    secrets_inherit: bool = False
    container_credentials: dict[str, str] = field(default_factory=dict)
    services_credentials: list[dict[str, str]] = field(default_factory=list)
    if_condition: str | None = None


@dataclass
class TriggerNode:
    """Representação de um trigger no IR.

    trust_level: None até que annotate_trust seja chamado.
    """

    event: str
    config: dict[str, object] = field(default_factory=dict)
    trust_level: TrustLevel | None = None


@dataclass
class WorkflowIR:
    source_file: str
    triggers: list[TriggerNode] = field(default_factory=list)
    jobs: list[JobNode] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)
    permissions_declared: bool = False
    env: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Conversão parser → IR
# ---------------------------------------------------------------------------


def _step_to_node(step: ActionStep | RunStep) -> StepNode:
    if isinstance(step, ActionStep):
        return StepNode(
            type="action",
            content=step.uses,
            with_inputs=step.with_inputs,
            if_condition=step.if_condition,
        )
    return StepNode(
        type="run",
        content=step.run,
        env=step.env,
        if_condition=step.if_condition,
    )


def _job_to_node(job: Job) -> JobNode:
    return JobNode(
        id=job.id,
        steps=[_step_to_node(s) for s in job.steps],
        permissions=job.permissions,
        env=job.env,
        needs=job.needs,
        runs_on=job.runs_on,
        secrets_inherit=job.secrets_inherit,
        container_credentials=job.container_credentials,
        services_credentials=job.services_credentials,
        if_condition=job.if_condition,
    )


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------


def build_ir(workflow: Workflow, source_file: str = "") -> WorkflowIR:
    """Constrói o IR a partir de um Workflow parseado.

    Todos os trust_level começam como None; use annotate_trust para preenchê-los.
    """
    return WorkflowIR(
        source_file=source_file,
        triggers=[TriggerNode(event=event) for event in workflow.triggers],
        jobs=[_job_to_node(job) for job in workflow.jobs],
        permissions=workflow.permissions,
        permissions_declared=workflow.permissions_declared,
        env=workflow.env,
    )
