from __future__ import annotations

from actions_audit.ir import TriggerNode, WorkflowIR
from actions_audit.models import TrustLevel

# ---------------------------------------------------------------------------
# Mapeamento de evento → nível de confiança do trigger
# ---------------------------------------------------------------------------

_TRIGGER_TRUST: dict[str, TrustLevel] = {
    # Eventos internos / controlados pelo dono do repositório → confiáveis
    "push": TrustLevel.TRUSTED,
    "workflow_dispatch": TrustLevel.TRUSTED,
    "schedule": TrustLevel.TRUSTED,
    "release": TrustLevel.TRUSTED,
    "create": TrustLevel.TRUSTED,
    "delete": TrustLevel.TRUSTED,
    "workflow_call": TrustLevel.TRUSTED,
    "workflow_run": TrustLevel.TRUSTED,
    "repository_dispatch": TrustLevel.TRUSTED,
    "registry_package": TrustLevel.TRUSTED,
    # Eventos de contribuidores externos → semi-confiáveis
    "pull_request": TrustLevel.SEMI_TRUSTED,
    "pull_request_review": TrustLevel.SEMI_TRUSTED,
    "pull_request_review_comment": TrustLevel.SEMI_TRUSTED,
    # Eventos com conteúdo textual aberto a qualquer usuário → arriscados
    "pull_request_target": TrustLevel.RISKY,
    "issues": TrustLevel.RISKY,
    "issue_comment": TrustLevel.RISKY,
}

# Ordenação para calcular o nível mínimo entre múltiplos triggers.
# Quanto menor o valor, mais arriscado.
_TRUST_RANK: dict[TrustLevel, int] = {
    TrustLevel.RISKY: 0,
    TrustLevel.SEMI_TRUSTED: 1,
    TrustLevel.TRUSTED: 2,
}

# ---------------------------------------------------------------------------
# Padrões de expressão cujo conteúdo é controlado por usuários externos.
# Presença em um step RunStep marca o step como UNTRUSTED.
# ---------------------------------------------------------------------------

_UNTRUSTED_PATTERNS: frozenset[str] = frozenset({
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.user.login",
    "github.event.pull_request.user.name",
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.comment.body",
    "github.head_ref",
})


# ---------------------------------------------------------------------------
# Lógica de anotação
# ---------------------------------------------------------------------------


def _trust_for_event(event: str) -> TrustLevel:
    """Retorna o nível de confiança de um evento de trigger.

    Eventos desconhecidos recebem TRUSTED por padrão — assumimos que
    eventos não mapeados são eventos internos / automatizados.
    """
    return _TRIGGER_TRUST.get(event, TrustLevel.TRUSTED)


def _workflow_min_trust(triggers: list[TriggerNode]) -> TrustLevel:
    """Retorna o nível de confiança mais restritivo entre os triggers do workflow."""
    if not triggers:
        return TrustLevel.TRUSTED
    return min(triggers, key=lambda t: _TRUST_RANK[t.trust_level]).trust_level  # type: ignore[index]


def _step_is_untrusted(content: str) -> bool:
    """Verifica se o conteúdo de um step contém expressões não confiáveis."""
    return any(pattern in content for pattern in _UNTRUSTED_PATTERNS)


# ---------------------------------------------------------------------------
# API pública
# ---------------------------------------------------------------------------


def annotate_trust(ir: WorkflowIR) -> WorkflowIR:
    """Anota todos os nós do IR com seus níveis de confiança.

    Ordem de operação:
    1. Anota triggers com base no tipo de evento.
    2. Calcula o nível mínimo de confiança do workflow.
    3. Anota cada step: UNTRUSTED se contém expressões não confiáveis,
       caso contrário herda o nível mínimo do workflow.

    Muta o IR in-place e o retorna (evita cópia desnecessária).
    """
    # 1. Anota triggers
    for trigger in ir.triggers:
        trigger.trust_level = _trust_for_event(trigger.event)

    # 2. Nível mínimo do workflow
    workflow_trust = _workflow_min_trust(ir.triggers)

    # 3. Anota steps
    for job in ir.jobs:
        for step in job.steps:
            if step.type == "run" and _step_is_untrusted(step.content):
                step.trust_level = TrustLevel.UNTRUSTED
            else:
                step.trust_level = workflow_trust

    return ir
