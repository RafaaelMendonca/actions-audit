# CLAUDE.md

Este arquivo fornece orientações ao Claude Code (claude.ai/code) ao trabalhar com o código neste repositório.

## Visão Geral do Projeto

ActionAudit é uma ferramenta de análise estática determinística para segurança de CI/CD no GitHub Actions. Ela analisa arquivos `.github/workflows/*.yml` para detectar riscos de segurança baseados em configuração — não vulnerabilidades de aplicação ou CVEs. Pipelines de CI/CD executam com privilégios elevados; pequenas configurações incorretas em YAML podem habilitar RCE com acesso a secrets e credenciais de deploy.

**O que NÃO é:** um scanner de vulnerabilidades web, ferramenta de CVE/antivírus ou analisador baseado em IA. A análise é totalmente determinística e offline.

## Stack Tecnológica

- **Linguagem:** Python 3.11+
- **Gerenciador de pacotes:** `uv` (baseado em lockfile, reproduzível)
- **Framework CLI:** Typer
- **Modelagem de dados:** Pydantic v2
- **Parsing YAML:** ruamel.yaml (preserva estrutura)
- **HTTP (futuro):** FastAPI + Uvicorn + httpx
- **Banco de dados (futuro):** SQLite → Postgres via SQLAlchemy + Alembic
- **Logging:** structlog

## Comandos de Desenvolvimento

```bash
# Instalar dependências
uv sync

# Rodar todos os testes
uv run pytest

# Rodar um teste específico
uv run pytest tests/path/to/test_file.py::test_name

# Rodar com cobertura
uv run pytest --cov=actions_audit

# Lint e formatação
uv run ruff check .
uv run ruff format .

# Verificação de tipos
uv run mypy actions_audit/

# Executar a CLI (via wrapper script na raiz do projeto)
audit run            # ativa o ambiente em um subshell
audit scan <repo-path>
audit explain <rule-id>

# Ou diretamente sem ativar (útil em scripts/CI)
uv run audit scan <repo-path>
```

## Arquitetura do Pipeline de Análise

O núcleo é um **pipeline determinístico em múltiplos estágios** — cada estágio tem responsabilidade única e sem preocupações transversais:

```
.github/workflows/*.yml
   → Loader       (descoberta de arquivos, bytes YAML brutos)
   → Parser       (YAML → objetos Python tipados: Workflow, Job, Step)
   → IR Builder   (objetos → Representação Intermediária)
   → Trust Model  (anota nós do IR com níveis de confiança)
   → Rules Engine (regras de segurança independentes geram Findings)
   → Scoring      (agrega, deduplica, calcula severidade)
   → Reporters    (saída CLI / JSON / SARIF)
```

### Decisões Arquiteturais Importantes

**A Representação Intermediária (IR) é crítica.** O IR modela workflows como programas executáveis, não como texto. Isso permite perguntas semânticas como "Código não confiável pode executar em contexto privilegiado?" e evita que a base de código degrade para correspondência de padrões baseada em regex. Sempre invista no IR em vez de escrever regras que operam em strings YAML brutas.

**Anotação do Trust Model.** Antes das regras executarem, todos os nós do IR são anotados com um nível de confiança:
- `trusted` — `workflow_dispatch`, push interno
- `semi-trusted` — `pull_request`
- `risky` — `pull_request_target`
- `untrusted` — título/corpo de PR, conteúdo de issues, inputs controlados pelo usuário

**Regras são isoladas.** Cada detector de vulnerabilidade é uma regra independente com interface `rule.evaluate(ir) -> list[Finding]`. Novas detecções são adicionadas criando uma nova classe de regra, nunca modificando o pipeline central.

| ID    | Classe                       | Módulo              | Descrição                                             |
|-------|------------------------------|---------------------|-------------------------------------------------------|
| AA001 | `PullRequestTargetMisuseRule`| `rules/triggers.py` | `pull_request_target` + checkout de código do fork    |
| AA002 | `ExcessivePermissionsRule`   | `rules/permissions.py` | Permissões `write` desnecessárias em workflow ou job |
| AA003 | `UnpinnedActionRule`         | `rules/actions.py`  | Action referenciada por tag/branch mutável, não por SHA |
| AA004 | `CurlPipeBashRule`           | `rules/shell.py`    | `curl/wget <url> \| bash/sh/python` sem verificação   |
| AA005 | `UnsafeInterpolationRule`    | `rules/shell.py`    | Interpolação direta de dado não confiável em `run:`   |

**O Parser é tolerante a erros.** Deve lidar com workflows parcialmente inválidos sem travar, normalizando campos opcionais e continuando a análise em entradas malformadas.

**Reporters não contêm lógica de análise.** Formatação e saída são estritamente separadas da detecção e pontuação.

## Estrutura de Módulos

O script `audit` na raiz do projeto é um wrapper bash que chama `uv run audit` por baixo dos panos. O subcomando `run` abre um subshell com o virtualenv ativo para que os demais comandos funcionem sem prefixo.

```
actions_audit/
├── models.py    # Tipos compartilhados: Finding, Severity, TrustLevel, WorkflowFile
├── loader/      # Descoberta e carregamento de arquivos de workflow
├── parser/      # YAML → objetos tipados (Workflow, Job, ActionStep, RunStep)
├── ir/          # Representação intermediária (WorkflowIR, JobNode, StepNode, TriggerNode)
├── trust/       # Anotação de níveis de confiança (annotate_trust)
├── rules/
│   ├── triggers.py     # AA001 — PullRequestTargetMisuse
│   ├── permissions.py  # AA002 — ExcessivePermissions
│   ├── actions.py      # AA003 — UnpinnedAction
│   └── shell.py        # AA004 — CurlPipeBash, AA005 — UnsafeInterpolation
├── analysis/    # Orquestração do pipeline completo
├── scoring/     # Agregação de findings e severidade (score_findings → ScoringResult)
├── reporting/   # CLIReporter, JSONReporter, SARIFReporter
└── cli/         # Ponto de entrada Typer: `audit scan` e `audit explain`
```

## API dos Módulos

Contratos definidos pelos testes — a implementação deve respeitar estas assinaturas:

```python
# Loader
load_workflows(repo_path: Path) -> list[WorkflowFile]

# Parser
parse_workflow(content: str) -> Workflow

# IR
build_ir(workflow: Workflow, source_file: str = "") -> WorkflowIR

# Trust
annotate_trust(ir: WorkflowIR) -> WorkflowIR

# Regras
rule.evaluate(ir: WorkflowIR) -> list[Finding]

# Scoring
score_findings(findings: list[Finding], source_file: str = "") -> ScoringResult

# Reporting
reporter.render(result: ScoringResult) -> str
```

## Testes (TDD)

O projeto segue TDD estrito — **todos os testes foram escritos antes de qualquer implementação**. Os testes definem o contrato de cada módulo.

```
tests/
├── conftest.py               # Fixtures pytest + 30+ constantes de YAML (vulnerável/seguro)
├── test_loader.py            # 11 testes — descoberta de arquivos
├── test_parser.py            # 20 testes — parsing YAML
├── test_ir.py                # 19 testes — construção do IR
├── test_trust.py             # 15 testes — anotação de confiança
├── test_scoring.py           # 14 testes — agregação e deduplicação
├── test_reporting.py         # 17 testes — saídas CLI, JSON e SARIF
├── test_cli.py               # 19 testes — comandos scan e explain
└── rules/
    ├── test_pull_request_target_misuse.py   # 13 testes — AA001
    ├── test_excessive_permissions.py        # 12 testes — AA002
    ├── test_unpinned_action.py              # 14 testes — AA003
    ├── test_curl_pipe_bash.py               # 14 testes — AA004
    └── test_unsafe_interpolation.py         # 15 testes — AA005
```

Cada arquivo de regra contém três classes de teste:
- `TestDeteccaoDeVulnerabilidade` — workflows vulneráveis devem gerar findings
- `TestAusenciaDeVulnerabilidade` — workflows seguros **não** devem gerar falsos positivos
- `TestQualidadeDoFinding` — valida `rule_id`, `severity`, `message` e `file_path`

Os workflows de fixture ficam em `tests/conftest.py` como constantes de string nomeadas (ex: `WORKFLOW_PRT_VULNERAVEL`, `WORKFLOW_CURL_PIPE_BASH`, `WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV`).

## Particularidades de Implementação

**YAML e `${{ expression }}`:** O parser (`YAML(typ="safe")`) falha quando uma expressão `${{ ... }}` com `: ` aparece em scalar simples (ex: `echo "PR title: ${{ github.event.pull_request.title }}"`). A solução é usar block scalars (`run: |`) nos fixtures e no código de produção. Os fixtures em `conftest.py` já aplicam isso.

**Normalização de `permissions: write-all`** (DT-001): A string `"write-all"` é normalizada para `{"all": "write"}` no parser. A regra AA002 verifica `permissions.get("all") == "write"`.

**Extensões `.yml` e `.yaml`** (DT-002): O loader suporta ambas, centralizado em `_WORKFLOW_EXTENSIONS = frozenset({".yml", ".yaml"})`.

**Chave de deduplicação no Scoring** (DT-003): A chave é `(rule_id, file_path, message)`. Isso preserva findings distintos da mesma regra no mesmo arquivo (ex: AA003 disparando para cada action não fixada). Apenas entradas com mensagem idêntica são colapsadas, mantendo a de maior severidade.

**Status de implementação por camada:**
- Camada 1 ✅ — `models`, `loader`, `parser`
- Camada 2 ✅ — `ir`, `trust`
- Camada 3 ✅ — `rules` (AA001–AA005)
- Camada 4 ✅ — `scoring`, `reporting`
- Camada 5 ✅ — `analysis`, `cli`

## Referência de Documentação

- `docs/funcionalidades/FUNCIONALIDADES.md` — mapeamento completo de todas as funcionalidades com tabela MVP vs. fase futura
- `docs/decisoes_tecnicas.md` — decisões técnicas que divergem da spec original (DT-001 a DT-004)
- `docs/handover/GUIA_DE_USO.md` — guia de uso em linguagem simples para não-técnicos
- `docs/git_hub_actions_auditor_backend_architecture.md` — arquitetura detalhada do pipeline
- `docs/Git Hub Actions Auditor - Backend Ferramentas.md` — justificativa de cada ferramenta da stack
- `docs/projeto.txt` — especificação do domínio, problema e stakeholders (em português)
