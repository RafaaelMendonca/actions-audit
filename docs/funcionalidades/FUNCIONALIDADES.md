# Funcionalidades do ActionAudit

Mapeamento completo de todas as funcionalidades descritas nos documentos de especificação e arquitetura do projeto.

---

## 1. Interface de Linha de Comando (CLI)

### 1.1 `audit scan <repo-path>`
Analisa todos os workflows de um repositório local e retorna um relatório de riscos.

- Recebe o caminho de um repositório já clonado
- Executa o pipeline completo de análise
- Exibe resultado legível por humanos no terminal

### 1.2 `audit explain <finding-id>`
Explica em detalhe um achado específico retornado pela análise.

- Descreve o motivo técnico da detecção
- Sugere ajustes de configuração para mitigação
- Serve como ferramenta educacional para desenvolvedores sem background em segurança

---

## 2. Loader — Ingestão de Workflows

Responsável por localizar e carregar os arquivos de workflow sem realizar qualquer análise.

- Encontra todos os arquivos em `.github/workflows/*.yml` e `.github/workflows/*.yaml`
- Suporta repositórios com múltiplos workflows simultaneamente
- Normaliza caminhos de arquivo entre sistemas operacionais
- Prepara o conteúdo YAML bruto para processamento downstream
- **Não realiza** nenhuma lógica de segurança ou interpretação estrutural

---

## 3. Parser — Conversão YAML para Objetos Tipados

Transforma os arquivos YAML brutos em estruturas Python tipadas e previsíveis.

- Converte YAML em objetos internos: `Workflow`, `Job`, `Step` (`ActionStep` e `RunStep`)
- Remove ambiguidade sintática do YAML
- Normaliza campos opcionais ausentes
- **Tolerante a erros**: não falha em workflows parcialmente inválidos, continua análise mesmo com partes malformadas
- **Não realiza** avaliação de risco nem inferência de confiança

---

## 4. Intermediate Representation (IR) — Modelo Executável

Constrói uma representação interna do workflow como programa executável, não como texto.

O IR modela as seguintes informações:

- **Triggers**: eventos que iniciam a execução do workflow
- **Jobs**: unidades de trabalho com suas dependências entre si
- **Permissions**: permissões declaradas disponíveis em cada job
- **Environment**: variáveis de ambiente acessíveis durante execução
- **Steps**: passos individuais, separados entre `ActionStep` (uso de actions externas) e `RunStep` (comandos shell)
- **Fontes de input**: origens dos dados que entram no workflow

O IR permite responder perguntas semânticas como:
- Código não confiável pode executar neste contexto?
- Quais privilégios estão acessíveis em determinado step?
- Inputs externos influenciam a execução de comandos privilegiados?

---

## 5. Trust Model — Anotação de Confiança

Anota cada nó do IR com um nível de confiança baseado na origem dos dados, antes da execução das regras.

| Origem | Nível de Confiança |
|---|---|
| `workflow_dispatch` | `trusted` |
| push interno | `trusted` |
| `pull_request` | `semi-trusted` |
| `pull_request_target` | `risky` |
| Título/corpo de PR, conteúdo de issues | `untrusted` |
| Inputs controlados por usuário externo | `untrusted` |

O sistema analisa **fluxos de confiança**, não apenas estrutura estática. Isso permite detectar quando dados de baixa confiança fluem para contextos de execução privilegiada.

---

## 6. Rules Engine — Motor de Regras de Segurança

Executa verificações de segurança independentes sobre o IR anotado. Cada vulnerabilidade é implementada como uma regra isolada que produz uma lista de `Finding`.

### 6.1 Regras previstas

#### `PullRequestTargetMisuse`
Detecta uso incorreto do trigger `pull_request_target`, que executa com acesso ao token privilegiado do repositório base mesmo quando acionado por código de forks externos.

#### `ExcessivePermissions`
Identifica workflows ou jobs com permissões mais amplas do que o necessário (ex: `permissions: write-all` quando apenas leitura é necessária).

#### `UnpinnedAction`
Detecta uso de actions externas referenciadas por tag mutável (ex: `uses: actions/checkout@v4`) em vez de commit SHA imutável. Tags podem ser movidas por mantenedores maliciosos ou comprometidos.

#### `CurlPipeBash`
Identifica padrões de execução de scripts baixados diretamente da internet via `curl | bash` ou equivalentes, sem verificação de integridade.

#### `UnsafeInterpolation`
Detecta interpolação insegura de variáveis não confiáveis em comandos shell. Exemplo: uso de `${{ github.event.pull_request.title }}` diretamente em um `run:`, permitindo injeção de comandos.

### 6.2 Princípios do motor de regras

- Regras são completamente independentes entre si
- Execução é determinística: mesma entrada sempre produz mesma saída
- Extensibilidade por adição: novos detectores são criados como novas classes, sem modificar o núcleo
- Interface padrão: `id`, `severity`, `evaluate(ir) -> list[Finding]`

---

## 7. Data Flow / Taint Analysis (Fase Futura)

Análise de fluxo de dados para detectar caminhos onde dados não confiáveis alcançam execução privilegiada.

```
input não confiável (ex: título do PR)
        ↓
   execução shell
        ↓
   acesso a token privilegiado
```

- Reduz falsos positivos ao considerar contexto completo do fluxo
- Permite análise mais profunda do que verificação por estrutura
- **Status:** planejado para fase posterior ao MVP

---

## 8. Risk Scoring — Pontuação de Risco

Agrega e contextualiza os achados produzidos pelas regras.

- **Deduplicação**: elimina achados redundantes do mesmo problema detectado por múltiplas regras
- **Cálculo de severidade final**: considera contexto e combinação de fatores para determinar severidade real
- **Score global do repositório**: produz uma pontuação consolidada de risco para o repositório como um todo
- Separação explícita de responsabilidades: regras *detectam*, scoring *avalia impacto*

---

## 9. Reporting — Geração de Relatórios

Converte os achados pontuados em formatos consumíveis. Não contém nenhuma lógica de análise.

### 9.1 Saída CLI (human-readable)
Relatório legível no terminal, adequado para uso local e revisão manual por engenheiros.

### 9.2 Saída JSON
Relatório estruturado em JSON, adequado para integração com outras ferramentas, dashboards e automações.

### 9.3 Saída SARIF (Fase Futura)
Formato padronizado para integração com o GitHub Security (aba Security do repositório), permitindo que achados apareçam como alertas nativos no GitHub.

---

## 10. Persistência de Execuções (Fase Futura)

Armazenamento local do histórico de análises e resultados.

- **SQLite** na fase inicial: zero infraestrutura, ideal para uso local e CLI
- **Postgres** em fase posterior: compartilhamento de base de auditoria entre times
- **SQLAlchemy** como camada de abstração: permite migração entre bancos sem refatoração ampla
- **Alembic** para migrações de schema: evolução controlada da estrutura de dados

---

## 11. Exposição como Serviço HTTP (Fase Futura)

Exposição do motor de análise via API REST.

- **FastAPI** como framework HTTP com documentação OpenAPI automática
- **Uvicorn** como servidor ASGI
- **httpx** para integração com a GitHub API
- Permite que o auditor seja consumido como serviço por outras ferramentas ou integrações

---

## 12. Integração com GitHub API (Fase Futura)

Consumo direto da API do GitHub para análise de repositórios remotos.

- Autenticação e busca de workflows sem necessidade de clone local
- Integração assíncrona via `httpx`
- Habilita uso como GitHub App ou webhook

---

## 13. Integração com CI/CD

O auditor é projetado para ser executável dentro de qualquer pipeline CI.

- Executável como passo de workflow do próprio GitHub Actions
- Retorna código de saída não-zero em caso de riscos críticos (permite falhar o pipeline)
- Relatório reproduzível: mesma análise em qualquer ambiente

---

## 14. Automação de Qualidade de Desenvolvimento

Hooks automáticos de pre-commit para manter integridade do código da ferramenta.

- Execução automática de lint (`ruff`) antes de commits
- Verificação de tipos (`mypy`) antes de commits
- Execução de testes básicos antes de commits
- Previne regressões nas regras de segurança durante desenvolvimento

---

## Resumo por Fase

| Funcionalidade | MVP | Fase Futura |
|---|:---:|:---:|
| CLI `audit scan` | X | |
| CLI `audit explain` | X | |
| Loader de workflows | X | |
| Parser YAML | X | |
| Intermediate Representation | X | |
| Trust Model | X | |
| Regras: PullRequestTargetMisuse | X | |
| Regras: ExcessivePermissions | X | |
| Regras: UnpinnedAction | X | |
| Regras: CurlPipeBash | X | |
| Regras: UnsafeInterpolation | X | |
| Saída CLI | X | |
| Saída JSON | X | |
| Risk Scoring | X | |
| Taint Analysis / Data Flow | | X |
| Saída SARIF | | X |
| Persistência SQLite | | X |
| Migração para Postgres | | X |
| API HTTP (FastAPI) | | X |
| Integração GitHub API | | X |
