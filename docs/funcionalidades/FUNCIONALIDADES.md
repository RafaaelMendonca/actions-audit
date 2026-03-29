# Funcionalidades do ActionAudit

Mapeamento completo de todas as funcionalidades descritas nos documentos de especificação e arquitetura do projeto.

---

## 1. Interface de Linha de Comando (CLI)

### 1.1 `audit scan <repo-path>`
- [x] Analisa todos os workflows de um repositório local e retorna um relatório de riscos.
- [x] Recebe o caminho de um repositório já clonado
- [x] Executa o pipeline completo de análise
- [x] Exibe resultado legível por humanos no terminal

### 1.2 `audit explain <finding-id>`
- [x] Explica em detalhe um achado específico retornado pela análise.
- [x] Descreve o motivo técnico da detecção
- [x] Sugere ajustes de configuração para mitigação
- [x] Serve como ferramenta educacional para desenvolvedores sem background em segurança

---

## 2. Loader — Ingestão de Workflows

- [x] Encontra todos os arquivos em `.github/workflows/*.yml` e `.github/workflows/*.yaml`
- [x] Suporta repositórios com múltiplos workflows simultaneamente
- [x] Normaliza caminhos de arquivo entre sistemas operacionais
- [x] Prepara o conteúdo YAML bruto para processamento downstream
- [x] **Não realiza** nenhuma lógica de segurança ou interpretação estrutural

---

## 3. Parser — Conversão YAML para Objetos Tipados

- [x] Converte YAML em objetos internos: `Workflow`, `Job`, `Step` (`ActionStep` e `RunStep`)
- [x] Remove ambiguidade sintática do YAML
- [x] Normaliza campos opcionais ausentes
- [x] **Tolerante a erros**: não falha em workflows parcialmente inválidos, continua análise mesmo com partes malformadas
- [x] **Não realiza** avaliação de risco nem inferência de confiança

---

## 4. Intermediate Representation (IR) — Modelo Executável

O IR modela as seguintes informações:

- [x] **Triggers**: eventos que iniciam a execução do workflow
- [x] **Jobs**: unidades de trabalho com suas dependências entre si
- [x] **Permissions**: permissões declaradas disponíveis em cada job
- [x] **Environment**: variáveis de ambiente acessíveis durante execução
- [x] **Steps**: passos individuais, separados entre `ActionStep` (uso de actions externas) e `RunStep` (comandos shell)
- [x] **Fontes de input**: origens dos dados que entram no workflow

---

## 5. Trust Model — Anotação de Confiança

| Origem | Nível de Confiança |
|---|---|
| `workflow_dispatch` | `trusted` |
| push interno | `trusted` |
| `pull_request` | `semi-trusted` |
| `pull_request_target` | `risky` |
| Título/corpo de PR, conteúdo de issues | `untrusted` |
| Inputs controlados por usuário externo | `untrusted` |

- [x] Anota triggers com base no tipo de evento
- [x] Calcula o nível mínimo de confiança do workflow entre múltiplos triggers
- [x] Anota steps com `UNTRUSTED` se contêm expressões controladas por usuários externos
- [x] Steps sem expressões não confiáveis herdam o nível mínimo do workflow

---

## 6. Rules Engine — Motor de Regras de Segurança

### 6.1 Regras

#### `PullRequestTargetMisuse` (AA001)
- [x] Detecta `pull_request_target` combinado com checkout de código do fork via `ref:` não confiável

#### `ExcessivePermissions` (AA002)
- [x] Detecta `permissions: write-all` no nível do workflow
- [x] Detecta múltiplos escopos com `write` no nível do workflow
- [x] Detecta permissões excessivas no nível de job

#### `UnpinnedAction` (AA003)
- [x] Detecta actions referenciadas por tag mutável (ex: `@v4`)
- [x] Detecta actions referenciadas por nome de branch (ex: `@main`)
- [x] Detecta actions sem nenhuma referência de versão
- [x] Aceita apenas SHA completo de 40 caracteres hexadecimais como fixado
- [x] Ignora actions locais (`./.github/actions/...`)

#### `CurlPipeBash` (AA004)
- [x] Detecta `curl <url> | bash/sh/python`
- [x] Detecta `wget <url> | bash/sh/python`
- [x] Detecta o padrão em scripts multiline
- [x] Não flagga `curl` que apenas baixa arquivo sem executar

#### `UnsafeInterpolation` (AA005)
- [x] Detecta interpolação direta de título/corpo de PR em `run:`
- [x] Detecta interpolação de conteúdo de issues em `run:`
- [x] Detecta `github.head_ref` diretamente em `run:`
- [x] Não flagga interpolação sanitizada via `env:`
- [x] Não flagga contextos confiáveis como `github.sha`

### 6.2 Princípios do motor de regras

- [x] Regras são completamente independentes entre si
- [x] Execução é determinística: mesma entrada sempre produz mesma saída
- [x] Extensibilidade por adição: novos detectores são criadas como novas classes, sem modificar o núcleo
- [x] Interface padrão: `id`, `severity`, `evaluate(ir) -> list[Finding]`

---

## 7. Data Flow / Taint Analysis (Fase Futura)

- [ ] Análise de fluxo de dados para detectar caminhos onde dados não confiáveis alcançam execução privilegiada
- [ ] Reduz falsos positivos ao considerar contexto completo do fluxo
- [ ] Permite análise mais profunda do que verificação por estrutura

---

## 8. Risk Scoring — Pontuação de Risco

- [x] **Deduplicação**: elimina achados redundantes do mesmo problema detectado por múltiplas regras
- [x] **Cálculo de severidade final**: considera contexto e combinação de fatores para determinar severidade real
- [x] **Score global do repositório**: produz uma pontuação consolidada de risco para o repositório como um todo

---

## 9. Reporting — Geração de Relatórios

### 9.1 Saída CLI (human-readable)
- [x] Relatório legível no terminal, adequado para uso local e revisão manual por engenheiros.

### 9.2 Saída JSON
- [x] Relatório estruturado em JSON, adequado para integração com outras ferramentas, dashboards e automações.

### 9.3 Saída SARIF (Fase Futura)
- [ ] Formato padronizado para integração com o GitHub Security (aba Security do repositório)

---

## 10. Persistência de Execuções (Fase Futura)

- [ ] **SQLite** na fase inicial: zero infraestrutura, ideal para uso local e CLI
- [ ] **Postgres** em fase posterior: compartilhamento de base de auditoria entre times
- [ ] **SQLAlchemy** como camada de abstração: permite migração entre bancos sem refatoração ampla
- [ ] **Alembic** para migrações de schema: evolução controlada da estrutura de dados

---

## 11. Exposição como Serviço HTTP (Fase Futura)

- [ ] **FastAPI** como framework HTTP com documentação OpenAPI automática
- [ ] **Uvicorn** como servidor ASGI
- [ ] **httpx** para integração com a GitHub API
- [ ] Permite que o auditor seja consumido como serviço por outras ferramentas ou integrações

---

## 12. Integração com GitHub API (Fase Futura)

- [ ] Autenticação e busca de workflows sem necessidade de clone local
- [ ] Integração assíncrona via `httpx`
- [ ] Habilita uso como GitHub App ou webhook

---

## 13. Integração com CI/CD

- [ ] Executável como passo de workflow do próprio GitHub Actions
- [ ] Retorna código de saída não-zero em caso de riscos críticos (permite falhar o pipeline)
- [ ] Relatório reproduzível: mesma análise em qualquer ambiente

---

## 14. Automação de Qualidade de Desenvolvimento

- [ ] Execução automática de lint (`ruff`) antes de commits
- [ ] Verificação de tipos (`mypy`) antes de commits
- [ ] Execução de testes básicos antes de commits

---

## Resumo por Fase

| Funcionalidade | MVP | Fase Futura | Status |
|---|:---:|:---:|:---:|
| CLI `audit scan` | X | | ✅ |
| CLI `audit explain` | X | | ✅ |
| Loader de workflows | X | | ✅ |
| Parser YAML | X | | ✅ |
| Intermediate Representation | X | | ✅ |
| Trust Model | X | | ✅ |
| Regras: PullRequestTargetMisuse | X | | ✅ |
| Regras: ExcessivePermissions | X | | ✅ |
| Regras: UnpinnedAction | X | | ✅ |
| Regras: CurlPipeBash | X | | ✅ |
| Regras: UnsafeInterpolation | X | | ✅ |
| Saída CLI | X | | ✅ |
| Saída JSON | X | | ✅ |
| Risk Scoring | X | | ✅ |
| Taint Analysis / Data Flow | | X | 🔲 |
| Saída SARIF | | X | 🔲 |
| Persistência SQLite | | X | 🔲 |
| Migração para Postgres | | X | 🔲 |
| API HTTP (FastAPI) | | X | 🔲 |
| Integração GitHub API | | X | 🔲 |
