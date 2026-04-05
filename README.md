# ActionAudit

> **Nota:** Este projeto é um experimento prático usando o [Claude Code](https://claude.ai/code) — a CLI oficial da Anthropic — para explorar e conhecer as capacidades da ferramenta. Todo o código foi desenvolvido em sessões de pair programming com o Claude Code: desde a arquitetura inicial, implementação em TDD, expansão de regras de segurança até a geração desta documentação. O objetivo é avaliar o potencial do Claude Code em projetos de engenharia de software reais.

---

Ferramenta de análise estática determinística para segurança de CI/CD no GitHub Actions.

---

## O que é

ActionAudit analisa os arquivos de automação do GitHub (`.github/workflows/*.yml`) em busca de configurações perigosas que podem abrir brechas de segurança nos seus pipelines de CI/CD.

Pipelines de CI/CD executam com **permissões elevadas** e têm acesso a senhas, chaves de API e credenciais de deploy. Uma configuração errada — às vezes de apenas uma linha de YAML — pode permitir que um atacante externo execute código malicioso dentro desse processo e roube segredos, injete código ou comprometa o sistema de deploy.

**O ActionAudit detecta essas configurações erradas antes que causem dano.**

### O que NÃO é

- Um scanner de vulnerabilidades web ou de aplicação
- Uma ferramenta de CVE ou antivírus
- Um analisador baseado em IA ou heurística

A análise é **100% determinística e offline** — mesma entrada sempre produz mesma saída, sem dependência de rede ou de modelos externos.

---

## Riscos de segurança detectados

O ActionAudit detecta 19 classes de vulnerabilidade em configurações de GitHub Actions, cobrindo as principais categorias do [OWASP CICD Security Top 10](https://owasp.org/www-project-top-10-ci-cd-security-risks/):

### CRITICAL

| Código | Nome | Descrição |
|--------|------|-----------|
| **AA005** | `UnsafeInterpolation` | Dados controlados por usuários externos (ex: título de PR) interpolados diretamente em comandos shell — permite injeção de comandos |
| **AA006** | `GithubEnvInjection` | Dados não-confiáveis escritos em `$GITHUB_ENV` ou `$GITHUB_PATH` — injeta variáveis de ambiente em todos os steps subsequentes |
| **AA007** | `ActionsAllowUnsecureCommands` | `ACTIONS_ALLOW_UNSECURE_COMMANDS=true` reabilita comandos deprecados (CVE-2020-15228) — permite injeção via stdout |

### HIGH

| Código | Nome | Descrição |
|--------|------|-----------|
| **AA001** | `PullRequestTargetMisuse` | `pull_request_target` + checkout de código de fork — executa código externo com token privilegiado |
| **AA003** | `UnpinnedAction` | Actions referenciadas por tag mutável (ex: `@v4`) ou branch — vetor de ataque de supply chain |
| **AA004** | `CurlPipeBash` | Download e execução de scripts da internet em uma única linha sem verificação de integridade |
| **AA008** | `CheckoutPersistCredentials` | `actions/checkout` sem `persist-credentials: false` — token GITHUB_TOKEN fica armazenado em disco |
| **AA009** | `WorkflowRunArtifactPoisoning` | `workflow_run` + download de artifact + execução de script — artifact pode ser envenenado por fork |
| **AA010** | `SecretsInRun` | `${{ secrets.X }}` interpolado diretamente em `run:` — expõe o valor em logs e listas de processos |

### MEDIUM

| Código | Nome | Descrição |
|--------|------|-----------|
| **AA002** | `ExcessivePermissions` | Permissões `write` desnecessárias no workflow ou job — ampliam o impacto de um comprometimento |
| **AA011** | `HardcodedContainerCredentials` | Credenciais plaintext em `container:` ou `services:` — expostas no repositório e logs |
| **AA012** | `WorkflowRunMissingForkCheck` | `workflow_run` sem verificação de fork — executa código privilegiado em resposta a runs de forks |
| **AA013** | `SecretsBulkExposure` | `toJson(secrets)` em variável de ambiente — vaza todos os secrets de uma vez |
| **AA014** | `SecretsInherit` | `secrets: inherit` em workflow reutilizável — passa todos os secrets ao workflow chamado |
| **AA015** | `MissingPermissionsDeclaration` | Ausência de `permissions:` — herda silenciosamente permissões padrão da organização |
| **AA016** | `SelfHostedRunner` | Runner `self-hosted` — persistente e acessível a código de PRs de forks |

### LOW

| Código | Nome | Descrição |
|--------|------|-----------|
| **AA017** | `CachePoisoning` | `actions/cache` em workflow de `release`/`push` — cache pode ter sido envenenado por fork anterior |
| **AA018** | `UnsoundContainsFilter` | `contains()` para filtrar `github.ref` ou `github.actor` — bypassável via substring matching |
| **AA019** | `SpoofableActorCondition` | `github.actor` como gate de segurança — falsificável em `pull_request_target` e `workflow_run` |

---

## Instalação

### Pré-requisitos

- Python 3.11 ou superior
- `uv` (gerenciador de pacotes)
- Git

```bash
# Verificar versões
python3 --version
uv --version
git --version
```

Caso não tenha o `uv`:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Instalar o ActionAudit

```bash
# 1. Clonar o repositório
git clone https://github.com/RafaaelMendonca/actions-audit.git
cd actions-audit

# 2. Instalar dependências
uv sync

# 3. Tornar o executável disponível
chmod +x audit
```

Para usar `audit` sem o `./` em qualquer diretório, adicione ao seu PATH:

```bash
export PATH="$PATH:/caminho/para/actions-audit"
```

Adicione ao `~/.bashrc` ou `~/.zshrc` para tornar permanente:

```bash
echo 'export PATH="$PATH:/caminho/para/actions-audit"' >> ~/.bashrc
source ~/.bashrc
```

### 4. Verificar a instalação

```bash
audit --help
```

Se aparecer uma lista de comandos, a instalação foi bem-sucedida.

---

## Uso

### Ativar o ambiente

```bash
audit run
```

Abre uma sessão com o ambiente ativado. Dentro dela, todos os comandos funcionam diretamente:

```
ActionAudit ativado. Use: audit scan <caminho> | audit explain <código> | exit
```

### Analisar um repositório

```bash
audit scan <caminho-do-repositório>
```

O caminho deve ser sempre o **root do repositório** (onde fica a pasta `.github/`), nunca uma subpasta:

```bash
# Correto
audit scan ./meu-projeto

# Incorreto — não encontrará os workflows
audit scan ./meu-projeto/.github
```

**Exemplo de saída com problemas encontrados:**

```
[CRITICAL] AA001 — .github/workflows/deploy.yml:12
  pull_request_target com checkout de código do fork detectado

[HIGH] AA003 — .github/workflows/ci.yml:8
  Action 'actions/checkout@v4' referenciada por tag mutável

[HIGH] AA003 — .github/workflows/ci.yml:15
  Action 'actions/setup-node@v3' referenciada por tag mutável
```

**Saída sem problemas:**

```
✓ Nenhum problema encontrado (0 findings)
```

### Entender um problema específico

```bash
audit explain <código>
```

```bash
audit explain AA001
audit explain AA003
audit explain AA005
```

**Exemplo de saída:**

```
AA003 — UnpinnedAction

Actions referenciadas por tag mutável (ex: @v4) ou branch (ex: @main) podem ser
atualizadas por mantenedores maliciosos ou comprometidos a qualquer momento.
Isso constitui um vetor de ataque de supply chain.

Mitigação: fixe todas as actions externas pelo SHA completo de 40 caracteres
do commit (ex: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683).
```

### Formatos de saída

```bash
# Saída padrão (legível no terminal)
audit scan ./meu-projeto

# Saída em JSON (para integração com outras ferramentas)
audit scan ./meu-projeto --format json

# Saída em JSON para arquivo
audit scan ./meu-projeto --format json > resultado.json

# Saída em SARIF 2.1.0 (compatível com GitHub Code Scanning)
audit scan ./meu-projeto --format sarif > resultado.sarif
```

### Códigos de saída

| Código | Significado |
|--------|-------------|
| `0` | Nenhum problema HIGH ou CRITICAL encontrado |
| `1` | Pelo menos um problema HIGH ou CRITICAL encontrado |
| `2` | O caminho informado não existe |

---

## Integração em pipelines de CI/CD

Adicione o ActionAudit como portão automático de segurança no seu próprio workflow:

```yaml
- name: Auditoria de segurança dos workflows
  run: |
    audit scan .
```

Se algum problema HIGH ou CRITICAL for encontrado, o passo falhará e o pipeline será interrompido automaticamente (código de saída `1`).

### Como desativar o ActionAudit em um pipeline

Se você precisar ignorar temporariamente a auditoria em um passo específico, use uma condição no workflow:

```yaml
- name: Auditoria de segurança dos workflows
  if: ${{ vars.SKIP_SECURITY_AUDIT != 'true' }}
  run: |
    audit scan .
```

Para desativar completamente em um ambiente específico, defina a variável `SKIP_SECURITY_AUDIT=true` nas configurações do repositório ou ambiente no GitHub.

> **Atenção:** desativar o ActionAudit remove uma camada de proteção. Só faça isso conscientemente e de forma temporária.

---

## Fluxo de uso recomendado

```
1. Clone o repositório alvo
       git clone <url> ./projeto-alvo

2. Ative o ambiente
       audit run

3. Rode o scan
       audit scan ./projeto-alvo

4. Para cada problema encontrado, entenda o que é
       audit explain AA001

5. Corrija os workflows conforme a orientação de mitigação

6. Rode o scan novamente para confirmar a resolução
       audit scan ./projeto-alvo

7. Saia da sessão
       exit
```

---

## Quando usar

| Situação | Usar? |
|----------|:-----:|
| Antes de aprovar PR que altere arquivos em `.github/workflows/` | ✅ |
| Ao integrar um repositório externo ao seu ambiente | ✅ |
| Em revisões periódicas de segurança | ✅ |
| Como passo automático no pipeline de CI/CD | ✅ |
| Para entender por que um workflow foi sinalizado | ✅ |
| Para analisar vulnerabilidades em aplicações web ou banco de dados | ❌ |

---

## Níveis de severidade

| Nível | O que fazer |
|-------|-------------|
| **CRITICAL** | Corrija imediatamente — risco real de comprometimento do pipeline |
| **HIGH** | Corrija antes de fazer merge ou deploy |
| **MEDIUM** | Programe para a próxima janela de manutenção |
| **LOW** | Melhoria recomendada, baixo impacto imediato |
| **INFO** | Observação, sem risco direto |

Problemas **HIGH** ou **CRITICAL** fazem o `audit scan` retornar código de saída `1`.

---

## Limitações (fase atual)

- Analisa **apenas** arquivos `.github/workflows/*.yml` e `.github/workflows/*.yaml`
- O repositório deve estar **clonado localmente** — não acessa a API do GitHub
- A análise é **estática** — não executa os workflows nem verifica segredos reais
- Não detecta vulnerabilidades em código de aplicação (JavaScript, Python, etc.)
- Cobre 19 vetores de ataque (AA001–AA019) — uma revisão manual de segurança ainda é recomendada para ambientes críticos

---

## Roadmap

### Versão atual ✅

- CLI `audit run`, `audit scan` e `audit explain`
- Loader, Parser, Intermediate Representation (IR)
- Trust Model (anotação de níveis de confiança)
- Regras AA001–AA019 (19 detectores de vulnerabilidade)
- Saída CLI, JSON e **SARIF 2.1.0** (compatível com GitHub Code Scanning)
- Risk Scoring com deduplicação

### Próximas versões 🔲

| Funcionalidade | Descrição |
|----------------|-----------|
| Taint Analysis | Análise de fluxo de dados para rastrear caminhos onde dados não confiáveis alcançam execução privilegiada — reduz falsos positivos |
| `audit explain` para AA006–AA019 | Textos explicativos para as novas regras no comando explain |
| Persistência de execuções | Histórico de auditorias em SQLite, com migração para Postgres para uso em times |
| API HTTP | Exposição como serviço via FastAPI para integração com outras ferramentas |
| Integração GitHub API | Análise de repositórios sem necessidade de clone local |
| GitHub App / Webhook | Auditoria automática em Pull Requests via integração nativa |

---

## Desenvolvimento

```bash
# Instalar dependências
uv sync

# Rodar todos os testes
uv run pytest

# Rodar com cobertura
uv run pytest --cov=actions_audit

# Lint e formatação
uv run ruff check .
uv run ruff format .

# Verificação de tipos
uv run mypy actions_audit/
```

### Arquitetura do pipeline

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

Cada estágio tem responsabilidade única. Novas regras são adicionadas criando uma nova classe independente — nunca modificando o pipeline central.

---

## Dúvidas frequentes

**O ActionAudit acessa meu repositório no GitHub?**
Não. Funciona completamente offline, analisando apenas os arquivos locais no caminho informado.

**Preciso de permissões especiais para rodar?**
Não. Apenas acesso de leitura à pasta do repositório.

**O ActionAudit corrige os problemas automaticamente?**
Não. Ele aponta os problemas e explica como corrigi-los. A correção é manual.

**Por que passar o root do repositório e não a pasta `.github`?**
O ActionAudit monta o caminho `.github/workflows/` internamente a partir do root. Passar uma subpasta resultará em "0 findings" sem erro, pois a ferramenta não encontrará os workflows.

**E se meu workflow tiver um problema que o ActionAudit não detecta?**
O ActionAudit cobre 19 vetores de ataque baseados no OWASP CICD Top 10, zizmor e GitHub Security Lab. Para ambientes de alta criticidade, uma revisão manual de segurança ainda é recomendada.
