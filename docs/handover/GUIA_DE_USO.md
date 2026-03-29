# ActionAudit — Guia de Uso

Este documento explica, em linguagem simples, o que é o ActionAudit, quando e por que usá-lo, como instalá-lo e como executar cada comando disponível.

---

## O que é o ActionAudit?

ActionAudit é uma ferramenta de linha de comando que analisa os arquivos de automação do GitHub (chamados de *workflows*) em busca de configurações perigosas que podem abrir brechas de segurança.

### Por que isso importa?

Quando um projeto usa o GitHub Actions para automatizar tarefas (como publicar uma nova versão, rodar testes ou fazer deploy), esses processos rodam com permissões elevadas e têm acesso a senhas e chaves secretas do projeto.

Uma configuração errada — às vezes de apenas uma linha — pode permitir que um atacante externo execute código malicioso dentro desse processo e roube segredos, injete código ou comprometa o sistema de deploy.

O ActionAudit detecta essas configurações erradas antes que causem dano.

---

## Quando usar?

| Situação | Usar? |
|---|:---:|
| Antes de aprovar um Pull Request que altere arquivos em `.github/workflows/` | ✅ |
| Ao integrar um repositório externo ao seu ambiente | ✅ |
| Em revisões periódicas de segurança de repositórios | ✅ |
| Como passo automático no seu próprio pipeline de CI/CD | ✅ |
| Para entender por que um workflow foi sinalizado como arriscado | ✅ |
| Para analisar vulnerabilidades em aplicações web ou banco de dados | ❌ |

---

## O que o ActionAudit detecta?

| Código | Nome | O que significa |
|---|---|---|
| **AA001** | PullRequestTargetMisuse | Um tipo de gatilho perigoso (`pull_request_target`) combinado com execução de código de forks externos — permite que contribuidores desconhecidos executem código com acesso total aos segredos do repositório. |
| **AA002** | ExcessivePermissions | O workflow tem mais permissões do que precisa — se comprometido, o atacante herda todas essas permissões. |
| **AA003** | UnpinnedAction | O workflow usa ferramentas externas referenciadas por apelido (ex: `@v4`) em vez de por versão exata — a ferramenta pode ser atualizada silenciosamente para uma versão maliciosa. |
| **AA004** | CurlPipeBash | O workflow baixa e executa um script da internet em uma única linha — sem verificar se o conteúdo é confiável. |
| **AA005** | UnsafeInterpolation | O workflow insere dados controlados por usuários externos (como o título de um Pull Request) diretamente em comandos shell — permite injeção de comandos. |

---

## Pré-requisitos

Antes de instalar, verifique se você tem:

- **Python 3.11 ou superior** instalado
  ```
  python3 --version
  ```
- **Git** instalado (para clonar o repositório)
  ```
  git --version
  ```
- **uv** instalado (gerenciador de pacotes Python moderno)
  ```
  uv --version
  ```
  Caso não tenha o `uv`, instale com:
  ```
  curl -LsSf https://astral.sh/uv/install.sh | sh
  ```

---

## Instalação

### 1. Baixe o ActionAudit

```bash
git clone <url-do-repositorio>
cd ActionAudit
```

### 2. Instale as dependências

```bash
uv sync
```

Isso instala automaticamente tudo que o ActionAudit precisa para funcionar.

### 3. Verifique a instalação

```bash
uv run audit --help
```

Se aparecer uma lista de comandos, a instalação foi bem-sucedida.

---

## Comandos disponíveis

### `audit scan` — Analisar um repositório

Este é o comando principal. Ele analisa todos os workflows de um repositório e exibe um relatório com os problemas encontrados.

**Uso:**
```bash
uv run audit scan <caminho-do-repositório>
```

**Exemplos:**

Analisar um repositório clonado na pasta atual:
```bash
uv run audit scan ./meu-projeto
```

Analisar um repositório em outro local:
```bash
uv run audit scan /home/usuario/projetos/meu-projeto
```

**O que aparece na saída:**

Se houver problemas:
```
[CRITICAL] AA001 — .github/workflows/deploy.yml:12
  pull_request_target com checkout de código do fork detectado
[HIGH] AA003 — .github/workflows/ci.yml:8
  Action 'actions/checkout@v4' referenciada por tag mutável
```

Se não houver problemas:
```
✓ Nenhum problema encontrado (0 findings)
```

**Códigos de saída** (úteis para integração em pipelines):

| Código | Significado |
|---|---|
| `0` | Nenhum problema grave encontrado |
| `1` | Encontrado pelo menos um problema HIGH ou CRITICAL |
| `2` | O caminho informado não existe |

---

### `audit explain` — Entender um problema específico

Quando o `audit scan` encontrar um problema, use este comando para entender o que significa e como corrigir.

**Uso:**
```bash
uv run audit explain <código-do-problema>
```

**Exemplos:**

```bash
uv run audit explain AA001
uv run audit explain AA003
uv run audit explain AA005
```

**Exemplo de saída para `audit explain AA003`:**
```
AA003 — UnpinnedAction

Actions referenciadas por tag mutável (ex: @v4) ou branch (ex: @main) podem ser
atualizadas por mantenedores maliciosos ou comprometidos a qualquer momento.
Isso constitui um vetor de ataque de supply chain.

Mitigação: fixe todas as actions externas pelo SHA completo de 40 caracteres
do commit (ex: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683).
```

---

## Fluxo de uso recomendado

```
1. Clone o repositório que você quer analisar
       git clone <url> ./projeto-alvo

2. Rode o scan
       uv run audit scan ./projeto-alvo

3. Para cada problema encontrado, entenda o que é
       uv run audit explain AA001

4. Corrija os workflows conforme a orientação de mitigação

5. Rode o scan novamente para confirmar que os problemas foram resolvidos
       uv run audit scan ./projeto-alvo
```

---

## Como interpretar os níveis de severidade

| Nível | Cor/Label | O que fazer |
|---|---|---|
| **CRITICAL** | `[CRITICAL]` | Corrija imediatamente — risco real de comprometimento do pipeline |
| **HIGH** | `[HIGH]` | Corrija antes de fazer merge ou deploy |
| **MEDIUM** | `[MEDIUM]` | Programe para correção na próxima janela de manutenção |
| **LOW** | `[LOW]` | Melhoria recomendada, baixo impacto imediato |
| **INFO** | `[INFO]` | Observação, sem risco direto |

Problemas com nível **HIGH** ou **CRITICAL** fazem o comando `audit scan` retornar código de saída `1`, o que interrompe pipelines de CI/CD automaticamente se configurado para isso.

---

## Integração em pipelines de CI/CD

Para usar o ActionAudit como portão automático de segurança no seu próprio pipeline, adicione um passo como este ao seu workflow:

```yaml
- name: Auditoria de segurança dos workflows
  run: |
    uv run audit scan .
```

Se algum problema HIGH ou CRITICAL for encontrado, o passo falhará e o pipeline será interrompido automaticamente.

---

## Limitações importantes

- O ActionAudit analisa **apenas arquivos `.github/workflows/*.yml` e `.github/workflows/*.yaml`**
- O caminho informado ao `audit scan` deve ser sempre o **root do repositório** (ex: `./meu-projeto`), nunca uma subpasta como `./meu-projeto/.github`. Passar uma subpasta resultará em "0 findings" sem erro, pois a ferramenta não encontrará os workflows.
- A análise é **offline e estática** — não executa os workflows, não acessa o GitHub, não verifica segredos reais
- Não detecta vulnerabilidades em código de aplicação (JavaScript, Python, etc.) — apenas configurações incorretas nos workflows do GitHub Actions
- O repositório a ser analisado deve estar **clonado localmente** antes da análise

---

## Dúvidas frequentes

**O ActionAudit acessa meu repositório no GitHub?**
Não. Ele funciona completamente offline, analisando apenas os arquivos locais no caminho que você informar.

**Preciso de permissões especiais para rodar?**
Não. Apenas acesso de leitura à pasta do repositório.

**O ActionAudit corrige os problemas automaticamente?**
Não. Ele apenas aponta os problemas e explica como corrigi-los. A correção precisa ser feita manualmente.

**E se meu workflow tiver um problema que o ActionAudit não detecta?**
O ActionAudit cobre os vetores de ataque mais comuns e conhecidos em GitHub Actions. Ele não é exaustivo — uma revisão manual de segurança ainda é recomendada para ambientes críticos.
