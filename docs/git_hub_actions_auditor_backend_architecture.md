# GitHub Actions Auditor — Backend Architecture

## 1. Visão Geral

O backend do projeto não é um serviço web tradicional. Ele é um **motor de análise estática especializado** cujo objetivo é analisar workflows do GitHub Actions e identificar riscos de segurança derivados de configurações inseguras.

O sistema funciona como um pipeline determinístico de análise:

```
Repository
   ↓
Workflow Loader
   ↓
Parser
   ↓
Intermediate Representation (IR)
   ↓
Trust Model Annotation
   ↓
Analysis Engine (Rules)
   ↓
Risk Scoring
   ↓
Reporters (CLI / JSON / SARIF)
```

Cada estágio possui responsabilidades isoladas para evitar acoplamento e permitir evolução incremental.

---

## 2. Loader (Ingestão do Repositório)

### Responsabilidade
Localizar e carregar workflows do repositório sem realizar qualquer análise semântica.

### Funções
- Encontrar arquivos em `.github/workflows/*.yml`
- Suportar múltiplos workflows
- Normalizar caminhos
- Preparar conteúdo YAML bruto

### Entradas
- caminho local do repositório
- diretório já clonado

### Saída
Lista de documentos YAML crus.

### Princípios
- Nenhuma lógica de segurança
- Nenhuma interpretação estrutural

---

## 3. Parser

### Objetivo
Transformar YAML em estruturas tipadas internas.

O parser remove ambiguidade sintática e converte configuração em objetos previsíveis.

### Exemplo

Entrada:

```yaml
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
```

Representação interna:

```python
Workflow(
  jobs=[
    Job(
      steps=[ActionStep(...)]
    )
  ]
)
```

### Requisitos
- tolerante a erros
- não falhar em workflows parcialmente inválidos
- normalização de campos opcionais

### O parser NÃO faz
- avaliação de risco
- inferência de confiança

---

## 4. Intermediate Representation (IR)

### Papel central da arquitetura
O IR representa o workflow como um **modelo executável**, não como configuração textual.

Sem um IR forte, o sistema degenera em regras baseadas em regex.

### Estrutura conceitual

```
Workflow
 ├── Trigger
 ├── Jobs
 │    ├── Permissions
 │    ├── Environment
 │    ├── Steps
 │    │    ├── ActionStep
 │    │    └── RunStep
 │    └── Dependencies
```

### Informações modeladas
- eventos que iniciam execução
- comandos executados
- actions externas
- permissões disponíveis
- fontes de input

### Objetivo funcional
Permitir responder perguntas como:
- código não confiável pode executar?
- quais privilégios estão acessíveis?
- inputs externos influenciam execução?

---

## 5. Trust Model Layer

### Motivação
Nem todo input possui o mesmo nível de confiança. A análise depende da origem dos dados.

### Classificação de confiança (exemplo)

| Origem | Nível |
|---|---|
| workflow_dispatch | trusted |
| push interno | trusted |
| pull_request | semi-trusted |
| pull_request_target | risky |
| PR title/body | untrusted |

### Função
Anotar nós do IR com metadados de confiança.

### Resultado
O restante do sistema analisa fluxos de confiança, não apenas estrutura.

---

## 6. Analysis Engine (Rule Engine)

### Papel
Executar verificações independentes sobre o IR.

Cada vulnerabilidade é implementada como uma regra isolada.

### Interface sugerida

```python
class Rule:
    id: str
    severity: Severity

    def evaluate(ir) -> list[Finding]:
        ...
```

### Exemplos de regras
- PullRequestTargetMisuse
- ExcessivePermissions
- UnpinnedAction
- CurlPipeBash
- UnsafeInterpolation

### Princípios
- regras independentes
- execução determinística
- extensibilidade por adição

---

## 7. Data Flow / Taint Analysis (Evolução)

### Objetivo
Detectar fluxos onde dados não confiáveis alcançam execução privilegiada.

Exemplo conceitual:

```
untrusted input
      ↓
 shell execution
      ↓
 privileged token access
```

### Benefício
Reduz falsos positivos e permite análise contextual profunda.

### Status
Fase futura; não necessária para MVP.

---

## 8. Risk Scoring Engine

### Responsabilidade
Agregação e contextualização dos achados.

### Funções
- deduplicação
- cálculo de severidade final
- score global do repositório

### Separação importante
Regras detectam problemas.
Scoring avalia impacto agregado.

---

## 9. Reporting Layer

### Função
Converter resultados em formatos consumíveis.

### Outputs
- CLI human-readable
- JSON
- SARIF (integração futura com GitHub Security)

### Regra arquitetural
Nenhuma lógica de análise aqui.

---

## 10. Organização de Módulos

```
actions_audit/
 ├── loader/
 ├── parser/
 ├── ir/
 ├── trust/
 ├── rules/
 │     ├── permissions.py
 │     ├── triggers.py
 │     └── shell.py
 ├── analysis/
 ├── scoring/
 ├── reporting/
 └── cli/
```

### Objetivo
Isolar responsabilidades e permitir crescimento sem refatorações estruturais.

---

## 11. Fluxo Completo de Execução

1. CLI recebe caminho do repositório
2. Loader encontra workflows
3. Parser cria objetos estruturados
4. IR é construído
5. Trust model anota níveis de confiança
6. Rule engine executa análises
7. Scoring agrega riscos
8. Reporter apresenta resultados

---

## 12. O que a Arquitetura É

- motor de análise estática
- ferramenta offline
- determinística
- extensível por regras
- focada em configuração de CI/CD

---

## 13. O que a Arquitetura NÃO É

- backend web tradicional
- serviço contínuo
- sistema de execução de workflows
- scanner de CVE
- substituto de auditoria humana
- sistema dependente de IA

---

## 14. Decisão Arquitetural Crítica

O sucesso do projeto depende de investir cedo em um **Intermediate Representation forte**.

Escrever regras diretamente sobre YAML leva a:
- alto acoplamento
- explosão de casos especiais
- impossibilidade de evolução para análise contextual

O IR transforma o problema em análise de programa, não parsing de configuração.

---

## 15. Estado Final Esperado do Projeto

Uma CLI executável localmente capaz de:

- analisar rapidamente workflows
- explicar riscos de forma clara
- produzir relatórios reproduzíveis
- ser integrada em qualquer pipeline CI
- crescer via novas regras sem alterar o núcleo

O produto final é um auditor especializado de segurança de CI/CD baseado em análise estrutural e modelos de confiança.

