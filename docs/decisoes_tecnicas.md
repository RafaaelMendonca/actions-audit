# Decisões Técnicas

Registro de decisões tomadas durante o desenvolvimento que alteram, estendem ou
divergem da especificação original. Cada entrada documenta o contexto, a decisão
e o impacto.

---

## DT-001 — Normalização de `permissions: write-all`

**Data:** 2026-03-29
**Módulo:** `actions_audit/parser`

### Contexto
No GitHub Actions, o campo `permissions` aceita tanto um dict de escopos
(`contents: read`) quanto uma string especial (`write-all`). A API interna do
projeto define `permissions` como `dict[str, str]` para uniformidade.

### Decisão
`permissions: write-all` é normalizado para `{"all": "write"}` e
`permissions: read-all` para `{"all": "read"}` no momento do parsing.

### Impacto
- A regra AA002 (ExcessivePermissions) verifica a presença da chave `"all"`
  com valor `"write"` para detectar `write-all`.
- Qualquer consumidor da API que receber permissões deve tratar `{"all": "write"}`
  como equivalente a `write-all`.

---

## DT-002 — Suporte a `.yml` e `.yaml` no Loader

**Data:** 2026-03-29
**Módulo:** `actions_audit/loader`
**Solicitado por:** revisão pós-camada-1

### Contexto
A especificação original em `FUNCIONALIDADES.md` (seção 2) mencionava apenas
`.yml`. O GitHub Actions aceita ambas as extensões (`.yml` e `.yaml`) como
arquivos de workflow válidos.

### Decisão
O loader passa a reconhecer as extensões `.yml` e `.yaml`. As extensões aceitas
ficam centralizadas na constante `_WORKFLOW_EXTENSIONS` do módulo, facilitando
futuras alterações.

### Impacto
- Repositórios que usam `.yaml` agora são analisados corretamente.
- `FUNCIONALIDADES.md` seção 2 deve ser atualizada para refletir ambas as
  extensões.
- Dois testes adicionados: `test_carrega_arquivo_com_extensao_yaml` e
  `test_carrega_yml_e_yaml_juntos`.

---

## DT-003 — Deduplicação por severidade máxima no Scoring

**Data:** 2026-03-29
**Módulo:** `actions_audit/scoring`

### Contexto
A deduplicação elimina findings com o mesmo `(rule_id, file_path)`. A implementação
inicial mantinha o primeiro finding encontrado, mas um teste exigia que, entre
duplicatas, prevalecesse o de maior severidade.

### Decisão
A deduplicação usa um dict `{(rule_id, file_path): Finding}` e substitui a entrada
se o finding corrente tiver severidade maior que o armazenado.

### Impacto
- Garante que o finding mais grave de uma mesma regra/arquivo sempre aparece no resultado.
- O score final reflete o pior caso, não o primeiro caso encontrado.

---

## DT-004 — Exit code baseado em severidade na CLI

**Data:** 2026-03-29
**Módulo:** `actions_audit/cli`

### Contexto
A spec definia que a CLI retorna código de saída não-zero em caso de "riscos críticos",
sem especificar o limiar exato. Diferentes thresholds afetam integração em pipelines CI.

### Decisão
Exit code `1` é retornado quando há pelo menos um finding com severidade `HIGH` ou
`CRITICAL`. Findings `MEDIUM`, `LOW` e `INFO` retornam exit code `0`.

### Impacto
- Pipelines CI que usam `audit scan` como gate bloqueiam em HIGH e CRITICAL.
- Findings de menor severidade são reportados na saída mas não falham o pipeline.
- O limiar pode ser tornando configurável via flag futura sem quebrar o contrato atual.
