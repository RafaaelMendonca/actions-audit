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
