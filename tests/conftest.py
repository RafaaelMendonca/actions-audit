"""
Fixtures e constantes de workflows YAML compartilhadas entre todos os testes.
"""
import pytest

# ===========================================================================
# Workflows limpos / base
# ===========================================================================

WORKFLOW_MINIMAL = """\
name: Minimal Workflow
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_LIMPO = """\
name: Clean Workflow
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: "false"
      - run: echo "tudo certo"
"""

WORKFLOW_MULTIPLOS_JOBS = """\
name: Multi-Job Workflow
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: make build
  test:
    runs-on: ubuntu-latest
    needs: [build]
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: make test
  deploy:
    runs-on: ubuntu-latest
    needs: [test]
    steps:
      - run: make deploy
"""

WORKFLOW_PARCIALMENTE_INVALIDO = """\
name: Parcialmente Inválido
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "passo válido"
      - run: echo "outro passo válido"
"""

WORKFLOW_WORKFLOW_DISPATCH = """\
name: Manual Workflow
on:
  workflow_dispatch:
    inputs:
      ambiente:
        description: Ambiente alvo
        required: true
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Deploying to ${{ inputs.ambiente }}"
"""

WORKFLOW_SCHEDULE = """\
name: Scheduled Workflow
on:
  schedule:
    - cron: '0 2 * * 1'
jobs:
  cleanup:
    runs-on: ubuntu-latest
    steps:
      - run: echo "limpeza agendada"
"""

# ===========================================================================
# Pull Request Target Misuse
# ===========================================================================

WORKFLOW_PRT_VULNERAVEL = """\
name: Vulnerable PRT - checkout do fork
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make build
"""

WORKFLOW_PRT_VULNERAVEL_HEAD_REF = """\
name: Vulnerable PRT - GITHUB_HEAD_REF
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
      - run: npm ci && npm run build
"""

WORKFLOW_PRT_SEGURO = """\
name: Secure PRT - sem checkout de código do fork
on:
  pull_request_target:
    types: [opened]
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@abc123def456abc123def456abc123def456abc1
        with:
          script: |
            github.rest.issues.addLabels({
              issue_number: context.issue.number,
              labels: ['needs-review']
            })
"""

WORKFLOW_PR_COMUM_SEGURO = """\
name: Pull Request normal (seguro)
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: make test
"""

# ===========================================================================
# Permissões Excessivas
# ===========================================================================

WORKFLOW_PERMISSOES_WRITE_ALL = """\
name: Permissões - write-all
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_PERMISSOES_MULTIPLAS_WRITE = """\
name: Permissões - múltiplos escopos write
on: push
permissions:
  contents: write
  packages: write
  deployments: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_PERMISSOES_JOB_EXCESSIVAS = """\
name: Permissões excessivas no job
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      id-token: write
      packages: write
    steps:
      - run: echo "deploying"
"""

WORKFLOW_PERMISSOES_MINIMAL = """\
name: Permissões mínimas
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_SEM_PERMISSOES = """\
name: Sem permissões explícitas
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_PERMISSOES_READ_ESPECIFICAS = """\
name: Permissões read em escopos específicos
on: push
permissions:
  contents: read
  pull-requests: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

# ===========================================================================
# Ações Não Fixadas
# ===========================================================================

WORKFLOW_ACTION_NAO_FIXADA_TAG = """\
name: Ação não fixada - tag de versão
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "hello"
"""

WORKFLOW_ACTION_NAO_FIXADA_BRANCH = """\
name: Ação não fixada - branch
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@main
      - run: python --version
"""

WORKFLOW_MULTIPLAS_ACTIONS_NAO_FIXADAS = """\
name: Múltiplas ações não fixadas
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@main
      - uses: actions/upload-artifact@v3
      - run: echo "done"
"""

WORKFLOW_ACTION_FIXADA_SHA = """\
name: Ação fixada por SHA completo
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo "hello"
"""

WORKFLOW_ACTION_LOCAL = """\
name: Ação local (sem necessidade de fixação)
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/minha-acao-local
      - run: echo "hello"
"""

WORKFLOW_MULTIPLAS_ACTIONS_FIXADAS = """\
name: Múltiplas ações fixadas por SHA
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
      - run: python --version
"""

# ===========================================================================
# Curl Pipe Bash
# ===========================================================================

WORKFLOW_CURL_PIPE_BASH = """\
name: curl | bash
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: curl https://install.example.com/script.sh | bash
"""

WORKFLOW_CURL_PIPE_SH = """\
name: curl | sh
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://get.example.com | sh
"""

WORKFLOW_WGET_PIPE_BASH = """\
name: wget | bash
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: wget -qO- https://install.example.com/install.sh | bash
"""

WORKFLOW_CURL_PIPE_PYTHON = """\
name: curl | python3
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: curl https://bootstrap.example.com | python3
"""

WORKFLOW_CURL_SALVA_E_EXECUTA = """\
name: curl seguro - salva, verifica e executa
on: push
jobs:
  install:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -o install.sh https://install.example.com/install.sh
          echo "abc123def456  install.sh" | sha256sum -c
          bash install.sh
"""

WORKFLOW_CURL_SEM_PIPE = """\
name: curl sem pipe (seguro)
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl -o dados.json https://api.example.com/data
"""

# ===========================================================================
# Interpolação Insegura
# ===========================================================================

WORKFLOW_INTERPOLACAO_TITULO_PR = """\
name: Interpolação insegura - título do PR
on:
  pull_request:
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "PR title: ${{ github.event.pull_request.title }}"
"""

WORKFLOW_INTERPOLACAO_CORPO_PR = """\
name: Interpolação insegura - corpo do PR
on:
  pull_request:
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.body }}" > body.txt
"""

WORKFLOW_INTERPOLACAO_CORPO_ISSUE = """\
name: Interpolação insegura - título da issue
on:
  issues:
    types: [opened]
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - run: |
          TITULO="${{ github.event.issue.title }}"
          echo "Issue: $TITULO"
"""

WORKFLOW_INTERPOLACAO_HEAD_REF = """\
name: Interpolação insegura - head_ref
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: git checkout ${{ github.head_ref }}
"""

WORKFLOW_INTERPOLACAO_SEGURA_COM_ENV = """\
name: Interpolação segura - via env
on:
  pull_request:
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Hello $PR_TITLE"
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
"""

WORKFLOW_INTERPOLACAO_SEGURA_CONTEXTO_CONFIAVEL = """\
name: Interpolação segura - contexto confiável
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "Commit: ${{ github.sha }}"
      - run: |
          echo "Ref: ${{ github.ref }}"
"""


# ===========================================================================
# Pytest Fixtures de Sistema de Arquivos
# ===========================================================================

@pytest.fixture
def repo_root(tmp_path):
    """Cria estrutura .github/workflows/ e retorna raiz do repositório."""
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    return tmp_path


@pytest.fixture
def repo_com_workflow_unico(repo_root):
    (repo_root / ".github" / "workflows" / "ci.yml").write_text(WORKFLOW_LIMPO)
    return repo_root


@pytest.fixture
def repo_com_multiplos_workflows(repo_root):
    wf = repo_root / ".github" / "workflows"
    (wf / "ci.yml").write_text(WORKFLOW_LIMPO)
    (wf / "deploy.yml").write_text(WORKFLOW_MINIMAL)
    (wf / "security.yml").write_text(WORKFLOW_CURL_PIPE_BASH)
    return repo_root


@pytest.fixture
def repo_sem_workflows(repo_root):
    """Repositório com pasta de workflows vazia."""
    return repo_root


@pytest.fixture
def repo_com_workflows_vulneraveis(repo_root):
    wf = repo_root / ".github" / "workflows"
    (wf / "prt.yml").write_text(WORKFLOW_PRT_VULNERAVEL)
    (wf / "permissoes.yml").write_text(WORKFLOW_PERMISSOES_WRITE_ALL)
    (wf / "curl.yml").write_text(WORKFLOW_CURL_PIPE_BASH)
    (wf / "interpolacao.yml").write_text(WORKFLOW_INTERPOLACAO_TITULO_PR)
    return repo_root


# ===========================================================================
# AA006 — Injeção via GITHUB_ENV / GITHUB_PATH
# ===========================================================================

WORKFLOW_GITHUB_ENV_INJECAO_TITULO_PR = """\
name: GITHUB_ENV injection via PR title
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "TITLE=${{ github.event.pull_request.title }}" >> $GITHUB_ENV
"""

WORKFLOW_GITHUB_ENV_INJECAO_HEAD_REF = """\
name: GITHUB_ENV injection via head_ref
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "BRANCH=${{ github.head_ref }}" >> $GITHUB_ENV
"""

WORKFLOW_GITHUB_PATH_INJECAO = """\
name: GITHUB_PATH injection via head_ref
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{ github.head_ref }}" >> $GITHUB_PATH
"""

WORKFLOW_GITHUB_ENV_INJECAO_ISSUE = """\
name: GITHUB_ENV injection via issue title
on:
  issues:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "ISSUE=${{ github.event.issue.title }}" >> $GITHUB_ENV
"""

WORKFLOW_GITHUB_ENV_VALOR_CONFIAVEL = """\
name: GITHUB_ENV com valor confiavel
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "SHA=${{ github.sha }}" >> $GITHUB_ENV
"""

WORKFLOW_GITHUB_ENV_VALOR_ESTATICO = """\
name: GITHUB_ENV com valor estatico
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "VERSION=1.0.0" >> $GITHUB_ENV
"""

# ===========================================================================
# AA007 — ACTIONS_ALLOW_UNSECURE_COMMANDS
# ===========================================================================

WORKFLOW_UNSECURE_COMMANDS_NO_JOB_ENV = """\
name: ACTIONS_ALLOW_UNSECURE_COMMANDS no env do job
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
    steps:
      - run: echo "hello"
"""

WORKFLOW_UNSECURE_COMMANDS_NO_STEP_ENV = """\
name: ACTIONS_ALLOW_UNSECURE_COMMANDS no env do step
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
"""

WORKFLOW_UNSECURE_COMMANDS_NO_WORKFLOW_ENV = """\
name: ACTIONS_ALLOW_UNSECURE_COMMANDS no env do workflow
on: push
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

WORKFLOW_UNSECURE_COMMANDS_FALSE = """\
name: ACTIONS_ALLOW_UNSECURE_COMMANDS false
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: "false"
    steps:
      - run: echo "hello"
"""

WORKFLOW_SEM_UNSECURE_COMMANDS = """\
name: Workflow sem ACTIONS_ALLOW_UNSECURE_COMMANDS
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "hello"
"""

# ===========================================================================
# AA010 — Secrets interpolados diretamente em run:
# ===========================================================================

WORKFLOW_SECRET_DIRETO_EM_RUN = """\
name: Secret direto em run
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://api.example.com
"""

WORKFLOW_SECRET_EM_ARGUMENTO_DE_COMANDO = """\
name: Secret em argumento de comando
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          ./deploy.sh --token=${{ secrets.DEPLOY_KEY }}
"""

WORKFLOW_SECRET_VIA_ENV_SEGURO = """\
name: Secret via env seguro
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com
        env:
          API_TOKEN: ${{ secrets.API_TOKEN }}
"""

WORKFLOW_SECRET_EM_WITH_DE_ACTION = """\
name: Secret em with de action
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
"""

# ===========================================================================
# AA013 — Exposição massiva de secrets via toJson ou context completo
# ===========================================================================

WORKFLOW_TOJSON_SECRETS_EM_ENV_JOB = """\
name: toJson secrets em env do job
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      ALL_SECRETS: ${{ toJson(secrets) }}
    steps:
      - run: echo "running"
"""

WORKFLOW_TOJSON_SECRETS_EM_ENV_STEP = """\
name: toJson secrets em env do step
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "running"
        env:
          DUMP: ${{ toJson(secrets) }}
"""

WORKFLOW_TOJSON_SECRETS_EM_ENV_WORKFLOW = """\
name: toJson secrets em env do workflow
on: push
env:
  ALL_SECRETS: ${{ toJson(secrets) }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "running"
"""

WORKFLOW_SECRET_ESPECIFICO_EM_ENV_SEGURO = """\
name: Secret especifico em env seguro
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo "running"
        env:
          API_KEY: ${{ secrets.API_KEY }}
"""

# ===========================================================================
# AA008 — actions/checkout sem persist-credentials: false
# ===========================================================================

WORKFLOW_CHECKOUT_SEM_PERSIST_CREDENTIALS = """\
name: Checkout sem persist-credentials
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
"""

WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_FALSE = """\
name: Checkout seguro com persist-credentials false
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: "false"
"""

WORKFLOW_CHECKOUT_COM_PERSIST_CREDENTIALS_TRUE = """\
name: Checkout com persist-credentials true explicito
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: "true"
"""

# ===========================================================================
# AA017 — Cache poisoning em workflows de release/push
# ===========================================================================

WORKFLOW_CACHE_EM_RELEASE_WORKFLOW = """\
name: Cache em workflow de release
on:
  release:
    types: [published]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@704facf57e6136b1bc63b828d79edcd491f0ee84
        with:
          path: ~/.npm
          key: node-modules
      - run: npm ci
      - run: npm publish
"""

WORKFLOW_CACHE_EM_PUSH_WORKFLOW = """\
name: Cache em workflow de push
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@704facf57e6136b1bc63b828d79edcd491f0ee84
        with:
          path: ~/.npm
          key: node-modules
      - run: npm ci
"""

WORKFLOW_CACHE_EM_PR_WORKFLOW = """\
name: Cache em workflow de PR
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@704facf57e6136b1bc63b828d79edcd491f0ee84
        with:
          path: ~/.npm
          key: node-modules
      - run: npm ci
"""

WORKFLOW_SEM_CACHE_EM_RELEASE = """\
name: Release sem cache
on:
  release:
    types: [published]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: npm ci
      - run: npm publish
"""
