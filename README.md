# yzzy-scan

```
__     __  ______  ______ __     __
\ \   / / |___  / |___  / \ \   / /
 \ \_/ /     / /     / /   \ \_/ /
  \   /     / /     / /     \   /
   | |     / /__   / /__     | |
   |_|    /_____| /_____|    |_|
```

![Dashboard do yzzy-scan (modo demo)](docs/yzzy-dashboard.gif)

> [!CAUTION]
> **Use o yzzy-scan SOMENTE em alvos que você possui ou para os quais tem autorização ESCRITA.**
> Varredura de portas, crawling e checagem de vulnerabilidades em sistemas de terceiros sem
> permissão pode ser crime (no Brasil, p.ex., Lei 12.737/2012 — art. 154-A do Código Penal) e
> viola termos de uso de provedores. Você é o único responsável pelo uso da ferramenta.

Suíte de **reconhecimento defensivo** que orquestra as ferramentas da
[ProjectDiscovery](https://github.com/projectdiscovery) e mostra os resultados num dashboard
local com a identidade **yzzy** (dark, neon verde/ciano):

```
naabu (portas abertas) ──► katana (crawl das portas web) ──► nuclei (vulns/misconfigs) ──► runs/<timestamp>/ ──► dashboard / DuckDB
```

- Núcleo em **Python 3.10+ só com stdlib** (dlt/duckdb são opcionais, apenas para `yzzy load`).
- Dashboard **single-file** (HTML/CSS/JS vanilla, sem CDN), servido em `127.0.0.1`.
- Modo `--demo` gera dados realistas **sem tocar a rede** — ideal para conhecer o dashboard.

## Salvaguardas

| Proteção | Como funciona |
|---|---|
| Escopo obrigatório | O alvo precisa estar em `scope.txt` (domínio exato, `*.subdominio`, IP ou CIDR). Sem DNS: domínio só vale se listado por nome. |
| Confirmação explícita | Sem `--authorized` o scan **aborta** (código de saída 2) antes de qualquer execução. |
| Rate-limit baixo | Padrão **10 req/s** e concorrência 5 em todas as etapas (`--rate`, `--concurrency`). |
| nuclei não intrusivo | Sempre com `-etags dos,fuzz,intrusive,bruteforce,brute-force,default-login` e `-ni` (sem interactsh / callbacks externos). |
| Sem brute force | Nenhuma wordlist, nenhum teste de credencial, katana sem preenchimento de formulários. |
| Contenção do escopo | katana com `-fs fqdn`; URLs/findings fora do escopo são descartados e registrados em `warnings`. |
| Escopo amplo bloqueado | CIDR menor que `/8` (IPv4) ou `/32` (IPv6) e curingas como `*.com` são rejeitados. |
| Dashboard local | Escuta em `127.0.0.1`, valida o cabeçalho `Host` (anti DNS-rebinding), CSP com nonce, dados renderizados como texto. |

## Instalação

```bash
git clone <este-repo> yzzy-scan && cd yzzy-scan
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install -e .                 # instala o comando `yzzy`
pip install -e ".[load]"         # opcional: dlt + duckdb para `yzzy load`
pip install -e ".[dev]"          # opcional: pytest
```

### Binários da ProjectDiscovery (só para scans reais)

Requer Go >= 1.21 (ou baixe os binários prontos nas releases):

```bash
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest   # requer libpcap (apt install libpcap-dev / Npcap no Windows)
go install    github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

Releases: [naabu](https://github.com/projectdiscovery/naabu/releases) ·
[katana](https://github.com/projectdiscovery/katana/releases) ·
[nuclei](https://github.com/projectdiscovery/nuclei/releases).
Garanta que `$(go env GOPATH)/bin` esteja no `PATH` ou aponte caminhos com
`YZZY_NAABU_BIN`, `YZZY_KATANA_BIN`, `YZZY_NUCLEI_BIN`. Se algum faltar, o `yzzy scan`
para com código 3 e mostra exatamente como instalar.

## Escopo (`scope.txt`)

```bash
cp scope.example.txt scope.txt          # Windows: Copy-Item scope.example.txt scope.txt
```

```text
# um item por linha; '#' é comentário
example.com          # somente o domínio exato
*.example.com        # qualquer subdomínio (não inclui o domínio raiz)
203.0.113.10         # IP único
198.51.100.0/28      # faixa CIDR — um alvo CIDR precisa estar contido numa faixa do escopo
```

O `scope.example.txt` usa apenas nomes/faixas reservados para documentação (RFC 2606/5737),
úteis para o `--demo`. **Troque pelos seus alvos antes de um scan real.** `scope.txt` está no
`.gitignore`.

## Uso

```bash
# 1) dados de exemplo (sem rede) — precisa do scope.txt com example.com
yzzy scan example.com --demo --authorized

# 2) dashboard em http://127.0.0.1:8787
yzzy serve                 # --port 9000  --open  --runs-dir runs

# 3) carga em DuckDB (yzzy.duckdb) via dlt
yzzy load                  # --db yzzy.duckdb  --run 20261218T104332Z
duckdb yzzy.duckdb "select severity, count(*) from recon.findings group by 1 order by 2 desc"
```

Scan real (alvo seu, listado no escopo):

```bash
yzzy scan app.minhaempresa.com.br --authorized
yzzy scan 198.51.100.0/28 --authorized --ports 80,443,8080 --rate 5 --severity medium,high,critical
```

Sem instalar o pacote: `python -m yzzy_scan.cli scan example.com --demo --authorized`.

### Opções de `yzzy scan`

| Opção | Padrão | Descrição |
|---|---|---|
| `--authorized` | — | **Obrigatória.** Declara que você é dono do alvo ou tem autorização escrita. |
| `--scope` | `scope.txt` | Arquivo de escopo. |
| `--demo` | — | Dados sintéticos realistas (IPs TEST-NET-3), zero rede. |
| `--rate` | `10` | Pacotes/requisições por segundo (naabu `-rate`, katana/nuclei `-rl`). |
| `--concurrency` | `5` | Concorrência das ferramentas. |
| `--ports` | `top-100` | `top-100`, `top-1000` ou lista `80,443,8000-8100`. |
| `--depth` | `2` | Profundidade do crawl (katana `-d`, máx. 5). |
| `--timeout` | `900` | Timeout por etapa, em segundos (resultados parciais são mantidos). |
| `--severity` | todas | Filtro de severidade do nuclei. |
| `--runs-dir` | `runs` | Onde salvar os runs. |

Códigos de saída: `0` ok · `2` recusado (autorização/escopo/parâmetro) · `3` binário ausente ·
`4` dlt ausente (`load`) · `1` outros erros. `-q/--no-banner` oculta o logo; `NO_COLOR=1` desativa cores.

## O que é gravado

```
runs/20261218T104332Z/
├── ports.jsonl     {"host","ip","port","protocol","service","timestamp"}
├── urls.jsonl      {"url","method","status_code","content_type","content_length","source","tag","timestamp"}
├── findings.jsonl  {"template_id","name","severity","type","host","matched_at","matcher_name",
│                    "description","tags","reference","cve","extracted_results","timestamp"}
└── meta.json       alvo, modo demo, escopo, config (rate, tags excluídas), duração por etapa,
                    contagens, severidades, avisos
```

## Dashboard

`yzzy serve` sobe um `http.server` em `127.0.0.1` com:

- seletor de runs (com link permanente via `#run_id`) e botão de atualizar;
- cards de totais (hosts, portas, URLs, findings, crítico+alto);
- gráfico de severidade em SVG próprio (clique numa barra para filtrar) + barra de risco;
- top templates, detalhes do run e avisos;
- tabelas de findings, portas e URLs com busca (`/` foca a busca), filtro de severidade/status,
  ordenação por coluna e detalhes expansíveis dos findings;
- tema dark yzzy, responsivo, sem dependências externas.

API: `GET /api/runs` e `GET /api/runs/<run_id>`.

## DuckDB (`yzzy load`)

Tabelas no dataset `yzzy`: `runs`, `ports`, `urls`, `findings` — todas com `run_id`
(carga idempotente por `run_id` + `seq`; listas viram texto separado por vírgula).
Sem o dlt instalado, o comando explica como instalar (`pip install "dlt[duckdb]"`).

## Estrutura

```
pyproject.toml          # script `yzzy`, extras [load] e [dev]
scope.example.txt
yzzy_scan/
├── cli.py              # argparse, logo ASCII, cores
├── runner.py           # autorização, pipeline naabu→katana→nuclei, --demo
├── scope.py            # parser/validador de escopo (domínio, *.sub, IP, CIDR)
├── store.py            # runs/<timestamp>/*.jsonl + meta.json
├── server.py           # http.server local + API JSON
├── dashboard.html      # dashboard single-file
└── dlt_load.py         # carga opcional em DuckDB via dlt
tests/                  # pytest (sem rede)
```

## Testes

```bash
pip install pytest
python -m pytest -q
```

Os testes não acessam a rede nem executam binários: o pipeline real é exercitado com
um *runner* simulado.

## Licença

MIT.
