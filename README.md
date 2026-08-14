# Python Security Scanner

![Tests](https://github.com/paulopotapov-hash/python-security-scanner/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Ferramenta de análise estática (mini SAST — Static Application Security Testing) para projetos Python. Analisa código via AST em vez de correspondência de texto, deteta padrões de código com risco de segurança conhecido, e gera um relatório com score de 0 a 100.

```
$ python scanner_cli.py ./meu_projeto

SECURITY REPORT
============================================================

CRITICAL  Possível segredo/credencial em texto simples na variável 'API_KEY'.
          app.py:6

HIGH      pickle.loads() desserializa dados não confiáveis pode executar código arbitrário.
          app.py:18

MEDIUM    Uso de hashlib.md5() — MD5/SHA1 são inadequados para hashing de passwords.
          app.py:10

------------------------------------------------------------
Ficheiros analisados: 1 (ignorados: 0)
Resumo: 1 critical, 1 high, 1 medium, 0 low
Score: 63/100
```

## Por que via AST e não regex sobre texto bruto

A abordagem mais comum em scanners de portfólio júnior é correspondência de expressões regulares sobre o texto do ficheiro. Isso funciona para casos triviais, mas gera falsos positivos e negativos com facilidade (por exemplo, distinguir `subprocess.run(cmd, shell=True)` de um comentário que menciona `shell=True` como texto).

Este scanner analisa a árvore de sintaxe abstrata (`ast` da biblioteca padrão), o que permite:
- Distinguir uma chamada de função real de uma menção em comentário ou string.
- Verificar argumentos nomeados específicos (`shell=True`, `Loader=yaml.SafeLoader`).
- Reconstruir o nome completo de uma chamada encadeada (`hashlib.md5`, `subprocess.run`) mesmo com imports indiretos.
- Distinguir uma string vazia de um segredo real ao avaliar atribuições.
- **Seguir fluxo de dados intraprocedural** para SQL injection: deteta não só `cursor.execute(f"...")` construído diretamente no argumento, mas também `query = f"..."; cursor.execute(query)` — incluindo cadeias de várias variáveis (`a = ...; b = a; execute(b)`) e `+=`. Cada âmbito de função é isolado, e reatribuir a variável a um literal seguro limpa o taint anterior. Ver `tests/test_dataflow_sql_injection.py`.

Correr o próprio scanner sobre o seu código-fonte (`python scanner_cli.py ./scanner`) devolve score 100/100 — nenhum falso positivo, apesar de o código conter literalmente as palavras "password" e "secret" em nomes de constantes internas.

## Regras implementadas

| Regra | Severidade | O que deteta |
|---|---|---|
| `hardcoded-secret` | CRITICAL | Atribuição de string literal não vazia a uma variável com nome sensível (password, api_key, token, etc.) |
| `hardcoded-url-credentials` | CRITICAL | Credenciais embutidas num URL de conexão (`user:pass@host`) |
| `sql-injection-risk` | HIGH | Query SQL construída por f-string ou concatenação de strings em `.execute()` |
| `subprocess-shell-true` | HIGH | `subprocess.run`/`call`/`Popen` com `shell=True` |
| `os-system-usage` | HIGH | Uso de `os.system()` |
| `unsafe-deserialization` | HIGH | `pickle.loads`/`load`, ou `yaml.load` sem `Loader=yaml.SafeLoader` |
| `dangerous-builtin` | HIGH | Uso de `eval()` ou `exec()` |
| `weak-hash-function` | MEDIUM | Uso de `hashlib.md5`/`sha1` |
| `debug-mode-enabled` | MEDIUM | `debug=True` em chamadas `.run()`, ou `DEBUG = True` ao nível do módulo (Django) |

## Cálculo do score

Começa em 100 e subtrai o peso de cada finding por severidade (CRITICAL: 25, HIGH: 12, MEDIUM: 5, LOW: 2), com retornos decrescentes: a segunda ocorrência da mesma severidade pesa menos do que a primeira, para que um projeto com muitos findings do mesmo tipo não vá imediatamente a zero de forma pouco informativa. Lógica em `scanner/scoring.py`.

## Instalação

```bash
git clone <este-repositorio>
cd python-security-scanner
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements-dev.txt   # apenas para correr os testes; o scanner em si não tem dependências externas
```

## Utilização

```bash
python scanner_cli.py ./caminho/para/projeto

# output em JSON, para integração com outras ferramentas
python scanner_cli.py ./caminho/para/projeto --json

# sai com código de erro se houver findings HIGH ou mais graves — útil em CI/CD
python scanner_cli.py ./caminho/para/projeto --fail-on HIGH
```

### Integração como pre-commit hook

Ver `.pre-commit-hooks-example.yaml` — copia a configuração para o `.pre-commit-config.yaml` do teu próprio projeto para correr o scanner automaticamente antes de cada commit.

### Integração em CI

Este repositório usa-se a si próprio como exemplo: `.github/workflows/self-scan.yml` corre o scanner sobre `scanner/` em cada push, e falha o build se surgir algum finding HIGH ou CRITICAL.

## Testes

```bash
pytest -v --cov=scanner --cov-report=term-missing
```

47 testes automatizados. Cada regra tem, no mínimo, um teste de deteção positiva e um teste de ausência de falso positivo (código legítimo que usa um padrão semelhante mas seguro — por exemplo, `subprocess.run` sem `shell=True`, ou uma password lida de variável de ambiente em vez de hardcoded). Inclui também testes de integração do motor completo sobre diretórios reais, incluindo tratamento de ficheiros com erros de sintaxe sem interromper a análise.

## Estrutura do projeto

```
python-security-scanner/
├── scanner/
│   ├── ast_rules.py     Regras de deteção baseadas em AST (núcleo técnico)
│   ├── text_rules.py     Regras baseadas em texto (URLs, settings Django)
│   ├── findings.py       Modelo de dados (Finding, Severity)
│   ├── scoring.py         Cálculo do score 0-100
│   ├── engine.py          Motor principal — percorre o projeto e agrega resultados
│   └── report.py          Formatação do relatório (texto e JSON)
├── scanner_cli.py          Interface de linha de comandos
├── tests/                  47 testes automatizados
├── .pre-commit-hooks-example.yaml
└── .github/workflows/
    ├── tests.yml           Corre a suite de testes
    └── self-scan.yml       Corre o scanner sobre o seu próprio código
```

## Limitações conhecidas

- A análise de fluxo de dados é intraprocedural: segue variáveis dentro da mesma função, mas não atravessa fronteiras de função (uma função que devolve a query já construída não é rastreada até ao chamador) nem modela taint diferente por ramo condicional (`if/else` — assume o caminho de execução sequencial mais direto). Análise interprocedural completa exigiria rastreio de grafo de chamadas e é um projeto de escala diferente.
- A regra de segredos hardcoded baseia-se em heurística de nome de variável; segredos atribuídos a nomes não convencionais não são detetados, e nomes convencionais usados para dados não sensíveis podem gerar falsos positivos pontuais.
- Não substitui uma ferramenta SAST completa (como Bandit ou Semgrep) em ambiente de produção — é um projeto que demonstra os princípios de deteção via AST, com foco em precisão sobre um conjunto reduzido e bem testado de regras, em vez de cobertura exaustiva.
