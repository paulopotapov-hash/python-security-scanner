# Python security scanner

[![Tests](https://github.com/paulopotapov-hash/python-security-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/paulopotapov-hash/python-security-scanner/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Um mini SAST (Static Application Security Testing) que analisa código Python à procura de secrets hardcoded, SQL injection, desserialização insegura e outros problemas comuns de segurança — sem depender de regex frágeis.

**Demo:** _[link a adicionar depois do deploy — ver "Deploy" mais abaixo]_

## Porque construí isto

A maioria dos scanners simples que vi por aí funcionam à base de regex — procuram padrões de texto tipo `password = "..."` e param por aí. Isso falha assim que alguém guarda o valor numa variável intermédia antes de o usar. Queria perceber se conseguia fazer melhor analisando a árvore de sintaxe (AST) do próprio código, em vez do texto, e foi isso que me levou a implementar tracking de fluxo de dados intraprocedural — o scanner segue o valor de uma variável ao longo da função, mesmo que passe por vários passos antes de chegar a uma query SQL.

## Como funciona

Em vez de procurar strings, o scanner faz parsing do código para uma árvore AST e percorre-a a identificar padrões perigosos: literais que parecem segredos, chamadas a `pickle.loads` ou `eval` sem sanitização, construção de queries SQL por concatenação de strings em vez de parâmetros preparados, entre outros. A parte mais interessante é o tracking de fluxo de dados: se uma variável guarda um valor vindo do utilizador e essa variável acaba, três linhas depois, dentro de uma query SQL, o scanner apanha isso — mesmo sem a concatenação direta ser visível na mesma linha.

Cada problema encontrado entra no cálculo do score final (0 a 100), com retornos decrescentes — ou seja, o quinto problema do mesmo tipo pesa menos do que o primeiro, para não penalizar desproporcionalmente um projeto com um padrão repetido isolado.

## Stack

Python, módulo `ast` da biblioteca standard, pytest, GitHub Actions.

## Correr localmente

```bash
git clone https://github.com/paulopotapov-hash/python-security-scanner.git
cd python-security-scanner
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

```bash
python scanner.py /caminho/para/o/projeto
```

## Testes

```bash
pip install -r requirements-dev.txt
pytest -v --cov=scanner --cov-report=term-missing
```

47 testes automatizados. O próprio scanner corre contra si mesmo em CI e mantém 100/100 — se introduzir um problema de segurança sem querer, o CI falha.

## Estrutura

```
python-security-scanner/
├── scanner.py               # Ponto de entrada, orquestra a análise
├── analyzers/
│   ├── secrets.py            # Deteção de segredos hardcoded
│   ├── sql_injection.py      # Análise de queries + tracking de dataflow
│   ├── deserialization.py    # pickle, eval, e afins
│   └── dataflow.py           # Tracking intraprocedural de variáveis
├── scorer.py                 # Cálculo do score com retornos decrescentes
├── tests/
└── .github/workflows/tests.yml
```

## O que ainda não faz bem

O tracking de fluxo de dados é intraprocedural — segue variáveis dentro de uma função, mas não ainda entre funções diferentes (interprocedural). Também não analisa f-strings com expressões muito aninhadas nem cobre todos os sinks de SQL das bibliotecas menos comuns. É uma ferramenta de apoio à revisão, não um substituto para uma auditoria de segurança completa.
O tracking de fluxo de dados é intraprocedural — segue variáveis dentro de uma função, mas não ainda entre funções diferentes (interprocedural). Também não analisa f-strings com expressões muito aninhadas nem cobre todos os sinks de SQL das bibliotecas menos comuns. É uma ferramenta de apoio à revisão, não um substituto para uma auditoria de segurança completa.
