# defenceOs

Triagem defensiva offline para eventos de autenticação e alteração de privilégios. A CLI AutoSentinel importa exportações de Debian e Windows, normaliza e deduplica os registros, pseudonimiza as contas e gera relatórios de revisão em português.

## Instalação

Requer Python 3.10 ou superior e um ambiente virtual. O aplicativo usa a biblioteca padrão do Python.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/autosentinel triagem --help
```

No Windows, use `.venv\Scripts\python.exe` e `.venv\Scripts\autosentinel.exe`.

## Demonstração com dados sintéticos

Execute na raiz do repositório.

```bash
umask 077
demo=$(mktemp -d)
.venv/bin/python -c 'import secrets,sys; sys.stdout.buffer.write(secrets.token_bytes(32))' > "$demo/chave"
.venv/bin/autosentinel triagem importar --chave "$demo/chave" \
  --debian tests/fixtures/triagem/debian-suspeito.jsonl \
  --windows tests/fixtures/triagem/windows-suspeito.xml > "$demo/eventos.jsonl"
.venv/bin/autosentinel triagem exportar "$demo/eventos.jsonl"
```

A demonstração gera dois alertas, um para cada origem. A regra correlaciona duas ou mais falhas de autenticação, um sucesso e uma alteração de grupo privilegiado para a mesma identidade dentro da janela configurada. O relatório mostra os registros que sustentam cada alerta e o encaminha para revisão humana.

## Formatos e testes

A CLI aceita o journal do Linux em JSONL, projeções Debian e XML do canal Security do Windows. Os testes cobrem correlação, duplicatas, isolamento de identidades, entradas inválidas e saída UTF-8. Os fluxos de autenticação também foram exercitados com exportações reais de Linux e Windows em staging. As amostras deste repositório são sintéticas.

```bash
.venv/bin/python -m unittest discover -s tests -v
```

Consulte o [guia da CLI](docs/triagem.md) para exportação, formato, segurança da chave e detalhes de validação.
