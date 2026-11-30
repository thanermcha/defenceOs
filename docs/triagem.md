# Triagem defensiva com AutoSentinel

A edição para KaliDefense importa exportações de autenticação e privilégio, valida e deduplica os eventos, pseudonimiza as contas e gera um relatório de revisão em português. O fluxo opera sem rede, agente residente ou acesso de administrador. A CLI escreve JSONL, relatórios e diagnósticos em UTF-8.

## Instalação em staging

Requer Python 3.10 ou superior. Instale o wheel em um ambiente virtual separado do AutoSentinel de monitoramento, pois ambos usam o comando `autosentinel`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps /caminho/para/autosentinel-0.1.0+kalidefense.1-py3-none-any.whl
.venv/bin/autosentinel version
.venv/bin/autosentinel triagem --help
```

No Windows, o executável fica em `.venv\Scripts\autosentinel.exe`. Use `autosentinel triagem importar` para normalizar, `autosentinel triagem listar` para revalidar JSONL v1 e `autosentinel triagem exportar` para gerar Markdown.

## Demonstração sintética

Execute na raiz da árvore de código, com o executável instalado no PATH. Use uma chave local de 32 bytes, guardada fora do repositório. Use a mesma chave para lotes que precisem da mesma pseudonimização.

```bash
umask 077
demo=$(mktemp -d)
python3 -c 'import secrets,sys; sys.stdout.buffer.write(secrets.token_bytes(32))' > "$demo/chave"
fixtures=tests/fixtures/triagem

autosentinel triagem importar --chave "$demo/chave" \
  --debian "$fixtures/debian-suspeito.jsonl" --windows "$fixtures/windows-suspeito.xml" > "$demo/suspeito.jsonl"
autosentinel triagem listar "$demo/suspeito.jsonl"
autosentinel triagem exportar --janela-minutos 15 "$demo/suspeito.jsonl"

autosentinel triagem importar --chave "$demo/chave" \
  --debian "$fixtures/debian-manutencao.jsonl" --windows "$fixtures/windows-manutencao.xml" > "$demo/manutencao.jsonl"
autosentinel triagem exportar "$demo/manutencao.jsonl"

python3 -m unittest discover -s tests -v
```

Os dois lotes suspeitos produzem um alerta por origem. As amostras de manutenção produzem zero alertas. A regra AUT-PRIV-01 sinaliza duas ou mais falhas, um sucesso e uma alteração de grupo privilegiado pela mesma identidade, nessa ordem, dentro da janela inclusiva. O relatório lista os registros que motivaram a revisão. A CLI devolve código 2 para entradas inválidas e valida o lote antes de escrever eventos.

## Debian

Para importar o journal, faça uma exportação delimitada no host de origem usando as permissões de leitura já existentes.

```bash
umask 077
journalctl --quiet --no-pager --since '24 hours ago' -o json \
  --output-fields=_HOSTNAME,_EXE,MESSAGE,_TRANSPORT,_AUDIT_TYPE_NAME,_AUDIT_LOGINUID,AUDIT_FIELD_RES,AUDIT_FIELD_OP,AUDIT_FIELD_GRP \
  SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth + \
  _TRANSPORT=audit _AUDIT_TYPE_NAME=USER_MGMT > journal.jsonl

autosentinel triagem importar --chave /caminho/chave \
  --journal-debian journal.jsonl > eventos.jsonl
```

O importador reconhece mensagens `Accepted` e `Failed` de executáveis OpenSSH dos caminhos padrão. O timestamp vem de `__REALTIME_TIMESTAMP`. A referência `journal-<SHA-256>` é obtida do `__CURSOR` original. Guarde a exportação de origem em local privado para conferir a evidência.

Para incluir uma adição ou remoção auditada de membro de grupo local, informe `--identidades-debian identidades.json` com o mapa verificado de login UIDs da época do evento. O formato é `{"debian-lab.example":{"1000":"operador-demo"}}`. A atribuição usa o login UID do ator. O grupo padrão é `sudo`. Passe `--grupo-privilegiado` uma vez para cada grupo autorizado na política local. A triagem ignora mudanças sem ator mapeado, operações malsucedidas e grupos fora dessa lista.

A opção `--debian` mantém o contrato da candidata original. Ela lê uma projeção JSONL com `host`, `timestamp` ISO 8601 com fuso, `escopo`, `conta`, `evento` e `registro`. Use `USER_AUTH_FAILURE`, `USER_AUTH_SUCCESS` ou `PRIVILEGED_GROUP_CHANGE`. Se combinar a projeção e o journal, selecione registros de origem distintos para evitar contar o mesmo evento duas vezes.

## Windows

Exporte um recorte do canal Security em uma sessão com as permissões de leitura já existentes. Este exemplo pode ser executado no PowerShell do host que mantém o log.

```powershell
$eventos = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624, 4625, 4732, 4733
    StartTime = (Get-Date).AddDays(-1)
} -MaxEvents 100
@('<Events>') + @($eventos | ForEach-Object { $_.ToXml() }) + @('</Events>') |
    Set-Content -LiteralPath .\security.xml -Encoding UTF8

autosentinel triagem importar --chave .\chave --windows .\security.xml
```

O XML pode usar UTF-8 ou UTF-16 com BOM e tem limite de 32 MiB. A triagem usa campos nomeados de `EventData`, preserva `EventRecordID` e associa a mudança ao ator `Subject` quando o grupo é o de Administradores local (`S-1-5-32-544`). Quando um logon chega sem conta ou domínio, a triagem conserva o evento com uma identidade isolada por registro. Guarde XMLs reais, mapas de identidade e chaves fora da árvore de código e dos pacotes de distribuição.

## Proveniência

- Base KaliDefense `debian-defense` em `bcc8a9ce82291d7de46d4eef8748fc34b959944d`.
- Ponto de entrada e metadados adaptados do AutoSentinel `ce7b9b2e0af5945eb0309e879b02b286e110efb0`. Esta edição empacota os comandos `triagem` e `version`.
- Núcleo de triagem, adaptadores iniciais e amostras sintéticas da candidata em `5bb173bd193917c9db35b73a21561b0d86f6c65d`. SHA-256 do ZIP de origem `381a42cdf1a14d7d46fb7ffb766d3f16bca36501e041e684a5faf745e4bd5492`.
- Referências técnicas do [systemd journal](https://www.freedesktop.org/software/systemd/man/249/systemd.journal-fields.html), [campos de auditoria do journald](https://github.com/systemd/systemd/blob/main/src/journal/journald-audit.c), [gpasswd](https://github.com/shadow-maint/shadow/blob/master/src/gpasswd.c) e [eventos Security do Windows](https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection).
