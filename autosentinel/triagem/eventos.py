"""Contrato de eventos v1 e validação compartilhada."""
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path

TIPOS = {"falha_autenticacao", "sucesso_autenticacao", "alteracao_privilegio"}
ORIGENS = {"debian": "audit", "windows": "security"}
CANAIS = {"debian": {"audit", "journal"}, "windows": {"security"}}
CAMPOS = {"versao", "id", "timestamp_utc", "host", "origem", "conta", "tipo", "evidencia"}
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}")
REF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}")
HEX = re.compile(r"[0-9a-f]{64}")
DATA = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,7}))?(Z|[+-][0-9]{2}:[0-5][0-9])"
)
LIMITE = 32 * 1024 * 1024
EPOCA = datetime(1970, 1, 1, tzinfo=timezone.utc)


class EntradaInvalida(ValueError):
    pass


def campo(valor, nome, padrao=None):
    if (not isinstance(valor, str) or not valor or len(valor) > 256
            or valor in {"-", "?"} or valor != valor.strip()
            or any(not c.isprintable() for c in valor)
            or (padrao is not None and not padrao.fullmatch(valor))):
        raise EntradaInvalida(f"campo inválido ou ausente ({nome})")
    return valor


def ler(caminho, permitir_utf16=False):
    with Path(caminho).open("rb") as arquivo:
        dados = arquivo.read(LIMITE + 1)
    if len(dados) > LIMITE:
        raise EntradaInvalida("arquivo excede 32 MiB")
    encoding = "utf-16" if permitir_utf16 and dados.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return dados.decode(encoding)


def serializar(valor):
    return json.dumps(valor, ensure_ascii=False, separators=(",", ":"))


def pares_json(pares):
    resultado = {}
    for chave, valor in pares:
        if chave in resultado:
            raise EntradaInvalida("campo JSON repetido")
        resultado[chave] = valor
    return resultado


def jsonl(caminho):
    with Path(caminho).open(encoding="utf-8-sig") as arquivo:
        numero = 0
        while linha := arquivo.readline(8193):
            numero += 1
            if len(linha) > 8192:
                raise EntradaInvalida(f"linha {numero} excede 8192 caracteres")
            if not linha.strip():
                continue
            try:
                registro = json.loads(linha, object_pairs_hook=pares_json)
                if not isinstance(registro, dict):
                    raise EntradaInvalida("esperado um objeto JSON")
                yield registro
            except (ValueError, RecursionError) as erro:
                raise EntradaInvalida(f"linha {numero} inválida") from erro


def instante(valor):
    partes = DATA.fullmatch(campo(valor, "timestamp"))
    if not partes:
        raise EntradaInvalida("timestamp deve informar data, hora e fuso")
    segundo, fracao, fuso = partes.groups()
    try:
        utc = datetime.fromisoformat(segundo + fuso.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (OverflowError, ValueError) as erro:
        raise EntradaInvalida("timestamp fora do intervalo") from erro
    fracao = (fracao or "").ljust(7, "0")
    delta = utc - EPOCA
    ticks = (delta.days * 86400 + delta.seconds) * 10_000_000 + int(fracao)
    return f"{utc.isoformat(timespec='seconds')[:-6]}.{fracao}Z", ticks


def id_evento(origem, host, utc, evidencia):
    return hashlib.sha256(serializar([origem, host, utc, evidencia]).encode()).hexdigest()


def criar(chave, origem, host, timestamp, escopo, conta, tipo, referencia, *, canal=None, identidade_isolada=False):
    utc, _ = instante(timestamp)
    host = campo(campo(host, "host").lower(), "host", HOST)
    escopo = campo(escopo, "escopo")
    conta = campo(conta, "conta")
    if origem == "windows":
        escopo, conta = escopo.lower(), conta.lower()
    if tipo not in TIPOS:
        raise EntradaInvalida("tipo de evento desconhecido")
    evidencia = {
        "canal": ORIGENS[origem] if canal is None else canal,
        "registro": campo(referencia, "registro", REF),
    }
    id_registro = id_evento(origem, host, utc, evidencia)
    identidade = [origem, host, escopo, conta]
    if identidade_isolada:
        identidade.append(id_registro)
    return {
        "versao": 1, "id": id_registro, "timestamp_utc": utc,
        "host": host, "origem": origem,
        "conta": hmac.new(chave, serializar(identidade).encode(), hashlib.sha256).hexdigest(),
        "tipo": tipo, "evidencia": evidencia,
    }


def validar(evento):
    if set(evento) != CAMPOS or type(evento["versao"]) is not int or evento["versao"] != 1:
        raise EntradaInvalida("esquema de evento incompatível")
    utc, _ = instante(evento["timestamp_utc"])
    host = campo(evento["host"], "host", HOST)
    origem = campo(evento["origem"], "origem")
    tipo = campo(evento["tipo"], "tipo")
    campo(evento["conta"], "conta", HEX)
    campo(evento["id"], "id", HEX)
    evidencia = evento["evidencia"]
    if (utc != evento["timestamp_utc"] or origem not in ORIGENS or tipo not in TIPOS
            or not isinstance(evidencia, dict) or set(evidencia) != {"canal", "registro"}
            or campo(evidencia["canal"], "canal") not in CANAIS[origem]):
        raise EntradaInvalida("evento normalizado inválido")
    campo(evidencia["registro"], "registro", REF)
    canonica = {"canal": evidencia["canal"], "registro": evidencia["registro"]}
    if evento["id"] != id_evento(origem, host, utc, canonica):
        raise EntradaInvalida("identificador inconsistente com a evidência")


def ordenar(eventos):
    unicos = {}
    for evento in eventos:
        validar(evento)
        anterior = unicos.setdefault(evento["id"], evento)
        if anterior != evento:
            raise EntradaInvalida("registros conflitantes com o mesmo identificador")
    return sorted(unicos.values(), key=lambda e: (e["timestamp_utc"], e["id"]))
