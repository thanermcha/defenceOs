"""Normalize selected journald records exported from a Debian host."""

import hashlib
import json
import re
from datetime import timedelta

from .eventos import EPOCA, HOST, EntradaInvalida, campo, criar, jsonl, ler, pares_json

SSH = re.compile(r"^(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from \S+ port [0-9]+(?: |$)")
EXECUTAVEIS_SSH = (
    "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/sshd-session", "/usr/libexec/sshd-auth",
)
UID = re.compile(r"0|[1-9][0-9]{0,9}")
MICROSSEGUNDOS = re.compile(r"[0-9]{1,18}")
OPERACOES = {"add-user-to-group", "delete-user-from-group"}


def identidades(caminho):
    try:
        dados = json.loads(ler(caminho), object_pairs_hook=pares_json)
    except (ValueError, RecursionError) as erro:
        raise EntradaInvalida("mapa de identidades Debian inválido") from erro
    if not isinstance(dados, dict):
        raise EntradaInvalida("mapa de identidades Debian deve conter hosts e login UIDs")

    mapa = {}
    for host, contas in dados.items():
        campo(host, "host do mapa", HOST)
        if not isinstance(contas, dict):
            raise EntradaInvalida("cada host do mapa deve conter um objeto de login UIDs")
        for uid, conta in contas.items():
            campo(uid, "login UID", UID)
            if int(uid) >= 4294967295:
                raise EntradaInvalida("login UID fora do intervalo")
            mapa[host, uid] = campo(conta, "conta do mapa")
    return mapa


def autenticacao_ssh(registro):
    if registro.get("_EXE") not in EXECUTAVEIS_SSH:
        return None
    mensagem = registro.get("MESSAGE")
    resultado = SSH.match(mensagem) if isinstance(mensagem, str) else None
    if resultado:
        estado, conta = resultado.groups()
        return conta, "sucesso_autenticacao" if estado == "Accepted" else "falha_autenticacao"
    return None


def alteracao_grupo(registro, host, mapa, grupos):
    if (registro.get("_TRANSPORT") != "audit" or registro.get("_AUDIT_TYPE_NAME") != "USER_MGMT"
            or registro.get("AUDIT_FIELD_RES") != "success"):
        return None
    operacao = registro.get("AUDIT_FIELD_OP")
    grupo = registro.get("AUDIT_FIELD_GRP")
    if not isinstance(operacao, str) or operacao not in OPERACOES or not isinstance(grupo, str):
        return None
    if grupo.startswith('"') and grupo.endswith('"'):
        grupo = grupo[1:-1]
    if grupo not in grupos:
        return None
    uid = registro.get("_AUDIT_LOGINUID")
    conta = mapa.get((host, uid)) if isinstance(uid, str) else None
    return (conta, "alteracao_privilegio") if conta is not None else None


def journal(caminho, chave, mapa, grupos):
    for registro in jsonl(caminho):
        host = registro.get("_HOSTNAME")
        host = host.lower() if isinstance(host, str) else None
        evento = autenticacao_ssh(registro) or alteracao_grupo(registro, host, mapa, grupos)
        if evento is None:
            continue

        micros = campo(registro.get("__REALTIME_TIMESTAMP"), "timestamp do journal", MICROSSEGUNDOS)
        try:
            timestamp = EPOCA + timedelta(microseconds=int(micros))
        except OverflowError as erro:
            raise EntradaInvalida("timestamp do journal fora do intervalo") from erro
        cursor = campo(registro.get("__CURSOR"), "cursor do journal")
        referencia = "journal-" + hashlib.sha256(cursor.encode("utf-8")).hexdigest()
        conta, tipo = evento
        yield criar(chave, "debian", host, timestamp.isoformat(timespec="microseconds"),
                    "local", conta, tipo, referencia, canal="journal")
