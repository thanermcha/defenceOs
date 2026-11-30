"""Leitura de exportações locais, sem consultas aos hosts."""
import re
import xml.etree.ElementTree as ET

from .eventos import EntradaInvalida, campo, criar, jsonl, ler

DEBIAN = {
    "USER_AUTH_FAILURE": "falha_autenticacao",
    "USER_AUTH_SUCCESS": "sucesso_autenticacao",
    "PRIVILEGED_GROUP_CHANGE": "alteracao_privilegio",
}
WINDOWS = {
    "4625": ("falha_autenticacao", "Target"),
    "4624": ("sucesso_autenticacao", "Target"),
    "4732": ("alteracao_privilegio", "Subject"),
    "4733": ("alteracao_privilegio", "Subject"),
}
NS = {"w": "http://schemas.microsoft.com/win/2004/08/events/event"}
PROVEDOR = "Microsoft-Windows-Security-Auditing"
GRUPO_ADMIN = "S-1-5-32-544"
IDENTIDADE_AUSENTE = (None, "", "-", "?")


def debian(caminho, chave):
    for registro in jsonl(caminho):
        if set(registro) != {"host", "timestamp", "escopo", "conta", "evento", "registro"}:
            raise EntradaInvalida("projeção Debian com campos incompatíveis")
        codigo = campo(registro["evento"], "evento")
        if codigo not in DEBIAN:
            raise EntradaInvalida("tipo Debian incompatível")
        yield criar(chave, "debian", registro["host"], registro["timestamp"],
                    registro["escopo"], registro["conta"], DEBIAN[codigo], registro["registro"])


def info(elemento, caminho):
    return elemento.findtext(caminho, namespaces=NS)


def windows(caminho, chave):
    texto = ler(caminho, permitir_utf16=True)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", texto, re.IGNORECASE):
        raise EntradaInvalida("declaração XML proibida")
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as erro:
        raise EntradaInvalida("XML de eventos inválido") from erro
    tag_evento = f"{{{NS['w']}}}Event"
    if raiz.tag == tag_evento:
        elementos = [raiz]
    elif raiz.tag in {"Events", f"{{{NS['w']}}}Events"}:
        elementos = raiz
    else:
        raise EntradaInvalida("esperado Event ou Events do Windows")
    for elemento in elementos:
        if elemento.tag != tag_evento:
            raise EntradaInvalida("elemento fora do esquema de eventos Windows")
        canal = info(elemento, "w:System/w:Channel")
        provedor = elemento.find("w:System/w:Provider", NS)
        codigo = info(elemento, "w:System/w:EventID")
        if not canal or provedor is None or not provedor.get("Name") or not codigo:
            raise EntradaInvalida("metadados obrigatórios ausentes no evento Windows")
        if canal != "Security" or provedor.get("Name") != PROVEDOR or codigo not in WINDOWS:
            continue
        dados = {}
        for no in elemento.findall("w:EventData/w:Data", NS):
            nome = no.get("Name")
            if not nome or nome in dados:
                raise EntradaInvalida("campo EventData ausente ou repetido")
            dados[nome] = no.text
        tipo, prefixo = WINDOWS[codigo]
        if prefixo == "Subject":
            sid = campo(dados.get("TargetSid"), "TargetSid")
            if sid != GRUPO_ADMIN:
                continue
        tempo = elemento.find("w:System/w:TimeCreated", NS)
        referencia = campo(info(elemento, "w:System/w:EventRecordID"), "EventRecordID", re.compile(r"[0-9]+"))
        escopo = dados.get(prefixo + "DomainName")
        conta = dados.get(prefixo + "UserName")
        identidade_incompleta = prefixo == "Target" and (
            escopo in IDENTIDADE_AUSENTE or conta in IDENTIDADE_AUSENTE
        )
        if identidade_incompleta:
            escopo = "indefinido" if escopo in IDENTIDADE_AUSENTE else escopo
            conta = "indefinida" if conta in IDENTIDADE_AUSENTE else conta
        yield criar(chave, "windows", info(elemento, "w:System/w:Computer"),
                    None if tempo is None else tempo.get("SystemTime"),
                    escopo, conta, tipo, referencia, identidade_isolada=identidade_incompleta)
