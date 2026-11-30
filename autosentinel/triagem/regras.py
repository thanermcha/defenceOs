"""Correlação temporal para encaminhamento à revisão humana."""
from collections import defaultdict, deque
from itertools import groupby

from .eventos import instante

REGRA = "AUT-PRIV-01"
DESCRICAO = "Duas ou mais falhas, seguidas de sucesso e alteração de privilégio pela mesma conta."
VERIFICACAO = (
    "Confira os registros de origem, valide a titularidade da conta e compare a alteração "
    "de privilégio com a janela e o chamado de manutenção autorizados."
)


def correlacionar(eventos, minutos):
    grupos = defaultdict(list)
    for evento in eventos:
        grupos[evento["origem"], evento["host"], evento["conta"]].append(evento)
    janela = minutos * 60 * 10_000_000
    alertas = []

    for eventos_identidade in grupos.values():
        pendentes = deque()
        anteriores = ()
        sucesso = None
        for timestamp, lote in groupby(eventos_identidade, key=lambda e: e["timestamp_utc"]):
            _, tempo = instante(timestamp)
            limite = tempo - janela
            lote = list(lote)
            # Falhas, sucesso e privilégio precisam de três instantes distintos.
            for evento in lote:
                if evento["tipo"] == "alteracao_privilegio" and sucesso is not None:
                    falhas = [falha for ponto, falha in anteriores if ponto >= limite]
                    if len(falhas) >= 2:
                        alertas.append([*falhas, sucesso, evento])
            while pendentes and pendentes[0][0] < limite:
                pendentes.popleft()
            sucessos = [evento for evento in lote if evento["tipo"] == "sucesso_autenticacao"]
            if sucessos:
                if len(pendentes) >= 2:
                    anteriores, sucesso = tuple(pendentes), sucessos[0]
                pendentes.clear()
            pendentes.extend((tempo, e) for e in lote if e["tipo"] == "falha_autenticacao")
    return sorted(alertas, key=lambda a: (a[-1]["timestamp_utc"], a[-1]["id"]))


def relatorio(eventos, minutos):
    alertas = correlacionar(eventos, minutos)
    linhas = [
        "# Relatório de triagem de autenticação e privilégio",
        "",
        f"- Eventos únicos analisados — {len(eventos)}",
        f"- Alertas para revisão — {len(alertas)}",
        f"- Regra {REGRA} — {DESCRICAO}",
        f"- Janela inclusiva da primeira falha à alteração — {minutos} min",
    ]
    for numero, evidencias in enumerate(alertas, 1):
        _, alteracao = evidencias[-2:]
        linhas.extend([
            "", f"## Alerta {numero} — revisão humana", "",
            f"- Origem e host — {alteracao['origem']} / {alteracao['host']}",
            f"- Conta pseudonimizada — `{alteracao['conta']}`",
            f"- Próximo passo — {VERIFICACAO}",
            "", "| Timestamp UTC | Tipo | Registro | ID |", "| --- | --- | --- | --- |",
        ])
        for evento in evidencias:
            ref = evento["evidencia"]
            linhas.append(
                f"| {evento['timestamp_utc']} | {evento['tipo']} | "
                f"`{ref['canal']}:{ref['registro']}` | `{evento['id']}` |"
            )
    return "\n".join(linhas)
