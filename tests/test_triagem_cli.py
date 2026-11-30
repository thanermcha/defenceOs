import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
EXEMPLOS = RAIZ / "tests" / "fixtures" / "triagem"


class CLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.pasta = Path(temp.name)
        self.chave = self.pasta / "chave"
        self.chave.write_bytes(bytes(32))

    def executar(self, *args, status=0):
        resultado = subprocess.run(
            [sys.executable, "-m", "autosentinel.cli", "triagem", *map(str, args)],
            cwd=RAIZ, capture_output=True, encoding="utf-8", check=False,
            env=dict(os.environ, PYTHONUTF8="0", PYTHONIOENCODING="cp1252"),
        )
        self.assertEqual(status, resultado.returncode, resultado.stderr)
        return resultado

    def importar(self, origem, arquivo, status=0):
        argumento = "--" + origem
        return self.executar("importar", "--chave", self.chave, argumento, arquivo, status=status)

    def relatorio(self, normalizados, minutos=15):
        saida = self.pasta / "normalizados.jsonl"
        saida.write_text(normalizados, encoding="utf-8")
        return self.executar("exportar", "--janela-minutos", minutos, saida).stdout

    def arquivo_debian(self, editar):
        original = EXEMPLOS / "debian-suspeito.jsonl"
        registros = [json.loads(linha) for linha in original.read_text(encoding="utf-8").splitlines()]
        editar(registros)
        caminho = self.pasta / "debian.jsonl"
        caminho.write_text("\n".join(map(json.dumps, registros)), encoding="utf-8")
        return caminho

    def test_debian_alerta_e_evidencias(self):
        normalizados = self.importar("debian", EXEMPLOS / "debian-suspeito.jsonl").stdout
        eventos = [json.loads(linha) for linha in normalizados.splitlines()]
        self.assertEqual([e["evidencia"]["registro"] for e in eventos],
                         ["audit-101", "audit-102", "audit-103", "audit-104"])
        self.assertEqual(eventos[0]["timestamp_utc"], "2026-11-30T16:01:00.0000000Z")
        self.assertTrue(all(e["versao"] == 1 for e in eventos))
        self.assertNotIn("conta-sintetica", normalizados)
        self.assertEqual(len({e["conta"] for e in eventos}), 1)
        relatorio = self.relatorio(normalizados)
        self.assertIn("Alertas para revisão — 1", relatorio)
        self.assertIn("AUT-PRIV-01", relatorio)
        self.assertIn("Próximo passo", relatorio)
        for e in eventos:
            self.assertIn(e["id"], relatorio)

    def test_windows_alerta_e_evidencias(self):
        normalizados = self.importar("windows", EXEMPLOS / "windows-suspeito.xml").stdout
        eventos = [json.loads(linha) for linha in normalizados.splitlines()]
        self.assertEqual([e["evidencia"]["registro"] for e in eventos], ["301", "302", "303", "304"])
        self.assertEqual(eventos[0]["timestamp_utc"], "2026-11-30T16:01:00.1234567Z")
        self.assertEqual(len({e["conta"] for e in eventos}), 1)
        self.assertNotIn("Operador-Demo", normalizados)
        relatorio = self.relatorio(normalizados)
        self.assertIn("Alertas para revisão — 1", relatorio)
        for registro in range(301, 305):
            self.assertIn(f"security:{registro}", relatorio)

    def test_manutencao_legitima_nos_dois_adaptadores(self):
        for origem, nome in [("debian", "debian-manutencao.jsonl"), ("windows", "windows-manutencao.xml")]:
            with self.subTest(origem=origem):
                normalizados = self.importar(origem, EXEMPLOS / nome).stdout
                self.assertEqual(len(normalizados.splitlines()), 2)
                self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))

    def test_janela_inclusiva_e_fora_da_janela(self):
        normalizados = self.importar("debian", EXEMPLOS / "debian-suspeito.jsonl").stdout
        self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados, 2))
        self.assertIn("Alertas para revisão — 1", self.relatorio(normalizados, 3))

    def test_conta_host_e_escopo_distintos(self):
        for campo in ("conta", "host", "escopo"):
            with self.subTest(campo=campo):
                arquivo = self.arquivo_debian(lambda registros: registros[0].update({campo: "outro"}))
                normalizados = self.importar("debian", arquivo).stdout
                self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))

    def test_sem_correlacao_em_instantes_iguais(self):
        arquivo = self.arquivo_debian(lambda registros: registros[0].update(timestamp=registros[2]["timestamp"]))
        normalizados = self.importar("debian", arquivo).stdout
        self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))

    def test_entrada_invalida_sem_saida_parcial(self):
        arquivo = self.arquivo_debian(lambda registros: registros[-1].update(timestamp="sem-fuso"))
        resultado = self.importar("debian", arquivo, status=2)
        self.assertEqual(resultado.stdout, "")
        self.assertIn("Entrada inválida", resultado.stderr)
        self.assertNotIn("sem-fuso", resultado.stderr)

    def test_registros_conflitantes(self):
        arquivo = self.arquivo_debian(lambda registros: registros[-1].update(conta="outra-conta"))
        resultado = self.importar("debian", arquivo, status=2)
        self.assertEqual(resultado.stdout, "")
        self.assertIn("conflitantes", resultado.stderr)

    def test_listar_revalida_e_elimina_duplicatas(self):
        dados = self.importar("debian", EXEMPLOS / "debian-suspeito.jsonl").stdout
        caminho = self.pasta / "lista.jsonl"
        caminho.write_text(dados + dados, encoding="utf-8")
        self.assertEqual(self.executar("listar", caminho).stdout, dados)
        adulterado = json.loads(dados.splitlines()[0])
        adulterado["id"] = "a" * 64
        caminho.write_text(json.dumps(adulterado), encoding="utf-8")
        self.executar("listar", caminho, status=2)

    def test_windows_ignora_grupo_comum_e_aceita_utf16(self):
        texto = (EXEMPLOS / "windows-suspeito.xml").read_text(encoding="utf-8")
        caminho = self.pasta / "win.xml"
        caminho.write_text(texto.replace("S-1-5-32-544", "S-1-5-32-545"), encoding="utf-16")
        normalizados = self.importar("windows", caminho).stdout
        self.assertEqual(len(normalizados.splitlines()), 3)
        self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))
        caminho.write_text("<!DOCTYPE Events><Events/>", encoding="utf-16")
        self.importar("windows", caminho, status=2)

    def test_windows_preserva_logons_sem_dominio_com_identidades_isoladas(self):
        texto = (EXEMPLOS / "windows-suspeito.xml").read_text(encoding="utf-8")
        sucesso, falhas = texto.split("<EventID>4625</EventID>", 1)
        falhas = falhas.replace('Name="TargetDomainName">LAB-DEMO', 'Name="TargetDomainName">-')
        caminho = self.pasta / "security.xml"
        caminho.write_text(sucesso + "<EventID>4625</EventID>" + falhas, encoding="utf-8")
        normalizados = self.importar("windows", caminho).stdout
        eventos = [json.loads(linha) for linha in normalizados.splitlines()]
        self.assertEqual(len(eventos), 4)
        self.assertEqual(len({e["conta"] for e in eventos}), 3)
        self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))

    def test_journal_correlaciona_ator_auditado(self):
        mapa = self.pasta / "identidades.json"
        mapa.write_text('{"debian-lab.example":{"1000":"operador-demo","1001":"beneficiario"}}', encoding="utf-8")
        normalizados = self.executar("importar", "--chave", self.chave,
                                   "--journal-debian", EXEMPLOS / "debian-journal.jsonl",
                                   "--identidades-debian", mapa).stdout
        eventos = [json.loads(linha) for linha in normalizados.splitlines()]
        self.assertEqual(len(eventos), 4)
        self.assertEqual({evento["evidencia"]["canal"] for evento in eventos}, {"journal"})
        self.assertEqual(len({evento["conta"] for evento in eventos}), 1)
        self.assertEqual(eventos[0]["timestamp_utc"], "2026-11-30T16:01:00.0000000Z")
        self.assertIn("Alertas para revisão — 1", self.relatorio(normalizados))

    def test_journal_sem_ator_verificado_ou_grupo_privilegiado(self):
        base = ("importar", "--chave", self.chave, "--journal-debian", EXEMPLOS / "debian-journal.jsonl")
        mapa = self.pasta / "identidades.json"
        mapa.write_text('{"debian-lab.example":{"1000":"operador-demo"}}', encoding="utf-8")
        for opcoes in ((), ("--identidades-debian", mapa, "--grupo-privilegiado", "wheel")):
            with self.subTest(opcoes=opcoes):
                normalizados = self.executar(*base, *opcoes).stdout
                self.assertEqual(len(normalizados.splitlines()), 3)
                self.assertIn("Alertas para revisão — 0", self.relatorio(normalizados))


if __name__ == "__main__":
    unittest.main()
