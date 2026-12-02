import json
import tempfile
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from sentinel import analysis, cli, export, integrity, metrics, parsers, runner, server
from sentinel.metrics import Params
from sentinel.models import Event

UTC = timezone.utc
FIX = Path(__file__).resolve().parent / "fixtures"
FAST = ("10/18/26-14:00:01.500000  [**] [1:1000001:1] Regra de teste A [**] "
        "[Classification: Misc activity] [Priority: 2] {TCP} 10.10.0.66:51234 -> 10.10.0.20:22")
FAST_SNORT3 = ('10/18-14:00:02.000000 [**] [1:1000002:1] "Regra de teste B" [**] '
               "[Priority: 3] {ICMP} 10.10.0.1 -> 10.10.0.20")
SNORT_JSON = json.dumps({"timestamp": "10/18/26-14:00:03.000000", "src_addr": "10.10.0.66",
                         "dst_addr": "10.10.0.20", "dst_port": 22, "msg": "Regra de teste C",
                         "priority": 1, "sid": 1000003, "proto": "TCP"})
COWRIE = json.dumps({"eventid": "cowrie.login.failed", "username": "root", "password": "123",
                     "timestamp": "2026-10-18T14:00:04.000000Z", "src_ip": "10.10.0.66",
                     "session": "abc123", "sensor": "cowrie"})
SCN = {"cenarios": [{"id": "C1", "nome": "teste", "ip_origem": "10.10.0.66",
                     "inicio": "2026-10-18T14:00:00Z", "fim": "2026-10-18T14:01:00Z"}]}


def ev(source, ip, sec, prio=2):
    return Event(ts=datetime(2026, 10, 18, 14, 0, 0, tzinfo=UTC) + timedelta(seconds=sec),
                 source=source, src_ip=ip, dst_ip="10.10.0.20", dst_port=22, kind="x",
                 priority=prio if source == "snort" else None)


class ParserTests(unittest.TestCase):
    def test_snort_fast(self):
        e = parsers.parse_snort_fast_line(FAST)
        self.assertEqual((e.src_ip, e.dst_port, e.priority, e.sid), ("10.10.0.66", 22, 2, 1000001))
        self.assertEqual(e.kind, "Regra de teste A")
        self.assertEqual(e.ts, datetime(2026, 10, 18, 14, 0, 1, 500000, tzinfo=UTC))

    def test_snort3_quoted_without_year_or_ports(self):
        e = parsers.parse_snort_fast_line(FAST_SNORT3, year=2026)
        self.assertEqual(e.kind, "Regra de teste B")
        self.assertIsNone(e.dst_port)
        self.assertEqual(e.priority, 3)

    def test_snort_utc_offset(self):
        self.assertEqual(parsers.parse_snort_fast_line(FAST, snort_utc_offset=-3).ts.hour, 17)

    def test_snort_json(self):
        e = parsers.parse_snort_json_line(SNORT_JSON)
        self.assertEqual((e.priority, e.sid, e.kind), (1, 1000003, "Regra de teste C"))

    def test_cowrie(self):
        e = parsers.parse_cowrie_line(COWRIE)
        self.assertEqual((e.source, e.session, e.detail["username"]), ("cowrie", "abc123", "root"))
        self.assertEqual(e.ts.tzinfo, UTC)

    def test_garbage_is_skipped(self):
        self.assertIsNone(parsers.parse_snort_fast_line("lixo"))
        self.assertIsNone(parsers.parse_cowrie_line("{nao e json"))


class MetricsTests(unittest.TestCase):
    def setUp(self):
        t0 = datetime(2026, 10, 18, 14, 0, 0, tzinfo=UTC)
        self.scn = [metrics.Scenario("C1", "um", "10.10.0.66", t0, t0 + timedelta(seconds=60)),
                    metrics.Scenario("C2", "dois", "10.10.0.66", t0 + timedelta(seconds=600),
                                     t0 + timedelta(seconds=660))]

    def test_quadro1_per_tool(self):
        events = [ev("snort", "10.10.0.66", 2), ev("snort", "10.10.0.66", 3),
                  ev("cowrie", "10.10.0.66", 1), ev("cowrie", "10.10.0.66", 610),
                  ev("snort", "10.10.0.1", 30),     # outro IP -> falso positivo
                  ev("snort", "10.10.0.66", 300)]   # fora das janelas -> falso positivo
        m = metrics.compute(events, self.scn, Params(5, 60, 0))["visoes"]
        self.assertEqual((m["snort"]["detectados"], m["snort"]["falsos_negativos"]), (1, 1))
        self.assertEqual(m["snort"]["falsos_positivos"], 2)
        self.assertEqual(m["snort"]["tempo_medio_alerta_s"], 2.0)
        self.assertEqual(m["cowrie"]["taxa_deteccao"], 1.0)
        self.assertEqual(m["cowrie"]["tempo_medio_alerta_s"], 5.5)   # (1 + 10) / 2
        self.assertEqual(m["uniao"]["por_cenario"]["C1"]["alertas"], 3)
        self.assertEqual(m["uniao"]["volume_total"], 6)
        self.assertEqual(m["uniao"]["falsos_positivos"], 2)

    def test_integration_drops_uncorroborated_snort(self):
        events = [ev("snort", "10.10.0.66", 2), ev("cowrie", "10.10.0.66", 1),
                  ev("snort", "10.10.0.1", 30),          # sem Cowrie desse IP -> descartado
                  ev("snort", "10.10.0.66", 300),        # Cowrie mais próximo a 299 s -> descartado
                  ev("snort", "10.10.0.66", 340, prio=1)]  # prioridade 1 -> mantido (FP)
        r = metrics.compute(events, self.scn, Params(5, 60, 1))
        i, u = r["visoes"]["integrado"], r["visoes"]["uniao"]
        self.assertEqual((u["falsos_positivos"], i["falsos_positivos"]), (3, 1))
        self.assertAlmostEqual(r["reducao_fp"], 2 / 3)
        self.assertEqual(i["volume_total"], 3)
        self.assertEqual(r["integracao"], {"snort_total": 4, "snort_corroborados": 1,
                                           "snort_por_prioridade": 1, "snort_descartados": 2})

    def test_corroboration_window_edges(self):
        events = [ev("cowrie", "10.10.0.66", 100), ev("snort", "10.10.0.66", 160), ev("snort", "10.10.0.66", 161)]
        reason = metrics.integration_reason(events, Params(5, 60, 0))
        self.assertEqual([reason[id(e)] for e in events], ["honeypot", "corroborado", None])

    def test_priority_zero_disables_bypass(self):
        events = [ev("snort", "10.10.0.1", 30, prio=1)]
        self.assertEqual(metrics.compute(events, self.scn, Params(5, 60, 0))["visoes"]["integrado"]["volume_total"], 0)
        self.assertEqual(metrics.compute(events, self.scn, Params(5, 60, 1))["visoes"]["integrado"]["volume_total"], 1)

    def test_integrated_never_exceeds_union(self):
        events = [ev(s, ip, t, p) for s in ("snort", "cowrie") for ip in ("10.10.0.66", "10.10.0.1")
                  for t in (0, 50, 400, 620) for p in (1, 3)]
        v = metrics.compute(events, self.scn)["visoes"]
        self.assertLessEqual(v["integrado"]["falsos_positivos"], v["uniao"]["falsos_positivos"])
        self.assertLessEqual(v["integrado"]["volume_total"], v["uniao"]["volume_total"])

    def test_tolerance_edges(self):
        m = metrics.compute([ev("snort", "10.10.0.66", -5), ev("snort", "10.10.0.66", -6)],
                            self.scn, Params(5))["visoes"]["snort"]
        self.assertEqual(m["por_cenario"]["C1"]["alertas"], 1)
        self.assertEqual(m["por_cenario"]["C1"]["tempo_ate_alerta_s"], -5.0)
        self.assertEqual(m["falsos_positivos"], 1)

    def test_no_events(self):
        m = metrics.compute([], self.scn)
        self.assertEqual((m["visoes"]["integrado"]["taxa_deteccao"], m["visoes"]["integrado"]["falsos_negativos"]), (0.0, 2))
        self.assertIsNone(m["visoes"]["integrado"]["tempo_medio_alerta_s"])
        self.assertIsNone(m["reducao_fp"])

    def test_invalid_params_and_scenarios(self):
        with self.assertRaises(ValueError):
            metrics.compute([], self.scn, Params(-1))
        with self.assertRaises(ValueError):
            metrics.parse_scenarios({"cenarios": [{"id": "C1", "ip_origem": "x", "inicio": "2026-10-18T14:00:00Z"}]})
        with self.assertRaises(ValueError):
            metrics.parse_scenarios({"cenarios": [{"id": "C1", "ip_origem": "x", "inicio": "2026-10-18T14:01:00Z",
                                                   "fim": "2026-10-18T14:00:00Z"}]})


class AnalysisTests(unittest.TestCase):
    def test_time_series_counts_every_event(self):
        events = [ev("snort", "10.10.0.66", s) for s in range(0, 600, 7)] + [ev("cowrie", "10.10.0.66", 5)]
        scn = metrics.parse_scenarios(SCN)
        r = analysis.run(events[:-1], events[-1:], scn, Params(), [])
        pts = r["serie"]["pontos"]
        self.assertLessEqual(len(pts), analysis.TARGET_BUCKETS + 1)
        self.assertEqual(sum(p["snort"] for p in pts), len(events) - 1)
        self.assertEqual(sum(p["cowrie"] for p in pts), 1)
        self.assertEqual(sum(p["integrado"] for p in pts), r["metricas"]["visoes"]["integrado"]["volume_total"])

    def test_report_embeds_data_safely(self):
        scn = metrics.parse_scenarios(SCN)
        bad = ev("cowrie", "10.10.0.66", 1)
        bad.kind = "</script><script>alert(1)</script>"
        html = export.render_report(analysis.run([], [bad], scn, Params(), []))
        self.assertEqual(html.count("</script>"), export.WEB.read_text(encoding="utf-8").count("</script>"))
        self.assertIn("<\\/script>", html)


class IntegrityTests(unittest.TestCase):
    def test_detects_tampering_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            a, b = d / "a.log", d / "b.log"
            a.write_text("um\n")
            b.write_text("dois\n")
            integrity.write_manifest([a, b], d)
            self.assertTrue(all(s == "OK" for _, s in integrity.verify_manifest(d)))
            a.write_text("um alterado\n")
            b.unlink()
            self.assertEqual(dict(integrity.verify_manifest(d)), {"a.log": "ALTERADO", "b.log": "AUSENTE"})

    def test_known_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x"
            p.write_bytes(b"abc")
            self.assertEqual(integrity.sha256_file(p),
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class EndToEndTests(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "snort.txt").write_text(FAST + "\n" + FAST_SNORT3 + "\nlinha invalida\n", encoding="utf-8")
            (d / "cowrie.json").write_text(COWRIE + "\n", encoding="utf-8")
            (d / "cenarios.json").write_text(json.dumps(SCN), encoding="utf-8")
            out = d / "saida"
            rc = cli.main(["analisar", "--snort", str(d / "snort.txt"), "--cowrie", str(d / "cowrie.json"),
                           "--cenarios", str(d / "cenarios.json"), "--saida", str(out)])
            self.assertEqual(rc, 0)
            run = next(out.iterdir())
            m = json.loads((run / "metricas.json").read_text(encoding="utf-8"))
            self.assertEqual(m["visoes"]["uniao"]["falsos_positivos"], 1)      # o ICMP de 10.10.0.1
            self.assertEqual(m["visoes"]["integrado"]["falsos_positivos"], 0)  # descartado na correlação
            for f in ("eventos.csv", "resultado.json", "metricas_por_cenario.csv", "relatorio.html",
                      "hashes.sha256", "logs/snort.txt", "logs/cenarios.json"):
                self.assertTrue((run / f).exists(), f)
            self.assertEqual(cli.main(["verificar", str(run)]), 0)
            (run / "logs" / "snort.txt").write_text("adulterado", encoding="utf-8")
            self.assertEqual(cli.main(["verificar", str(run)]), 2)

    def test_bad_input_leaves_no_folder(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "c.json").write_text(json.dumps(SCN), encoding="utf-8")
            (d / "s.txt").write_text("nada reconhecível\n", encoding="utf-8")
            rc = cli.main(["analisar", "--snort", str(d / "s.txt"), "--cenarios", str(d / "c.json"), "--saida", str(d / "o")])
            self.assertEqual(rc, 1)
            self.assertEqual(list((d / "o").iterdir()), [])

    def test_fixtures_show_fp_reduction(self):
        with tempfile.TemporaryDirectory() as d:
            result, _ = runner.analyze_paths(Path(d), str(FIX / "snort_alert_fast.txt"), str(FIX / "cowrie.json"),
                                             str(FIX / "cenarios.exemplo.json"), Params())
            v = result["metricas"]["visoes"]
            self.assertEqual(v["integrado"]["detectados"], 3)
            self.assertLess(v["integrado"]["falsos_positivos"], v["uniao"]["falsos_positivos"])


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.make_handler(Path(cls.tmp.name)))
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def req(self, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_full_flow(self):
        st, page = self.req("/")
        self.assertEqual(st, 200)
        self.assertIn(b"Cyber Sentinel", page)
        st, ex = self.req("/api/exemplo")
        files = json.loads(ex)
        st, body = self.req("/api/analisar", {"arquivos": files, "parametros": {"tolerancia_s": 5}, "exemplo": True})
        self.assertEqual(st, 200, body)
        r = json.loads(body)
        self.assertTrue(r["exemplo"])
        st, ver = self.req(f"/api/verificar/{r['pasta']}")
        self.assertTrue(json.loads(ver)["integro"])
        st, csv_ = self.req(f"/saida/{r['pasta']}/eventos.csv")
        self.assertEqual(st, 200)
        st, runs = self.req("/api/execucoes")
        self.assertEqual(json.loads(runs)[0]["pasta"], r["pasta"])

    def test_rejects_bad_requests(self):
        self.assertEqual(self.req("/saida/../../etc/passwd")[0], 400)
        self.assertEqual(self.req("/saida/20261018-000000/..%2F..%2Fx")[0], 400)
        self.assertEqual(self.req("/api/execucao/..")[0], 404)
        st, body = self.req("/api/analisar", {"arquivos": {"snort": {"nome": "a", "texto": FAST}}})
        self.assertEqual(st, 400)
        self.assertIn("cenários", json.loads(body)["erro"])


if __name__ == "__main__":
    unittest.main()
