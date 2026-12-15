"""Testes do Cyber Predict — motor, priorização, feeds, coletor e CLI."""

import io
import json
import math
import os
import tempfile
import unittest
from datetime import datetime, timezone

from cyber_predict.collectors import analyze_headers, scan_domain, tls_days_remaining, validate_domain
from cyber_predict.engine import assess
from cyber_predict.feeds import enrich, load_epss, load_inventory, load_kev
from cyber_predict.cli import main as cli_main
from cyber_predict.report import to_json, to_markdown
from cyber_predict.vuln import VulnItem, prioritize, prioritize_one


class TestEngine(unittest.TestCase):
    def test_empty_is_low(self):
        a = assess({})
        self.assertEqual((a.score, a.level, a.confidence), (0, "BAIXO", "baixa"))

    def test_critical_signals(self):
        a = assess({"mfa_absent": True, "kev_exposed": True,
                    "backup_untested": True, "admin_port_open": True})
        self.assertGreaterEqual(a.score, 50)
        self.assertEqual(a.findings[0].weight, 18)

    def test_false_and_unknown_do_not_fire(self):
        self.assertEqual(assess({"mfa_absent": False}).score, 0)
        self.assertEqual(assess({"desconhecido": True}).score, 0)

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            assess([])


class TestVulnPriority(unittest.TestCase):
    def test_kev_exposed_is_p0(self):
        p = prioritize_one(VulnItem("CVE-2026-0001", kev=True, exposed=True))
        self.assertEqual((p.tier, p.sla_days), ("P0", 3))
        self.assertGreater(p.breakdown["kev"], 0)

    def test_high_epss_exposed_is_p1(self):
        p = prioritize_one(VulnItem("CVE-2026-0002", epss=0.20, exposed=True))
        self.assertEqual(p.tier, "P1")

    def test_quiet_internal_is_p3(self):
        p = prioritize_one(VulnItem("CVE-2026-0003", epss=0.001, cvss=4.0))
        self.assertEqual(p.tier, "P3")

    def test_ordering_p0_before_p3(self):
        ranked = prioritize([
            VulnItem("CVE-2026-0003", epss=0.001),
            VulnItem("CVE-2026-0001", kev=True, exposed=True),
        ])
        self.assertEqual(ranked[0].cve, "CVE-2026-0001")

    def test_invalid_ranges(self):
        with self.assertRaises(ValueError):
            prioritize_one(VulnItem("CVE-X", epss=1.5))
        with self.assertRaises(ValueError):
            prioritize_one(VulnItem("CVE-X", criticality=9))


class TestFeeds(unittest.TestCase):
    def _tmp(self, name, content):
        fd, path = tempfile.mkstemp(suffix=name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        self.addCleanup(os.unlink, path)
        return path

    def test_inventory_csv_and_enrich(self):
        inv = self._tmp(".csv",
                        "cve,asset,exposed,criticality\nCVE-2026-0001,portal,true,5\n")
        kev = self._tmp(".json", json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2026-0001", "knownRansomwareCampaignUse": "Known",
             "dueDate": "2026-12-20"}]}))
        epss = self._tmp(".csv", "#model_version:v4\ncve,epss,percentile\nCVE-2026-0001,0.42,0.99\n")
        items = enrich(load_inventory(inv), kev=load_kev(kev), epss=load_epss(epss))
        self.assertTrue(items[0].kev and items[0].kev_ransomware)
        self.assertEqual(items[0].epss, 0.42)
        self.assertEqual(prioritize(items)[0].tier, "P0")


class TestCollectors(unittest.TestCase):
    def test_headers_missing(self):
        titles = [f["title"] for f in analyze_headers({"Server": "Apache/2.4"})]
        self.assertTrue(any("HSTS" in t for t in titles))
        self.assertTrue(any("Server" in t for t in titles))

    def test_headers_ok_with_csp_frame_ancestors(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        self.assertEqual(analyze_headers(headers), [])

    def test_tls_days(self):
        now = datetime(2026, 12, 15, tzinfo=timezone.utc)
        self.assertEqual(tls_days_remaining("Dec 25 00:00:00 2026 GMT", now), 10)

    def test_scan_requires_authorization(self):
        with self.assertRaises(PermissionError):
            scan_domain("example.com", authorized=False)

    def test_invalid_domain(self):
        with self.assertRaises(ValueError):
            validate_domain("não é domínio")


class TestValidacaoEntrada(unittest.TestCase):
    def test_sinal_tipo_errado_recusado(self):
        with self.assertRaises(ValueError):
            assess({"mfa_absent": "sim"})

    def test_numero_nao_finito_recusado(self):
        with self.assertRaises(ValueError):
            prioritize_one(VulnItem("CVE-2026-0009", epss=math.nan))
        with self.assertRaises(ValueError):
            prioritize_one(VulnItem("CVE-2026-0009", epss_percentile=1.5))

    def test_dominio_ip_e_interno_recusados(self):
        for domain in ("127.0.0.1", "localhost", "servidor.local", "10.0.0.5"):
            with self.assertRaises(ValueError):
                validate_domain(domain)

    def test_server_header_sanitizado(self):
        findings = analyze_headers({"Server": "Apache\r\nX-Injetado: 1"})
        server = [f for f in findings if f["header"] == "server"][0]
        self.assertNotIn("\r", server["title"])
        self.assertNotIn("\n", server["title"])


class TestRelatorioECli(unittest.TestCase):
    def test_relatorio_marca_cyber_predict(self):
        a = assess({"mfa_absent": True})
        self.assertIn("Cyber Predict", to_markdown(a))
        payload = json.loads(to_json(a))
        self.assertEqual(payload["ferramenta"], "Cyber Predict")
        self.assertEqual(payload["avaliacao"]["score"], 18)

    def test_cli_demo_e_comando_pt(self):
        import contextlib
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli_main(["--demo"]), 0)
        self.assertIn("72/100 (ALTO)", out.getvalue())

    def test_cli_version(self):
        import contextlib
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli_main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("Cyber Predict", out.getvalue())

    def test_cli_arquivo_inexistente(self):
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli_main(["avaliar", "nao-existe.json"]), 2)

    def test_compatibilidade_nome_antigo(self):
        from dexx_predict.engine import assess as assess_antigo
        self.assertEqual(assess_antigo({"mfa_absent": True}).score, 18)


if __name__ == "__main__":
    unittest.main()
