"""核心逻辑单元测试：python -m unittest discover -s tests -v"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel.brain import Analyst                      # noqa: E402
from sentinel.collectors.web_log import WebLogCollector, parse_clf_time  # noqa: E402
from sentinel.config import Config                      # noqa: E402
from sentinel.detect import (ALL_RULES, AnomalyDetector, Correlator,  # noqa: E402
                             RuleEngine)
from sentinel.detect.rules_lib import HIGH_RISK_PORTS   # noqa: E402
from sentinel.lab.attacker import synth_pcap            # noqa: E402
from sentinel.collectors.net import parse_pcap          # noqa: E402
from sentinel.models import Event, severity_from_score  # noqa: E402
from sentinel.response import Firewall, ProcessGuard, Quarantine  # noqa: E402
from sentinel.store import Store                        # noqa: E402


def web_event(**kw) -> Event:
    fields = {"src_ip": "203.0.113.9", "method": "GET", "path": "/", "query": "",
              "decoded": "", "status": 200, "ua": "Mozilla/5.0 Chrome/125"}
    fields.update(kw)
    return Event(source="web", kind="http_request", fields=fields)


class TestWebLogParser(unittest.TestCase):
    def setUp(self) -> None:
        self.col = WebLogCollector(Config(), None)  # type: ignore[arg-type]

    def test_combined(self) -> None:
        line = ('203.0.113.9 - - [27/Dec/2026:20:30:01 +0800] '
                '"GET /product?id=1%27 HTTP/1.1" 500 512 "-" "sqlmap/1.7"')
        ev = self.col.parse(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.get("src_ip"), "203.0.113.9")
        self.assertEqual(ev.get("status"), 500)
        self.assertEqual(ev.get("path"), "/product")
        self.assertIn("'", ev.get("decoded"))
        self.assertEqual(ev.get("ua"), "sqlmap/1.7")

    def test_clf_time(self) -> None:
        ts = parse_clf_time("27/Dec/2026:20:30:01 +0800")
        self.assertIsInstance(ts, float)
        self.assertGreater(ts, 1_700_000_000)

    def test_json_line(self) -> None:
        ev = self.col.parse('{"ip":"1.2.3.4","method":"POST","uri":"/login?x=1",'
                            '"status":401,"ua":"curl/8"}')
        self.assertEqual(ev.get("method"), "POST")
        self.assertEqual(ev.get("path"), "/login")
        self.assertEqual(ev.get("query"), "x=1")

    def test_iis(self) -> None:
        self.col.parse("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query "
                       "sc-status cs(User-Agent)")
        ev = self.col.parse("2026-12-27 20:30:01 203.0.113.5 GET /admin.aspx id=1 404 curl/8")
        self.assertEqual(ev.get("src_ip"), "203.0.113.5")
        self.assertEqual(ev.get("status"), 404)
        self.assertEqual(ev.get("ua"), "curl/8")

    def test_garbage_ignored(self) -> None:
        self.assertIsNone(self.col.parse("这不是一行日志"))
        self.assertIsNone(self.col.parse(""))


class TestRuleEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RuleEngine(ALL_RULES)

    def _ids(self, ev: Event) -> set:
        return {a.rule_id for a in self.engine.evaluate(ev)}

    def test_sqli(self) -> None:
        ev = web_event(path="/product", query="id=1 UNION SELECT username,password FROM users",
                       decoded="1 UNION SELECT username,password FROM users")
        self.assertIn("WEB-001", self._ids(ev))

    def test_xss(self) -> None:
        ev = web_event(path="/search", query="q=<script>alert(1)</script>",
                       decoded="<script>alert(1)</script>")
        self.assertIn("WEB-002", self._ids(ev))

    def test_cmd_injection(self) -> None:
        ev = web_event(path="/ping", query="host=127.0.0.1;cat /etc/passwd",
                       decoded="127.0.0.1;cat /etc/passwd")
        self.assertIn("WEB-003", self._ids(ev))

    def test_sensitive_file(self) -> None:
        self.assertIn("WEB-005", self._ids(web_event(path="/.env", status=404)))

    def test_scanner_ua(self) -> None:
        self.assertIn("WEB-009", self._ids(web_event(ua="sqlmap/1.7")))

    def test_webshell_access(self) -> None:
        ev = web_event(path="/uploads/shell.jsp", query="cmd=whoami", decoded="cmd=whoami")
        self.assertIn("WEB-007", self._ids(ev))

    def test_benign_no_alert(self) -> None:
        ev = web_event(path="/product", query="id=42", decoded="42")
        self.assertEqual(self._ids(ev), set())

    def test_host_webshell_drop(self) -> None:
        ev = Event(source="host", kind="file_write",
                   fields={"path": "/var/www/html/shell.jsp", "file_name": "shell.jsp",
                           "ext": ".jsp", "entity": "/var/www/html/shell.jsp"})
        self.assertIn("HOST-008", self._ids(ev))

    def test_host_mimikatz(self) -> None:
        ev = Event(source="host", kind="process_start",
                   fields={"process_name": "mimikatz.exe", "cmdline": "mimikatz.exe sekurlsa::logonpasswords",
                           "entity": "mimikatz.exe"})
        ids = self._ids(ev)
        self.assertIn("HOST-001", ids)
        self.assertIn("HOST-004", ids)

    def test_high_risk_port(self) -> None:
        ev = Event(source="net", kind="conn",
                   fields={"src_ip": "203.0.113.9", "dst_ip": "10.0.0.1", "dst_port": 3389,
                           "direction": "inbound", "entity": "203.0.113.9"})
        self.assertIn("NET-001", self._ids(ev))
        self.assertIn(3389, HIGH_RISK_PORTS)

    def test_rule_count(self) -> None:
        self.assertGreaterEqual(len(ALL_RULES), 30)


class TestAnomaly(unittest.TestCase):
    def setUp(self) -> None:
        self.ano = AnomalyDetector(Config())

    def test_brute_force(self) -> None:
        alerts = []
        for i in range(8):
            ev = Event(source="auth", kind="login_fail",
                       fields={"src_ip": "198.51.100.30", "user": "admin",
                               "entity": "198.51.100.30"})
            alerts += self.ano.analyze(ev)
        self.assertTrue(any(a.rule_id == "ANO-005" for a in alerts))

    def test_credential_stuffing_success(self) -> None:
        for _ in range(8):
            self.ano.analyze(Event(source="auth", kind="login_fail",
                                   fields={"src_ip": "198.51.100.30", "user": "demo",
                                           "entity": "198.51.100.30"}))
        alerts = self.ano.analyze(Event(source="auth", kind="login_ok",
                                        fields={"src_ip": "198.51.100.30", "user": "demo",
                                                "entity": "198.51.100.30"}))
        self.assertTrue(any(a.rule_id == "ANO-007" for a in alerts))

    def test_port_scan(self) -> None:
        alerts = []
        for p in range(8000, 8010):
            alerts += self.ano.analyze(Event(source="net", kind="packet",
                                             fields={"src_ip": "192.0.2.80", "dst_port": p,
                                                     "entity": "192.0.2.80"}))
        self.assertTrue(any(a.rule_id == "ANO-008" for a in alerts))

    def test_dir_enumeration(self) -> None:
        alerts = []
        for i in range(12):
            alerts += self.ano.analyze(web_event(src_ip="203.0.113.10",
                                                 path=f"/probe{i}", status=404))
        self.assertTrue(any(a.rule_id == "ANO-002" for a in alerts))

    def test_benign_no_anomaly(self) -> None:
        for _ in range(5):
            self.assertEqual(self.ano.analyze(web_event(path="/product", query="id=1")), [])


class TestCorrelator(unittest.TestCase):
    def setUp(self) -> None:
        self.corr = Correlator(Config())
        self.engine = RuleEngine(ALL_RULES)

    def _feed(self, ev: Event) -> None:
        for a in self.engine.evaluate(ev):
            self.corr.ingest(a, ev)

    def test_multi_stage_escalation(self) -> None:
        self._feed(web_event(src_ip="203.0.113.9", path="/.env", status=404))
        self._feed(web_event(src_ip="203.0.113.9", path="/product",
                             query="id=1 UNION SELECT a,b FROM users",
                             decoded="1 UNION SELECT a,b FROM users", ua="sqlmap/1.7"))
        inc = self.corr.get("203.0.113.9")
        self.assertIsNotNone(inc)
        self.assertIn("初始访问", inc.kill_chain)
        self.assertIn("侦察", inc.kill_chain)
        self.assertGreaterEqual(inc.score, 80)
        self.assertEqual(inc.severity, "critical")

    def test_recon_only_capped(self) -> None:
        for i in range(10):
            self._feed(web_event(src_ip="203.0.113.10", path=f"/admin{i}", status=404,
                                 ua="Nuclei/3.1"))
        inc = self.corr.get("203.0.113.10")
        self.assertEqual(inc.kill_chain, ["侦察"])
        self.assertLessEqual(inc.score, 75)  # 纯侦察封顶，不会被抬到严重

    def test_severity_mapping(self) -> None:
        self.assertEqual(severity_from_score(85), "critical")
        self.assertEqual(severity_from_score(65), "high")
        self.assertEqual(severity_from_score(45), "medium")
        self.assertEqual(severity_from_score(10), "low")


class TestPcap(unittest.TestCase):
    def test_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scan.pcap")
            synth_pcap(path, src_ip="192.0.2.80", ports=[22, 80, 443])
            pkts = list(parse_pcap(path))
            self.assertEqual(len(pkts), 3)
            self.assertEqual(pkts[0]["src_ip"], "192.0.2.80")
            self.assertEqual({p["dst_port"] for p in pkts}, {22, 80, 443})
            self.assertIn("SYN", pkts[0]["flag_names"])

    def test_invalid_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.pcap")
            with open(path, "wb") as f:
                f.write(b"not a pcap file at all")
            with self.assertRaises(ValueError):
                list(parse_pcap(path))


class TestResponse(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config({"response": {"dry_run": True,
                                        "quarantine_dir": os.path.join(self.tmp.name, "q")}})
        self.store = Store(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_whitelist_protects_loopback(self) -> None:
        fw = Firewall(self.cfg, self.store)
        for ip in ("127.0.0.1", "::1", "0.0.0.0", "localhost"):
            res = fw.block(ip, 60, "test")
            self.assertTrue(res.get("skipped"), f"{ip} 应当被白名单保护")
        self.assertFalse(self.store.is_blocked("127.0.0.1"))

    def test_dry_run_block_does_not_touch_system(self) -> None:
        fw = Firewall(self.cfg, self.store)
        res = fw.block("203.0.113.9", 60, "test", "inc_x")
        self.assertTrue(res["ok"])
        self.assertTrue(res["dry_run"])
        self.assertTrue(self.store.is_blocked("203.0.113.9"))
        fw.unblock("203.0.113.9")
        self.assertFalse(self.store.is_blocked("203.0.113.9"))

    def test_invalid_ip_rejected(self) -> None:
        fw = Firewall(self.cfg, self.store)
        self.assertTrue(fw.block("not-an-ip", 60, "x").get("skipped"))

    def test_protected_process_not_killed(self) -> None:
        guard = ProcessGuard(self.cfg)
        for name in ("lsass.exe", "svchost.exe", "system"):
            res = guard.kill(1234, name, f"C:\\Windows\\System32\\{name}")
            self.assertTrue(res.get("skipped"), f"{name} 不应被终止")

    def test_quarantine_dry_run_keeps_file(self) -> None:
        q = Quarantine(self.cfg)
        path = os.path.join(self.tmp.name, "shell.jsp")
        with open(path, "w", encoding="utf-8") as f:
            f.write("<% evil %>")
        res = q.isolate(path, "test")
        self.assertTrue(res["ok"])
        self.assertTrue(res["dry_run"])
        self.assertTrue(os.path.exists(path), "演练模式不能动原文件")


class TestAnalyst(unittest.TestCase):
    def setUp(self) -> None:
        self.analyst = Analyst(Config())
        self.corr = Correlator(Config())
        self.engine = RuleEngine(ALL_RULES)

    def _incident(self, events) -> object:
        for ev in events:
            for a in self.engine.evaluate(ev):
                self.corr.ingest(a, ev)
        return next(iter(self.corr.all_open()))

    def test_real_attack(self) -> None:
        inc = self._incident([
            web_event(src_ip="203.0.113.9", path="/product",
                      query="id=1 UNION SELECT a,b FROM users",
                      decoded="1 UNION SELECT a,b FROM users"),
        ])
        v = self.analyst.analyze(inc, [])
        self.assertEqual(v["verdict"], "真实攻击")
        self.assertTrue(v["block_recommended"])
        self.assertEqual(v["analyst"], "heuristic")

    def test_recon_is_suspect_not_real(self) -> None:
        inc = self._incident([web_event(src_ip="203.0.113.10", path="/.env", status=404)])
        v = self.analyst.analyze(inc, [])
        self.assertEqual(v["verdict"], "疑似攻击")
        self.assertFalse(v["block_recommended"])

    def test_no_llm_no_crash(self) -> None:
        self.assertFalse(self.analyst.usable)
        self.assertIn("ok", self.analyst.test())

    def test_parse_takes_first_json_object(self) -> None:
        """模型偶尔会把 JSON 吐两遍，raw_decode 只取第一个对象。"""
        raw = '{"verdict":"真实攻击","confidence":90}{"verdict":"误报","confidence":10}'
        v = Analyst._parse(raw)
        self.assertEqual(v["verdict"], "真实攻击")
        self.assertEqual(v["confidence"], 90)

    def test_parse_fenced_with_chatter(self) -> None:
        raw = '研判如下：\n```json\n{"verdict":"疑似攻击","confidence":55}\n```\n以上。'
        v = Analyst._parse(raw)
        self.assertEqual(v["verdict"], "疑似攻击")
        self.assertEqual(v["confidence"], 55)

    def test_llm_retry_once_on_bad_json(self) -> None:
        cfg = Config({"brain": {"enabled": True, "base_url": "http://127.0.0.1:9/v1",
                                "model": "fake", "min_score": 0, "max_per_minute": 60}})
        analyst = Analyst(cfg)
        calls = []

        def fake(prompt: str) -> str:
            calls.append(prompt)
            if len(calls) == 1:
                return '{"verdict": "真实攻击"  <- 少了个逗号'   # 坏 JSON
            return '{"verdict": "真实攻击", "confidence": 88}'

        analyst._call_llm = fake  # type: ignore[method-assign]
        inc = self._incident([
            web_event(src_ip="203.0.113.9", path="/product",
                      query="id=1 UNION SELECT a,b FROM users",
                      decoded="1 UNION SELECT a,b FROM users"),
        ])
        v = analyst.analyze(inc, [])
        self.assertEqual(v["analyst"], "llm")
        self.assertEqual(v["verdict"], "真实攻击")
        self.assertEqual(len(calls), 2)

    def test_llm_failure_keeps_previous_verdict(self) -> None:
        """复研判失败（模型抽风/限流）时不能用启发式把上一次的模型结论降级。"""
        cfg = Config({"brain": {"enabled": True, "base_url": "http://127.0.0.1:9/v1",
                                "model": "fake", "min_score": 0, "max_per_minute": 60}})
        analyst = Analyst(cfg)
        inc = self._incident([
            web_event(src_ip="203.0.113.9", path="/product",
                      query="id=1 UNION SELECT a,b FROM users",
                      decoded="1 UNION SELECT a,b FROM users"),
        ])
        analyst._cache[inc.id] = {"verdict": "真实攻击", "confidence": 90, "analyst": "llm"}
        analyst._cached_score[inc.id] = 0          # 评分差距 > 15 → 强制复研判
        analyst._call_llm = lambda prompt: "完全不是 JSON"  # type: ignore[method-assign]
        v = analyst.analyze(inc, [])
        self.assertEqual(v["verdict"], "真实攻击")
        self.assertEqual(v["analyst"], "llm")
        self.assertEqual(analyst.stats["errors"], 1)


class TestLabTarget(unittest.TestCase):
    def test_health_ok(self) -> None:
        """/health 之前把 content-type 当第三个参数传进 _finish，会 500 + traceback。"""
        import urllib.request

        from sentinel.lab.target import LabTarget

        with tempfile.TemporaryDirectory() as d:
            target = LabTarget(root=d, port=0, scan_ports=[0])
            target.start()
            try:
                port = target._httpd.server_address[1]  # noqa: SLF001
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.read().decode(), "ok")
                    self.assertIn("text/plain", r.headers.get("Content-Type", ""))
            finally:
                target.stop()


class TestEndToEnd(unittest.TestCase):
    """不启动线程，直接把事件喂进 Agent，验证整条流水线。"""

    def test_pipeline(self) -> None:
        from sentinel.agent import Agent

        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        try:
            cfg = Config({
                "agent": {"db": os.path.join(tmp.name, "e2e.db")},
                "response": {"dry_run": True,
                             "quarantine_dir": os.path.join(tmp.name, "q")},
                "notify": {"console": False},
                "collectors": {k: {"enabled": False} for k in
                               ("web_log", "host", "auth", "net")},
            })
            agent = Agent(cfg)
            for ev in [
                web_event(src_ip="203.0.113.9", path="/.env", status=404, ua="Nuclei/3.1"),
                web_event(src_ip="203.0.113.9", path="/product",
                          query="id=1 UNION SELECT username,password FROM users",
                          decoded="1 UNION SELECT username,password FROM users"),
            ]:
                agent.ingest(ev)
            incs = agent.store.recent_incidents(10)
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["entity"], "203.0.113.9")
            self.assertIn("初始访问", incs[0]["kill_chain"])
            # 等待异步研判与处置落库（研判是异步的，要等到真正出现封禁动作）
            import time
            for _ in range(60):
                if any(a["action"] == "block_ip" for a in agent.store.recent_actions(20)):
                    break
                time.sleep(0.1)
            actions = agent.store.recent_actions(20)
            self.assertTrue(any(a["action"] == "block_ip" for a in actions))
            self.assertTrue(all(a["dry_run"] for a in actions if a["action"] == "block_ip"))
            agent.stop()
            agent._executor.shutdown(wait=True)  # noqa: SLF001  等研判线程收尾再关库
            agent.store.close()
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
