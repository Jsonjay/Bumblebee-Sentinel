#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""大黄蜂哨兵 (Sentinel) —— 安全智能体入口。

    python run.py demo              # 靶场 + 智能体 + 攻击回放，一条命令看全链路
    python run.py serve             # 启动智能体与态势看板
    python run.py scan <日志文件>     # 离线分析一份访问日志
    python run.py check             # 环境自检
    python run.py rules             # 列出规则库
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentinel.agent import Agent                      # noqa: E402
from sentinel.config import Config                    # noqa: E402
from sentinel.detect import ALL_RULES                 # noqa: E402
from sentinel.models import SEVERITY_LABEL             # noqa: E402
from sentinel.response import is_admin                # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)

C = {
    "reset": "\033[0m", "b": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "cyan": "\033[36m",
}


def color(text: str, c: str) -> str:
    return f"{C.get(c, '')}{text}{C['reset']}" if sys.stdout.isatty() else text


def banner(title: str) -> None:
    print(color(f"\n{'═' * 74}\n  {title}\n{'═' * 74}", "cyan"))


def load_config(path: str | None) -> Config:
    path = path or os.path.join(BASE, "config.json")
    return Config.load(path if os.path.exists(path) else None)


# ------------------------------------------------------------------ 报告
def print_report(agent: Agent, top: int = 12) -> None:
    banner("检测结果")
    incidents = agent.store.recent_incidents(100)
    if not incidents:
        print("  没有产生任何事件单。")
    else:
        print(f"  {'严重度':<6} {'评分':>4}  {'攻击实体':<18} {'阶段':<26} {'研判':<8} 告警")
        print("  " + "─" * 84)
        for inc in incidents[:top]:
            v = (inc.get("verdict") or {}).get("verdict", "研判中")
            sev = inc.get("severity", "low")
            sc = {"critical": "red", "high": "red", "medium": "yellow", "low": "green"}.get(sev, "")
            chain = " → ".join(inc.get("kill_chain") or []) or "-"
            sev_label = color(f"{SEVERITY_LABEL.get(sev, sev):<6}", sc)
            print(f"  {sev_label} {inc.get('score', 0):>4}  "
                  f"{inc.get('entity', ''):<18} {chain:<26} {v:<8} {inc.get('alert_count', 0)}")

    banner("处置动作")
    actions = agent.store.recent_actions(60)
    if not actions:
        print("  没有执行任何处置动作。")
    for a in reversed(actions[:30]):
        mark = color("演练", "yellow") if a.get("dry_run") else (
            color("已执行", "green") if a.get("ok") else color("失败", "red"))
        print(f"  [{mark}] {a.get('action', ''):<14} → {a.get('target', '')[:44]:<44} "
              f"{str(a.get('result', ''))[:60]}")

    banner("统计")
    s = agent.status()
    st = s["store"]
    print(f"  原始事件 {st['events']}    告警 {st['alerts']}    事件单 {st['incidents']}    "
          f"处置动作 {st['actions']}    封禁 {st['blocks']}")
    print(f"  研判：大模型 {s['analyst']['llm']} 次 / 启发式 {s['analyst']['heuristic']} 次"
          f"    规则库 {s['rules']} 条    运行 {s['uptime']}s")
    for c in s["collectors"]:
        err = f"  ⚠ {c['last_error'][:60]}" if c.get("last_error") else ""
        print(f"  采集器 {c['name']:<8} {'运行中' if c['running'] else '未运行':<6} "
              f"产出 {c['emitted']:>5} 事件  错误 {c['errors']}{err}")


# ------------------------------------------------------------------ demo
def cmd_demo(args: argparse.Namespace) -> int:
    from sentinel.lab import Attacker, LabTarget, synth_pcap

    banner("大黄蜂哨兵 · 靶场演示")
    cfg = load_config(args.config)
    cfg.set("agent.db", "data/demo.db")
    if args.execute:
        cfg.set("response.dry_run", False)
        print(color("  ⚠ 已启用真实处置（--execute）：会真的改防火墙、杀进程、隔离文件！", "red"))
    else:
        cfg.set("response.dry_run", True)
        print(color("  处置为演练模式：会记录将要执行的动作，但不改系统。", "yellow"))
    if args.llm:
        cfg.set("brain.enabled", True)

    # 清理旧数据
    if os.path.exists(cfg.path("data/demo.db")):
        os.remove(cfg.path("data/demo.db"))
    shutil.rmtree(cfg.path("lab/webroot"), ignore_errors=True)

    target = LabTarget(root=cfg.path("lab"), port=args.target_port)
    target.reset()
    target.start()
    print(f"  靶场服务已启动： http://127.0.0.1:{args.target_port}")

    pcap = cfg.path("lab/captures/portscan.pcap")
    cfg.set("collectors.net.pcap_paths", [pcap])

    agent = Agent(cfg)
    agent.start()
    time.sleep(2.0)  # 等采集器建立基线

    banner("攻击回放")
    print(f"  ▶ {'离线抓包：端口扫描':<24} 源 192.0.2.80        SYN × 10 端口")
    synth_pcap(pcap)
    attacker = Attacker(port=args.target_port)
    attacker.run_all(delay=0.25, log=print)

    print("\n  等待检测与研判完成…")
    agent.bus.drain(timeout=8)
    for _ in range(20):
        time.sleep(0.5)
        if agent.stats["triage"] >= len(agent.correlator.all_open()) and agent.bus._queue.empty():
            break
    time.sleep(1.5)

    print_report(agent)

    if args.serve:
        start_dashboard(agent, cfg)
    else:
        print(color("\n  加 --serve 可同时打开态势看板；或运行 python run.py serve 单独启动。", "dim"))
    target.stop()
    agent.stop()
    return 0


# ------------------------------------------------------------------ serve
def start_dashboard(agent: Agent, cfg: Config) -> None:
    from sentinel.api import serve

    host = str(cfg.get("agent.listen_host", "127.0.0.1"))
    port = int(cfg.get("agent.listen_port", 8090))
    httpd = serve(agent, host, port)
    url = f"http://{host}:{port}"
    print(color(f"\n  态势看板： {url}", "green"))
    print(color("  Ctrl+C 退出\n", "dim"))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  正在停止…")
        httpd.shutdown()


def cmd_serve(args: argparse.Namespace) -> int:
    banner("大黄蜂哨兵 · 实时防护")
    cfg = load_config(args.config)
    if args.execute:
        cfg.set("response.dry_run", False)
        print(color("  ⚠ 已启用真实处置（--execute）", "red"))
    if args.llm:
        cfg.set("brain.enabled", True)
    agent = Agent(cfg)
    agent.start()
    print(f"  数据库：{cfg.path(str(cfg.get('agent.db')))}")
    for c in agent.collectors:
        print(f"  采集器 {c.name:<8} {'启用' if c.enabled else '关闭'}")
    start_dashboard(agent, cfg)
    agent.stop()
    return 0


# ------------------------------------------------------------------ scan
def cmd_scan(args: argparse.Namespace) -> int:
    """离线分析一份访问日志，不启动守护进程。"""
    from sentinel.collectors.web_log import WebLogCollector
    from sentinel.bus import Bus
    from sentinel.detect import AnomalyDetector, Correlator, RuleEngine
    from sentinel.store import Store

    banner(f"离线分析 {args.path}")
    cfg = load_config(args.config)
    cfg.set("agent.db", "data/scan.db")
    bus = Bus()
    col = WebLogCollector(cfg, bus)
    store = Store(cfg.path("data/scan.db"))
    engine = RuleEngine(ALL_RULES)
    anomaly = AnomalyDetector(cfg)
    corr = Correlator(cfg)
    count = 0
    with open(args.path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            ev = col.parse(line)
            if ev is None:
                continue
            count += 1
            store.save_event(ev)
            for al in engine.evaluate(ev) + anomaly.analyze(ev):
                store.save_alert(al)
                corr.ingest(al, ev)
    print(f"  解析 {count} 行日志，命中 {store.counts()['alerts']} 条告警，"
          f"聚合 {len(corr.all_open())} 个事件单\n")
    from sentinel.brain import Analyst
    analyst = Analyst(cfg)
    for inc in sorted(corr.all_open(), key=lambda i: -i.score):
        v = analyst.analyze(inc, [])
        chain = " → ".join(inc.kill_chain) or "-"
        print(f"  [{SEVERITY_LABEL.get(inc.severity, inc.severity)}] {inc.score:>3}  {inc.entity:<18} "
              f"{chain:<26} {v['verdict']:<6} {'、'.join(inc.tags[:4])}")
        if v.get("summary"):
            print(f"        {v['summary']}")
    return 0


# ------------------------------------------------------------------ check
def cmd_check(args: argparse.Namespace) -> int:
    banner("环境自检")
    cfg = load_config(args.config)
    ok = True

    def line(name: str, good: bool, note: str = "") -> None:
        nonlocal ok
        ok = ok and good
        print(f"  {color('✔', 'green') if good else color('✘', 'red')} {name:<22} {note}")

    line("Python", sys.version_info >= (3, 9), sys.version.split()[0])
    try:
        import psutil
        line("psutil", True, psutil.__version__)
    except ImportError:
        line("psutil", False, "未安装，进程与连接采集不可用：pip install psutil")
    line("管理员权限", is_admin(),
         "有权限，可真实封禁" if is_admin() else "无权限，封禁/杀进程只能演练")

    for name, tool in (("wevtutil", "wevtutil"), ("netsh", "netsh"), ("iptables", "iptables")):
        found = shutil.which(tool)
        if name == "iptables" and sys.platform != "linux":
            continue
        line(name, bool(found), found or "未找到")

    from sentinel.brain import Analyst
    an = Analyst(cfg)
    if an.usable:
        res = an.test()
        line("大模型研判", res.get("ok", False),
             f"{an.model} {res.get('latency_ms', '')}ms" if res.get("ok") else res.get("reason", ""))
    else:
        print(f"  {color('○', 'yellow')} {'大模型研判':<22} 未配置，使用启发式研判"
              f"（在 config.json 的 brain 段填 base_url / model / api_key 可开启）")

    line("处置模式", True, "演练（dry_run）" if cfg.get("response.dry_run") else "真实执行")
    print(f"\n  规则库 {len(ALL_RULES)} 条；数据库 {cfg.path(str(cfg.get('agent.db')))}")
    print(color("\n  自检通过" if ok else "\n  存在未就绪项，功能会相应降级但不影响运行", "green" if ok else "yellow"))
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    banner(f"规则库（{len(ALL_RULES)} 条）")
    for r in ALL_RULES:
        print(f"  {r.id:<10} {r.name:<22} {r.source:<6} {r.score:>3}  {r.mitre or '-':<12} "
              f"{'、'.join(r.tags)}")
    return 0


# ------------------------------------------------------------------ main
def main() -> int:
    p = argparse.ArgumentParser(description="大黄蜂哨兵 · 安全智能体")
    p.add_argument("--config", help="配置文件路径（默认 config.json）")
    sub = p.add_subparsers(dest="cmd")

    d = sub.add_parser("demo", help="靶场演示：攻击回放 + 检测 + 响应")
    d.add_argument("--serve", action="store_true", help="结束后保持看板运行")
    d.add_argument("--execute", action="store_true", help="真实执行处置动作（危险）")
    d.add_argument("--llm", action="store_true", help="启用大模型研判")
    d.add_argument("--target-port", type=int, default=8099)
    d.set_defaults(func=cmd_demo)

    s = sub.add_parser("serve", help="启动智能体与态势看板")
    s.add_argument("--execute", action="store_true", help="真实执行处置动作（危险）")
    s.add_argument("--llm", action="store_true", help="启用大模型研判")
    s.set_defaults(func=cmd_serve)

    sc = sub.add_parser("scan", help="离线分析一份访问日志")
    sc.add_argument("path")
    sc.set_defaults(func=cmd_scan)

    c = sub.add_parser("check", help="环境自检")
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("rules", help="列出规则库")
    r.set_defaults(func=cmd_rules)

    args = p.parse_args()
    if not getattr(args, "cmd", None):
        p.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
