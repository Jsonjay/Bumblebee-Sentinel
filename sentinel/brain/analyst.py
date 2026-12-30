"""研判层：把事件单交给大模型做定性、归因与处置建议。

设计原则：
1. 不在检测热路径上——研判是异步的，检测和告警不等模型。
2. 零依赖——用 urllib 直连任何 OpenAI 兼容接口（OpenAI / DeepSeek / 通义 / 本地 Ollama / vLLM）。
3. 必须能降级——没配模型、限流、超时、网络不通时，自动切到启发式研判，系统照常工作。
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from ..config import Config
from ..models import Incident

SYSTEM_PROMPT = """你是一名资深安全运营分析师（SOC Analyst）。你会收到一份"安全事件单"，
里面是同一个攻击实体在短时间内触发的一组告警和原始事件证据。

请判断这是否是一次真实攻击，并给出处置建议。你必须只输出一个 JSON 对象，不要输出任何
多余文字、不要用 Markdown 代码块。JSON 结构如下：

{
  "verdict": "真实攻击 | 疑似攻击 | 误报",
  "confidence": 0-100 的整数,
  "severity": "critical | high | medium | low",
  "attack_type": "一句话概括攻击类型，如 SQL注入导致的数据窃取",
  "kill_chain": ["侦察", "初始访问", "执行", "凭据访问", "持久化", "权限提升", "横向移动", "命令控制", "数据渗出", "影响"],
  "summary": "两三句话说明发生了什么、依据是什么",
  "recommendations": ["具体可执行的处置建议，3-5 条"],
  "iocs": ["失陷指标，如 IP、路径、进程名"],
  "block_recommended": true 或 false
}

判断依据：关注多条告警之间是否构成因果链、载荷是否具备真实攻击意图、是否存在正常业务
误用的可能（例如内部扫描器、监控探针、合法运维命令）。如果证据不足，倾向于"疑似攻击"
而不是"误报"。"""

USER_TEMPLATE = """事件单编号：{id}
攻击实体：{entity}（类型：{entity_type}）
聚合评分：{score}/100（{severity}）
持续时间：{duration:.0f} 秒
命中标签：{tags}
攻击阶段：{kill_chain}
告警数：{alert_count}，涉及原始事件数：{event_count}

告警明细（按时间排序）：
{alerts}

原始事件证据抽样：
{evidence}

请输出 JSON。"""


class Analyst:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.enabled = bool(cfg.get("brain.enabled", False))
        self.base_url = str(cfg.get("brain.base_url", "")).rstrip("/")
        self.api_key = str(cfg.get("brain.api_key", ""))
        self.model = str(cfg.get("brain.model", ""))
        self.timeout = float(cfg.get("brain.timeout", 25))
        self.max_per_minute = int(cfg.get("brain.max_per_minute", 6))
        self.min_score = int(cfg.get("brain.min_score", 55))
        self.max_evidence = int(cfg.get("brain.max_evidence", 12))

        self._lock = threading.Lock()
        self._calls: Deque[float] = deque()
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._cached_score: Dict[str, int] = {}
        self._heur_seen: set = set()
        self.stats = {"llm": 0, "heuristic": 0, "skipped": 0, "errors": 0}
        self.last_error = ""

    @property
    def usable(self) -> bool:
        return bool(self.enabled and self.base_url and self.model)

    # ------------------------------------------------------------------
    def analyze(self, inc: Incident, evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
        """返回研判结论。永不抛异常。"""
        with self._lock:
            cached = self._cache.get(inc.id)
            prev_score = self._cached_score.get(inc.id, -99)
        if cached and abs(inc.score - prev_score) < 15:
            return cached
        if inc.score < self.min_score:
            self.stats["skipped"] += 1
            return self._heuristic(inc, reason="评分低于研判阈值")
        if not self.usable:
            return self._heuristic(inc, reason="未配置大模型")
        if not self._allow():
            if cached:
                return cached
            return self._heuristic(inc, reason="触发调用频率限制")

        prompt = self._build_prompt(inc, evidence)
        try:
            verdict = self._ask(prompt)
            verdict["analyst"] = "llm"
            verdict["model"] = self.model
            verdict["analyzed_at"] = time.time()
            self.stats["llm"] += 1
        except Exception as exc:  # noqa: BLE001
            self.stats["errors"] += 1
            self.last_error = f"{type(exc).__name__}: {exc}"
            # 复研判（评分变化触发）失败时保留上一次成功的模型结论，
            # 不要用启发式把它降级掉（否则已封禁的事件单会出现「真实攻击 → 疑似攻击 55%」）
            if cached:
                return cached
            return self._heuristic(inc, reason=f"模型调用失败（{type(exc).__name__}）")

        with self._lock:
            self._cache[inc.id] = verdict
            self._cached_score[inc.id] = inc.score
        return verdict

    # ------------------------------------------------------------------
    def _ask(self, prompt: str) -> Dict[str, Any]:
        """调一次模型并解析结论。模型偶尔会重复输出两段 JSON 或返回截断内容，
        解析失败时补充提示再要一次（只重试一次，仍受限流约束）。"""
        raw = self._call_llm(prompt)
        try:
            return self._parse(raw)
        except (ValueError, json.JSONDecodeError):
            if not self._allow():
                raise
            raw = self._call_llm(prompt + "\n注意：只输出一个 JSON 对象，不要重复输出、不要截断。")
            return self._parse(raw)

    def _allow(self) -> bool:
        now = time.time()
        with self._lock:
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            if len(self._calls) >= self.max_per_minute:
                return False
            self._calls.append(now)
        return True

    def _build_prompt(self, inc: Incident, evidence: List[Dict[str, Any]]) -> str:
        alerts = []
        for a in sorted(inc.alerts, key=lambda x: x.ts)[:25]:
            alerts.append(
                f"- [{a.rule_id}] {a.rule_name} | 分数 {a.score} | 来源 {a.source} "
                f"| MITRE {a.mitre or '-'} | 证据: {a.evidence or a.desc}"
            )
        ev_lines = []
        for e in evidence[: self.max_evidence]:
            f = e.get("fields", {})
            brief = {k: v for k, v in f.items() if k in (
                "src_ip", "method", "path", "query", "status", "ua", "user",
                "process_name", "cmdline", "file_name", "path", "dst_port",
                "flag_names", "reason",
            )}
            ev_lines.append(f"- {e.get('kind')} @ {time.strftime('%H:%M:%S', time.localtime(e.get('ts', 0)))}: "
                            f"{json.dumps(brief, ensure_ascii=False)}")
        return USER_TEMPLATE.format(
            id=inc.id, entity=inc.entity, entity_type=inc.entity_type,
            score=inc.score, severity=inc.severity,
            duration=max(0.0, inc.last_ts - inc.first_ts),
            tags="、".join(inc.tags) or "-",
            kill_chain=" → ".join(inc.kill_chain) or "-",
            alert_count=len(inc.alerts), event_count=len(inc.event_ids),
            alerts="\n".join(alerts) or "-",
            evidence="\n".join(ev_lines) or "-",
        )

    def _call_llm(self, prompt: str) -> str:
        url = f"{self.base_url}/chat/completions"
        body = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
            "max_tokens": 900,
        }).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        return payload["choices"][0]["message"]["content"]

    @staticmethod
    def _parse(raw: str) -> Dict[str, Any]:
        text = raw.strip()
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()
        start = text.find("{")
        if start == -1:
            raise ValueError("模型未返回 JSON")
        # raw_decode 只吃第一个完整对象：模型把 JSON 吐两遍 / 后面还挂着废话时也能解析
        data, _end = json.JSONDecoder().raw_decode(text, start)
        verdict = str(data.get("verdict", "疑似攻击"))
        if verdict not in ("真实攻击", "疑似攻击", "误报"):
            verdict = "疑似攻击"
        try:
            confidence = int(data.get("confidence", 60))
        except (TypeError, ValueError):
            confidence = 60
        return {
            "verdict": verdict,
            "confidence": max(0, min(100, confidence)),
            "severity": str(data.get("severity", "medium")),
            "attack_type": str(data.get("attack_type", ""))[:120],
            "kill_chain": [str(s) for s in (data.get("kill_chain") or [])][:10],
            "summary": str(data.get("summary", ""))[:600],
            "recommendations": [str(r)[:200] for r in (data.get("recommendations") or [])][:6],
            "iocs": [str(i)[:160] for i in (data.get("iocs") or [])][:10],
            "block_recommended": bool(data.get("block_recommended", False)),
        }

    # ------------------------------------------------------------------
    def _heuristic(self, inc: Incident, reason: str = "") -> Dict[str, Any]:
        """无模型时的兜底研判：基于评分、攻击阶段跨度和规则置信度定性。

        启发式研判是纯内存计算，不需要缓存——每次事件单更新都重新定性，
        这样评分上升后结论能跟着升级（LLM 路径才有缓存，因为要花钱）。
        """
        with self._lock:
            if inc.id not in self._heur_seen:
                self._heur_seen.add(inc.id)
                self.stats["heuristic"] += 1
        stages = len(inc.kill_chain)
        top = sorted(inc.alerts, key=lambda a: -a.score)[:3]
        names = "、".join(dict.fromkeys(a.rule_name for a in top))
        # 只有出现实质入侵阶段（不只是侦察）才定性为真实攻击
        substantive = bool(set(inc.kill_chain) - {"侦察"})
        if substantive and (inc.score >= 80 or (inc.score >= 70 and stages >= 2)):
            verdict, confidence = "真实攻击", min(92, 60 + inc.score // 5 + stages * 3)
        elif inc.score >= 45:
            verdict, confidence = "疑似攻击", 55
        else:
            verdict, confidence = "疑似攻击", 35

        recs: List[str] = []
        tags = set(inc.tags)
        if any(t in tags for t in ("SQL注入", "命令注入", "XSS", "文件包含", "SSRF", "反序列化")):
            recs.append("核查受影响接口的输入校验与参数化查询，修复对应漏洞")
        if "Webshell" in tags:
            recs.append("立即隔离并取证 Web 目录中的可疑脚本，排查是否已被植入后门")
        if any(t in tags for t in ("暴力破解", "弱口令", "账号失陷")):
            recs.append("重置受影响账号口令，启用多因素认证并检查登录来源")
        if any(t in tags for t in ("扫描", "目录扫描", "端口扫描", "扫描器")):
            recs.append("确认该来源是否为已知扫描器或监控探针，若否则限制其访问")
        if inc.entity_type == "ip":
            recs.append(f"在边界防火墙对 {inc.entity} 实施临时封禁并持续观察")
        if not recs:
            recs.append("持续观察该实体的后续行为，必要时人工介入核查")

        result = {
            "verdict": verdict,
            "confidence": confidence,
            "severity": inc.severity,
            "attack_type": names or "异常行为",
            "kill_chain": list(inc.kill_chain),
            "summary": (
                f"实体 {inc.entity} 在 {max(0, inc.last_ts - inc.first_ts):.0f} 秒内触发 "
                f"{len(inc.alerts)} 条告警，主要为 {names}，"
                f"覆盖 {stages} 个攻击阶段，综合评分 {inc.score}。"
                + (f"（未启用模型研判：{reason}）" if reason else "")
            ),
            "recommendations": recs[:5],
            "iocs": [inc.entity] + [a.evidence for a in top if a.evidence][:4],
            "block_recommended": verdict == "真实攻击" and inc.entity_type == "ip",
            "analyst": "heuristic",
            "model": "",
            "analyzed_at": time.time(),
        }
        return result

    # ------------------------------------------------------------------
    def test(self) -> Dict[str, Any]:
        """连通性自检，供 run.py check 使用。"""
        if not self.usable:
            return {"ok": False, "reason": "未配置 base_url / model 或未启用"}
        try:
            t0 = time.time()
            raw = self._call_llm("只回复 JSON：{\"verdict\":\"疑似攻击\",\"confidence\":50,"
                                 "\"severity\":\"low\",\"attack_type\":\"连通性测试\","
                                 "\"kill_chain\":[],\"summary\":\"ok\",\"recommendations\":[],"
                                 "\"iocs\":[],\"block_recommended\":false}")
            parsed = self._parse(raw)
            return {"ok": True, "model": self.model, "latency_ms": int((time.time() - t0) * 1000),
                    "sample": parsed}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}

    def status(self) -> Dict[str, Any]:
        return {"enabled": self.enabled, "usable": self.usable, "model": self.model,
                "base_url": self.base_url, "last_error": self.last_error, **self.stats}
