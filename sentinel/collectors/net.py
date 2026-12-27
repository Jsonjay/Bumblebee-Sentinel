"""网络侧采集：psutil 连接表实时监控 + 纯 Python 离线 pcap 解析。

不依赖 npcap / scapy。实时抓包需要驱动与管理员权限，这里用连接表轮询替代；
离线 pcap 文件解析则完全不依赖外部组件，可分析 Wireshark 抓下来的包。
"""
from __future__ import annotations

import os
import socket
import struct
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from ..bus import Bus
from ..config import Config
from ..models import Event
from .base import Collector

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore

# ---------------------------------------------------------------- pcap 解析

PCAP_MAGICS = {
    0xA1B2C3D4: ("<", 1000),   # 微秒
    0xD4C3B2A1: (">", 1000),
    0xA1B23C4D: ("<", 1),      # 纳秒
    0x4D3CB2A1: (">", 1),
}

LINK_ETHERNET = 1
LINK_NULL = 0
LINK_RAW = 101
LINK_SLL = 113

TCP_FLAGS = {
    0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH",
    0x10: "ACK", 0x20: "URG",
}


def _flag_names(flags: int) -> str:
    return ",".join(name for bit, name in TCP_FLAGS.items() if flags & bit)


def parse_pcap(path: str, limit: int = 200000) -> Iterator[Dict[str, Any]]:
    """解析经典 pcap 文件，产出每个 IP 包的摘要字典。"""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            raise ValueError("文件过短，不是有效的 pcap")
        magic = struct.unpack("<I", head[:4])[0]
        if magic not in PCAP_MAGICS:
            magic = struct.unpack(">I", head[:4])[0]
            if magic not in PCAP_MAGICS:
                raise ValueError("不是经典 pcap 格式（pcapng 请先转成 pcap）")
        endian, ts_scale = PCAP_MAGICS[magic]
        link = struct.unpack(endian + "I", head[20:24])[0]

        count = 0
        while count < limit:
            ph = f.read(16)
            if len(ph) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig = struct.unpack(endian + "IIII", ph)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            count += 1
            pkt = _decode_packet(data, link)
            if pkt is None:
                continue
            pkt["ts"] = ts_sec + ts_sub / (1_000_000_000 / ts_scale)
            yield pkt


def _decode_packet(data: bytes, link: int) -> Optional[Dict[str, Any]]:
    offset = 0
    ethertype = 0x0800
    if link == LINK_ETHERNET:
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(data) >= 18:  # VLAN
            ethertype = struct.unpack("!H", data[16:18])[0]
            offset = 18
    elif link == LINK_NULL:
        offset = 4
    elif link == LINK_SLL:
        if len(data) < 16:
            return None
        ethertype = struct.unpack("!H", data[14:16])[0]
        offset = 16
    elif link == LINK_RAW:
        offset = 0
    else:
        return None

    if ethertype == 0x86DD:  # IPv6
        return _decode_ipv6(data, offset)
    if ethertype != 0x0800:
        return None
    return _decode_ipv4(data, offset)


def _decode_ipv4(data: bytes, offset: int) -> Optional[Dict[str, Any]]:
    if len(data) < offset + 20:
        return None
    ver_ihl = data[offset]
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < offset + ihl:
        return None
    proto = data[offset + 9]
    src = socket.inet_ntoa(data[offset + 12:offset + 16])
    dst = socket.inet_ntoa(data[offset + 16:offset + 20])
    l4 = offset + ihl
    out: Dict[str, Any] = {
        "src_ip": src, "dst_ip": dst, "proto": proto, "length": len(data) - offset,
    }
    if proto == 6 and len(data) >= l4 + 14:
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        flags = data[l4 + 13]
        out.update({
            "src_port": sport, "dst_port": dport,
            "flags": flags, "flag_names": _flag_names(flags),
        })
    elif proto == 17 and len(data) >= l4 + 4:
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        out.update({"src_port": sport, "dst_port": dport, "flag_names": ""})
    elif proto == 1:
        out["flag_names"] = "ICMP"
    return out


def _decode_ipv6(data: bytes, offset: int) -> Optional[Dict[str, Any]]:
    if len(data) < offset + 40:
        return None
    proto = data[offset + 6]
    src = socket.inet_ntop(socket.AF_INET6, data[offset + 8:offset + 24])
    dst = socket.inet_ntop(socket.AF_INET6, data[offset + 24:offset + 40])
    l4 = offset + 40
    out: Dict[str, Any] = {"src_ip": src, "dst_ip": dst, "proto": proto,
                           "length": len(data) - offset}
    if proto == 6 and len(data) >= l4 + 14:
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        out.update({"src_port": sport, "dst_port": dport,
                    "flags": data[l4 + 13], "flag_names": _flag_names(data[l4 + 13])})
    elif proto == 17 and len(data) >= l4 + 4:
        sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
        out.update({"src_port": sport, "dst_port": dport, "flag_names": ""})
    return out


# ---------------------------------------------------------------- 采集器


class NetCollector(Collector):
    name = "net"

    def __init__(self, cfg: Config, bus: Bus):
        super().__init__(cfg, bus)
        self.ignore_loopback = bool(cfg.get("collectors.net.ignore_loopback", False))
        self.pcap_paths = [cfg.path(p) for p in cfg.as_list("collectors.net.pcap_paths")]
        self._seen: Set[Tuple] = set()
        self._pcap_done: Set[str] = set()
        self._first = True

    def poll(self) -> None:
        self._poll_connections()
        self._poll_pcaps()
        self._first = False

    # ---------------- 连接表 ----------------
    def _poll_connections(self) -> None:
        if psutil is None:
            return
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:  # noqa: BLE001  无权限时 psutil 抛 AccessDenied
            self.last_error = f"读取连接表失败: {exc}"
            return
        listening = {
            c.laddr.port for c in conns
            if c.status == psutil.CONN_LISTEN and c.laddr
        }
        for c in conns:
            if c.status == psutil.CONN_LISTEN or not c.raddr:
                continue
            key = (c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port, c.pid)
            if key in self._seen:
                continue
            self._seen.add(key)
            if self._first:
                continue
            remote = c.raddr.ip
            if self.ignore_loopback and remote in ("127.0.0.1", "::1"):
                continue
            inbound = c.laddr.port in listening
            name = ""
            if c.pid:
                try:
                    name = psutil.Process(c.pid).name().lower()
                except Exception:  # noqa: BLE001
                    name = ""
            fields = {
                "src_ip": remote,
                "src_port": c.raddr.port,
                "dst_ip": c.laddr.ip,
                "dst_port": c.laddr.port,
                "status": c.status,
                "pid": c.pid or 0,
                "process_name": name,
                "direction": "inbound" if inbound else "outbound",
                "entity": remote if inbound else (name or remote),
            }
            self.emit(Event(source="net", kind="conn", fields=fields))
        if len(self._seen) > 20000:
            self._seen = set(list(self._seen)[-10000:])

    # ---------------- 离线 pcap ----------------
    def _poll_pcaps(self) -> None:
        for path in self.pcap_paths:
            if path in self._pcap_done or not os.path.exists(path):
                continue
            self._pcap_done.add(path)
            try:
                for pkt in parse_pcap(path):
                    fields = dict(pkt)
                    fields["pcap"] = os.path.basename(path)
                    fields["entity"] = fields.get("src_ip", "unknown")
                    ev = Event(source="net", kind="packet", fields=fields)
                    if fields.get("ts"):
                        ev.ts = float(fields["ts"])
                    self.emit(ev)
            except (OSError, ValueError, struct.error) as exc:
                self.last_error = f"pcap 解析失败 {path}: {exc}"

    def status(self) -> Dict[str, Any]:
        d = super().status()
        d["tracked_conns"] = len(self._seen)
        d["pcap_paths"] = self.pcap_paths
        return d


__all__ = ["NetCollector", "parse_pcap"]
