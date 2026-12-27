"""采集器集合。"""
from .auth import AuthCollector
from .base import Collector, Tailer
from .host import HostCollector
from .net import NetCollector
from .web_log import WebLogCollector

ALL = [WebLogCollector, HostCollector, AuthCollector, NetCollector]

__all__ = ["Collector", "Tailer", "WebLogCollector", "HostCollector",
           "AuthCollector", "NetCollector", "ALL"]
