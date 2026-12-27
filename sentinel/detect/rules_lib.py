"""规则库：Web / 主机 / 认证 / 网络 四类签名。

新增规则只需往对应列表里加一条 Rule，不用改引擎代码。
分数区间：>=80 严重，60-79 高危，40-59 中危，<40 低危。
"""
from __future__ import annotations

from typing import List

from ..models import Event
from .rules import Rule

# ============================================================ Web 应用

WEB_RULES: List[Rule] = [
    Rule(
        id="WEB-001", name="SQL 注入", source="web", score=78,
        fields={"any": [
            r"union[\s/*]+select", r"'\s*or\s+'?1'?\s*=\s*'?1", r"\bor\s+1\s*=\s*1\b",
            r"sleep\s*\(\s*\d+\s*\)", r"benchmark\s*\(", r"pg_sleep\s*\(",
            r"waitfor\s+delay", r"information_schema", r"extractvalue\s*\(",
            r"updatexml\s*\(", r"'\s*;\s*drop\s+table", r"load_file\s*\(",
            r"into\s+outfile", r"xp_cmdshell", r"group_concat\s*\(",
        ]},
        tags=["SQL注入", "漏洞利用"], mitre="T1190",
        desc="请求参数中出现 SQL 注入特征载荷",
    ),
    Rule(
        id="WEB-002", name="跨站脚本 (XSS)", source="web", score=62,
        fields={"any": [
            r"<\s*script", r"javascript\s*:", r"onerror\s*=", r"onload\s*=",
            r"alert\s*\(", r"document\.cookie", r"<\s*img[^>]*src\s*=\s*x",
            r"<\s*svg[^>]*onload", r"eval\s*\(\s*atob", r"<\s*iframe",
        ]},
        tags=["XSS", "漏洞利用"], mitre="T1059.007",
        desc="请求中出现脚本注入载荷",
    ),
    Rule(
        id="WEB-003", name="命令注入", source="web", score=85,
        fields={"any": [
            r";\s*(cat|ls|id|whoami|uname|wget|curl)\s", r"\|\s*(whoami|id|cat)\b",
            r"`\s*(id|whoami)\s*`", r"\$\(\s*(curl|wget|id|whoami)",
            r"&&\s*(net\s+user|whoami|cat\s)", r"cmd\s*=\s*(whoami|dir|ls|id)",
            r"powershell(\.exe)?\s+-(e|enc|encodedcommand)", r";\s*ping\s+-[cn]\s",
            r"\bnc\s+-[el]", r"/bin/(ba)?sh\s+-i",
        ]},
        tags=["命令注入", "漏洞利用"], mitre="T1059",
        desc="请求参数中出现系统命令执行载荷",
    ),
    Rule(
        id="WEB-004", name="目录遍历 / 文件包含", source="web", score=72,
        fields={"any": [
            r"\.\./\.\./", r"\.\.\\\.\.\\", r"%2e%2e%2f", r"%2e%2e/",
            r"/etc/passwd", r"/etc/shadow", r"boot\.ini", r"win\.ini",
            r"php://filter", r"php://input", r"file:///", r"c:\\windows",
        ]},
        tags=["文件包含", "漏洞利用"], mitre="T1083",
        desc="尝试越权读取系统文件",
    ),
    Rule(
        id="WEB-005", name="敏感文件探测", source="web", score=58,
        fields={"path": [
            r"/\.env", r"/\.git/", r"/\.svn/", r"/\.aws/", r"/\.ssh/",
            r"/web\.config", r"/phpinfo\.php", r"/\.htaccess", r"/\.DS_Store",
            r"/actuator/(env|configprops|heapdump)", r"/server-status",
            r"\.(bak|sql|zip|tar\.gz|7z|rar|old|swp)$", r"/backup", r"/dump\.sql",
        ]},
        tags=["敏感文件探测", "扫描"], mitre="T1595.003",
        desc="访问配置文件、备份包等敏感路径",
    ),
    Rule(
        id="WEB-006", name="后台与组件路径扫描", source="web", score=48,
        fields={"path": [
            r"/wp-admin", r"/wp-login\.php", r"/phpmyadmin", r"/pma/",
            r"/manager/html", r"/admin/config", r"/console", r"/jmx-console",
            r"/solr/", r"/jenkins/", r"/druid/", r"/nacos/", r"/swagger-ui",
            r"/\.well-known/security\.txt", r"/boaform/", r"/cgi-bin/",
        ]},
        tags=["目录扫描", "扫描"], mitre="T1595.003",
        desc="访问已知管理后台或中间件路径",
    ),
    Rule(
        id="WEB-007", name="Webshell 访问", source="web", score=88,
        kinds=["http_request"],
        fields={"path": [r"\.(jsp|jspx|php|phtml|aspx|ashx|war)$"]},
        cond=lambda ev: bool(
            any(k in str(ev.get("query", "")).lower()
                for k in ("cmd=", "exec=", "passwd=", "action=shell", "code=", "eval="))
            or "upload" in str(ev.get("path", "")).lower()
            or "shell" in str(ev.get("path", "")).lower()
        ),
        tags=["Webshell", "持久化"], mitre="T1505.003",
        desc="访问疑似 Webshell 脚本并携带执行参数",
    ),
    Rule(
        id="WEB-008", name="SSRF / 云元数据探测", source="web", score=70,
        fields={"any": [
            r"169\.254\.169\.254", r"metadata\.google\.internal",
            r"100\.100\.100\.200", r"gopher://", r"dict://", r"file:///",
            r"url\s*=\s*https?://(127\.|localhost|10\.|192\.168\.)",
        ]},
        tags=["SSRF", "漏洞利用"], mitre="T1552.005",
        desc="尝试通过服务端请求伪造访问内网或云元数据",
    ),
    Rule(
        id="WEB-009", name="自动化扫描器特征", source="web", score=42,
        fields={"ua": [
            r"sqlmap", r"nikto", r"nmap", r"masscan", r"dirbuster", r"gobuster",
            r"wfuzz", r"ffuf", r"acunetix", r"xray", r"awvs", r"nessus",
            r"nuclei", r"appscan", r"netsparker", r"burpcollab", r"zgrab",
            r"havester", r"metasploit", r"hydra",
        ]},
        tags=["扫描器", "扫描"], mitre="T1595",
        desc="User-Agent 命中已知扫描工具指纹",
    ),
    Rule(
        id="WEB-010", name="Log4Shell / JNDI 注入", source="web", score=90,
        fields={"any": [r"\$\{jndi:(ldap|rmi|dns|nis)://", r"\$\{jndi:"]},
        tags=["反序列化", "漏洞利用"], mitre="T1190",
        desc="请求中出现 JNDI 远程加载载荷",
    ),
    Rule(
        id="WEB-011", name="表达式注入", source="web", score=76,
        fields={"any": [
            r"\$\{\s*\(?runtime", r"#\{\s*\d+\s*\*\s*\d+", r"t\(java\.lang\.runtime\)",
            r"%\{\s*\d+\s*\*", r"\${t\(", r"ognl:", r"freemarker\.template",
        ]},
        tags=["反序列化", "漏洞利用"], mitre="T1190",
        desc="请求中出现 SpEL/OGNL/Freemarker 表达式注入载荷",
    ),
    Rule(
        id="WEB-012", name="危险 HTTP 方法", source="web", score=38,
        kinds=["http_request"],
        fields={"method": [r"^(trace|connect|track|debug)$"]},
        tags=["配置缺陷", "扫描"], mitre="T1595",
        desc="使用 TRACE/CONNECT 等危险方法",
    ),
    Rule(
        id="WEB-013", name="疑似敏感数据外传", source="web", score=55,
        kinds=["http_request"],
        fields={"any": [r"(password|passwd|secret|token|apikey|api_key)\s*=\s*[^&\s]{6,}"]},
        cond=lambda ev: str(ev.get("method", "")).upper() == "GET",
        tags=["数据外传"], mitre="T1048",
        desc="GET 请求参数中携带疑似凭据，可能被日志留存",
    ),
]

# ============================================================ 主机

HOST_RULES: List[Rule] = [
    Rule(
        id="HOST-001", name="已知攻击工具进程", source="host", score=88,
        kinds=["process_start"],
        fields={"any": [
            r"\bmimikatz", r"\bprocdump", r"\bpsexec", r"\bwmiexec", r"\bsmbexec",
            r"\bncat?\.(exe)?\b", r"\bncat\b", r"\bsocat\b", r"\bcobaltstrike",
            r"\bbeacon\.(exe|dll)", r"\brubeus", r"\bsharpup", r"\bseatbelt",
            r"\bladon", r"\bgetsystem", r"\bkoadic", r"\bchisel\b", r"\bfrp\b",
        ]},
        tags=["恶意工具", "执行"], mitre="T1588",
        desc="进程名或命令行命中已知攻击工具",
    ),
    Rule(
        id="HOST-002", name="可疑命令行执行", source="host", score=72,
        kinds=["process_start"],
        fields={"cmdline": [
            r"powershell(\.exe)?\s+.*-(e|enc|encodedcommand)\b",
            r"powershell(\.exe)?\s+.*-nop\b.*-w\s+hidden",
            r"certutil(\.exe)?\s+.*-(urlcache|decode)",
            r"bitsadmin\s+/transfer", r"regsvr32\s+/s\s+.*scrobj",
            r"rundll32\s+.*javascript", r"mshta\s+http",
            r"cmd(\.exe)?\s+/c\s+(whoami|dir|net\s+user|systeminfo)",
            r"wmic\s+process\s+call\s+create", r"schtasks\s+/create",
            r"curl\s+.*\|\s*(ba)?sh", r"wget\s+.*\|\s*(ba)?sh",
            r"python(\.exe)?\s+-c\s+.*socket", r"bash\s+-i\s+>&",
        ]},
        tags=["可疑执行", "执行"], mitre="T1059",
        desc="命令行呈现下载执行、编码绕过或侦察特征",
    ),
    Rule(
        id="HOST-003", name="反弹 Shell", source="host", score=92,
        kinds=["process_start"],
        fields={"any": [
            r"/dev/tcp/\d+\.\d+\.\d+\.\d+", r"bash\s+-i\s+>&\s*/dev/tcp",
            r"\bnc(\.exe)?\s+.*-[el]\s", r"socat\s+.*exec:",
            r"socket\.socket.*connect", r"pty\.spawn",
        ]},
        tags=["反弹Shell", "命令控制"], mitre="T1059.004",
        desc="进程尝试建立反向 Shell 连接",
    ),
    Rule(
        id="HOST-004", name="凭据转储", source="host", score=94,
        kinds=["process_start"],
        fields={"any": [
            r"lsass(\.exe)?", r"procdump\s+.*-ma\s+lsass",
            r"reg\s+save\s+hklm\\(sam|system|security)",
            r"ntdsutil", r"vssadmin\s+create\s+shadow",
            r"\bsekurlsa::", r"comsvcs\.dll.*minidump",
        ]},
        tags=["凭据转储", "凭据访问"], mitre="T1003",
        desc="尝试读取系统凭据存储",
    ),
    Rule(
        id="HOST-005", name="勒索软件迹象", source="host", score=95,
        kinds=["process_start"],
        fields={"any": [
            r"vssadmin(\.exe)?\s+delete\s+shadows",
            r"wbadmin\s+delete\s+catalog", r"bcdedit\s+/set\s+.*recoveryenabled\s+no",
            r"wmic\s+shadowcopy\s+delete", r"cipher\s+/w:",
        ]},
        tags=["勒索软件", "影响"], mitre="T1490",
        desc="删除卷影副本或禁用恢复，属于勒索软件典型行为",
    ),
    Rule(
        id="HOST-006", name="持久化注册", source="host", score=68,
        kinds=["process_start"],
        fields={"cmdline": [
            r"reg\s+add\s+.*\\currentversion\\run",
            r"schtasks\s+/create", r"\bat\.exe\s+", r"sc(\.exe)?\s+create",
            r"new-service", r"copy\s+.*\\startup",
        ]},
        tags=["持久化"], mitre="T1547",
        desc="通过注册表、计划任务或服务建立开机自启",
    ),
    Rule(
        id="HOST-007", name="权限提升尝试", source="host", score=74,
        kinds=["process_start"],
        fields={"cmdline": [
            r"whoami\s+/priv", r"net\s+localgroup\s+administrators\s+/add",
            r"secedit\s+/export", r"icacls\s+.*grant", r"takeown\s+/f",
            r"runas\s+/user:administrator",
        ]},
        tags=["提权"], mitre="T1548",
        desc="尝试提升权限或枚举权限",
    ),
    Rule(
        id="HOST-008", name="Web 目录可疑文件落地", source="host", score=86,
        kinds=["file_write"],
        fields={"any": [
            r"\.(jsp|jspx|php|phtml|aspx|ashx|war|jar)$",
            r"shell\.(jsp|php|aspx)", r"cmd\.(jsp|php|aspx)", r"\.jsp\.",
        ]},
        tags=["Webshell", "持久化"], mitre="T1505.003",
        desc="Web 目录中出现可执行脚本文件，疑似 Webshell",
    ),
    Rule(
        id="HOST-009", name="临时目录可执行文件落地", source="host", score=64,
        kinds=["file_write"],
        fields={"any": [r"\\(temp|tmp|appdata\\local\\temp)\\", r"/(tmp|var/tmp)/"]},
        cond=lambda ev: str(ev.get("ext", "")).lower() in (
            ".exe", ".dll", ".ps1", ".bat", ".vbs", ".scr", ".jar"),
        tags=["可疑落地", "执行"], mitre="T1105",
        desc="临时目录中出现可执行文件",
    ),
]

# ============================================================ 认证

AUTH_RULES: List[Rule] = [
    Rule(
        id="AUTH-001", name="登录失败", source="auth", score=25,
        kinds=["login_fail"], fields={},
        tags=["登录失败"], mitre="T1110",
        desc="账号认证失败",
    ),
    Rule(
        id="AUTH-002", name="账户被锁定", source="auth", score=58,
        kinds=["account_lockout"], fields={},
        tags=["暴力破解", "凭据访问"], mitre="T1110",
        desc="账户因多次失败被锁定",
    ),
    Rule(
        id="AUTH-003", name="弱口令账号尝试", source="auth", score=48,
        kinds=["login_fail"],
        fields={"user": [
            r"^(administrator|admin|root|test|guest|sa|oracle|postgres|mysql|"
            r"user|support|backup|pi|ubuntu|ec2-user|ftp|www)$",
        ]},
        tags=["弱口令", "凭据访问"], mitre="T1110.001",
        desc="针对常见默认账号的登录尝试",
    ),
    Rule(
        id="AUTH-004", name="成功登录", source="auth", score=20,
        kinds=["login_ok"], fields={},
        tags=["登录成功"], mitre="T1078",
        desc="账号认证成功（用于关联上下文）",
    ),
    Rule(
        id="AUTH-005", name="高权限账号登录", source="auth", score=45,
        kinds=["login_ok"],
        fields={"user": [r"^(administrator|admin|root|domain\\?admin|sysadmin)$"]},
        tags=["高权限登录"], mitre="T1078.002",
        desc="管理员账号登录成功，需确认是否为正常运维",
    ),
]

# ============================================================ 网络

HIGH_RISK_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
    2375: "Docker", 5985: "WinRM", 5986: "WinRM",
}


def _high_risk_port(ev: Event) -> bool:
    try:
        port = int(ev.get("dst_port") or 0)
    except (TypeError, ValueError):
        return False
    return port in HIGH_RISK_PORTS


def _suspicious_outbound(ev: Event) -> bool:
    name = str(ev.get("process_name") or "")
    if not name or name not in (
        "powershell.exe", "cmd.exe", "python.exe", "nc.exe", "ncat.exe",
        "certutil.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wmic.exe",
    ):
        return False
    dst = str(ev.get("dst_ip") or "")
    if dst.startswith("127.") or dst in ("::1", "localhost", ""):
        return False  # 本机回环流量不算外联
    return True


NET_RULES: List[Rule] = [
    Rule(
        id="NET-001", name="高危服务端口访问", source="net", score=45,
        kinds=["conn"],
        fields={"direction": [r"inbound"]},
        cond=_high_risk_port,
        tags=["横向移动", "高危端口"], mitre="T1021",
        desc="来自外部的高危管理/数据库端口连接",
    ),
    Rule(
        id="NET-002", name="SYN 探测包", source="net", score=22,
        kinds=["packet"],
        fields={"flag_names": [r"^syn$"]},
        tags=["端口扫描", "扫描"], mitre="T1046",
        desc="抓包中出现 SYN 探测，常见于端口扫描",
    ),
    Rule(
        id="NET-003", name="异常大 ICMP 包", source="net", score=52,
        kinds=["packet"],
        fields={"flag_names": [r"icmp"]},
        cond=lambda ev: int(ev.get("length") or 0) > 1000,
        tags=["数据外传", "隧道"], mitre="T1048.003",
        desc="超大 ICMP 包，疑似 ICMP 隧道外传",
    ),
    Rule(
        id="NET-004", name="疑似 DNS 隧道", source="net", score=55,
        kinds=["packet"],
        fields={"dst_port": [r"^53$"]},
        cond=lambda ev: int(ev.get("proto") or 0) == 17 and int(ev.get("length") or 0) > 500,
        tags=["数据外传", "隧道"], mitre="T1071.004",
        desc="异常大的 DNS 报文，疑似 DNS 隧道",
    ),
    Rule(
        id="NET-005", name="非浏览器进程外联", source="net", score=40,
        kinds=["conn"],
        fields={"direction": [r"outbound"]},
        cond=_suspicious_outbound,
        tags=["可疑外联", "命令控制"], mitre="T1071",
        desc="脚本解释器类进程发起外联，疑似 C2 通信",
    ),
]

ALL_RULES: List[Rule] = WEB_RULES + HOST_RULES + AUTH_RULES + NET_RULES
RULES_BY_ID = {r.id: r for r in ALL_RULES}

__all__ = ["WEB_RULES", "HOST_RULES", "AUTH_RULES", "NET_RULES", "ALL_RULES",
           "RULES_BY_ID", "HIGH_RISK_PORTS"]
