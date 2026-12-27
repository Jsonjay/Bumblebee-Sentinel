# 项目长期记忆 · 大黄蜂哨兵 Sentinel

## 项目定位
E:/dahuang 下的本地安全智能体：自动检测攻击并响应（封禁 IP / 终止进程 / 隔离文件 / 告警）。
四类数据源（Web 日志、主机进程与文件、登录审计、网络连接与 pcap）。

## 关键约定
- **语言**：Python 3.13，零第三方依赖（仅 psutil）。新增依赖前先确认标准库做不到。
- **默认演练**：`response.dry_run` 默认 true，所有破坏性动作先演练，确认后再开。
- **规则扩展**：新增检测规则只改 `sentinel/detect/rules_lib.py` 的规则列表，不动引擎。
- **研判降级**：LLM 不可用时必须自动降级到启发式研判，任何环节失败都不能让主流程中断。
- **不删文件**：隔离只做副本 + SHA256 + 元数据，从不删除原始文件。

## 运行环境约束
- 当前机器非管理员权限：netsh 封禁、杀进程只能演练。
- 沙箱拦截读取内容形似 Webshell 的文件（Errno 22）。
- 无 npcap，网络侧靠 psutil 连接表 + 自写 pcap 解析。

## 常用命令
```
python run.py check      # 环境自检
python run.py demo       # 靶场演示（11 个攻击场景）
python run.py demo --serve
python run.py serve      # 智能体 + 看板 http://127.0.0.1:8090
python run.py scan <日志> # 离线分析
python -m unittest discover -s tests
```
