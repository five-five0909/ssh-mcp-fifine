"""ssh-mcp-fifine：跨平台 SSH MCP 服务。"""

import warnings

# asyncssh 导入时 cryptography 会对 DSA 发出弃用告警，对使用者无意义
warnings.filterwarnings("ignore", message=".*DSA.*", module="asyncssh.*")
warnings.filterwarnings("ignore", message=".*DSA.*")

__version__ = "0.1.0"
