"""servers.json：路径解析、JSONC 解析、校验、热加载、机密打码。

路径优先级：--config 参数 > 环境变量 SSH_MCP_CONFIG > ~/.ssh-mcp/servers.json
"""

from __future__ import annotations

import json
import os
import platform
import stat
import threading
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

ENV_CONFIG = "SSH_MCP_CONFIG"
DEFAULT_DIR = Path.home() / ".ssh-mcp"
DEFAULT_PATH = DEFAULT_DIR / "servers.json"
IS_WINDOWS = platform.system() == "Windows"


class ConfigError(Exception):
    pass


class ServerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str
    port: int = 22
    username: str | None = None
    # —— 认证：写了哪个就用哪个，可以同时写（先密钥后密码）——
    password: str | None = None
    password_env: str | None = None
    key: str | dict[str, str] | None = Field(
        default=None, description='私钥路径，或 {"windows": "...", "posix": "..."} 按本机平台取'
    )
    key_data: str | None = Field(default=None, description="内嵌 PEM/OpenSSH 私钥文本")
    passphrase: str | None = None
    agent: bool = False
    sudo_password: str | None = None
    # —— 网络 ——
    jump: str | None = Field(default=None, description="跳板机，引用另一个 server 名；可链式")
    proxy_command: str | None = None
    ssh_config: bool = Field(default=False, description="是否叠加读取 ~/.ssh/config")
    known_hosts: Literal["strict", "accept-new", "auto-update", "off"] = "auto-update"
    connect_timeout: float = 15
    keepalive_interval: float = 15
    # —— 远程环境 ——
    os: Literal["auto", "linux", "macos", "posix", "windows"] = "auto"
    shell: Literal["auto", "sh", "powershell", "cmd"] = "auto"
    encoding: str = "utf-8"
    default_cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    # —— 限制 ——
    command_timeout: float = 600  # 0 = 不限时
    max_output: int = 200_000
    # —— 元信息 ——
    description: str = ""
    tags: list[str] = Field(default_factory=list)

    @field_validator("port")
    @classmethod
    def _port(cls, v: int) -> int:
        if not 0 < v < 65536:
            raise ValueError("port 超出范围")
        return v

    def resolved_password(self) -> str | None:
        if self.password is not None:
            return self.password
        if self.password_env:
            return os.environ.get(self.password_env)
        return None

    def resolved_key_path(self) -> Path | None:
        k = self.key
        if isinstance(k, dict):
            k = k.get("windows" if IS_WINDOWS else "posix") or k.get("default")
        if not k:
            return None
        return Path(os.path.expandvars(os.path.expanduser(k)))

    def auth_kinds(self) -> list[str]:
        kinds = []
        if self.key or self.key_data:
            kinds.append("key")
        if self.password is not None or self.password_env:
            kinds.append("password")
        if self.agent:
            kinds.append("agent")
        return kinds or ["default(~/.ssh + agent)"]

    def secrets(self) -> list[str]:
        vals = [self.resolved_password(), self.passphrase, self.sudo_password, self.key_data]
        return [v for v in vals if v and len(v) >= 3]


class HttpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = "127.0.0.1"
    port: int = 8765
    path: str = "/mcp"
    token: str | None = None


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = True
    path: str | None = None  # 默认与 servers.json 同目录的 audit.jsonl


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = 1
    defaults: dict[str, Any] = Field(default_factory=dict)
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    groups: dict[str, list[str]] = Field(default_factory=dict)
    http: HttpConfig = Field(default_factory=HttpConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)


# ---------------------------------------------------------------- 路径


def resolve_config_path(cli_path: str | None = None) -> Path:
    raw = cli_path or os.environ.get(ENV_CONFIG)
    if raw:
        return Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
    return DEFAULT_PATH


# ---------------------------------------------------------------- JSONC


def strip_jsonc(text: str) -> str:
    """去掉 // 与 /* */ 注释及尾随逗号，字符串内部不动。"""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    s = "".join(out)
    # 尾随逗号（只在字符串外：此时注释已去，简单扫描）
    res: list[str] = []
    in_str = False
    k = 0
    while k < len(s):
        c = s[k]
        if in_str:
            res.append(c)
            if c == "\\" and k + 1 < len(s):
                res.append(s[k + 1])
                k += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            res.append(c)
        elif c == ",":
            m = k + 1
            while m < len(s) and s[m] in " \t\r\n":
                m += 1
            if m < len(s) and s[m] in "]}":
                k += 1
                continue
            res.append(c)
        else:
            res.append(c)
        k += 1
    return "".join(res)


def parse_config(text: str) -> AppConfig:
    try:
        data = json.loads(strip_jsonc(text))
    except json.JSONDecodeError as e:
        raise ConfigError(f"servers.json 不是合法 JSON：第 {e.lineno} 行第 {e.colno} 列：{e.msg}") from None
    if not isinstance(data, dict):
        raise ConfigError("servers.json 顶层必须是对象")
    defaults = data.get("defaults") or {}
    servers = data.get("servers") or {}
    if not isinstance(servers, dict):
        raise ConfigError("servers 必须是对象：{名字: {...}}")
    merged = {}
    for name, s in servers.items():
        if not isinstance(s, dict):
            raise ConfigError(f"servers.{name} 必须是对象")
        merged[name] = {**defaults, **s}
    data = {**data, "servers": merged}
    try:
        cfg = AppConfig.model_validate(data)
    except ValidationError as e:
        lines = []
        for err in e.errors():
            loc = ".".join(str(x) for x in err["loc"])
            lines.append(f"  {loc}: {err['msg']}")
        raise ConfigError("servers.json 校验失败：\n" + "\n".join(lines)) from None
    for name, s in cfg.servers.items():
        if s.jump and s.jump not in cfg.servers:
            raise ConfigError(f"servers.{name}.jump 引用了不存在的服务器 {s.jump!r}")
    for g, members in cfg.groups.items():
        for m in members:
            if m not in cfg.servers:
                raise ConfigError(f"groups.{g} 引用了不存在的服务器 {m!r}")
    _check_jump_cycles(cfg)
    return cfg


def _check_jump_cycles(cfg: AppConfig) -> None:
    for name in cfg.servers:
        seen = [name]
        cur = cfg.servers[name].jump
        while cur:
            if cur in seen:
                raise ConfigError(f"跳板机形成环：{' -> '.join(seen + [cur])}")
            seen.append(cur)
            cur = cfg.servers[cur].jump


def permission_warning(path: Path) -> str | None:
    """明文密码文件：POSIX 下要求 600。Windows 无法简单判断 ACL，只提示一次。"""
    if IS_WINDOWS:
        return None
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None
    if mode & 0o077:
        return f"{path} 权限为 {oct(mode)}，包含明文密码，建议 chmod 600"
    return None


# ---------------------------------------------------------------- 管理器


class ConfigManager:
    """每次访问时检查 mtime，文件变了就自动重新加载；加载失败保留上一份有效配置。"""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._cfg: AppConfig | None = None
        self._mtime: float | None = None
        self.last_error: str | None = None
        self.generation = 0

    def load(self, force: bool = False) -> AppConfig:
        with self._lock:
            try:
                mtime = self.path.stat().st_mtime
            except FileNotFoundError:
                if self._cfg is None:
                    raise ConfigError(
                        f"找不到配置文件 {self.path}。运行 `ssh-mcp-fifine init` 生成，"
                        f"或用 --config / 环境变量 {ENV_CONFIG} 指定路径"
                    ) from None
                return self._cfg
            if force or self._cfg is None or mtime != self._mtime:
                try:
                    cfg = parse_config(self.path.read_text(encoding="utf-8-sig"))
                except ConfigError as e:
                    self.last_error = str(e)
                    if self._cfg is None:
                        raise
                    return self._cfg
                self._cfg, self._mtime = cfg, mtime
                self.last_error = None
                self.generation += 1
            return self._cfg

    @property
    def cfg(self) -> AppConfig:
        return self.load()

    def server(self, name: str) -> ServerConfig:
        cfg = self.cfg
        if name not in cfg.servers:
            names = ", ".join(sorted(cfg.servers)) or "(空)"
            raise ConfigError(f"未知服务器 {name!r}。已配置：{names}")
        return cfg.servers[name]

    def resolve_targets(self, targets: list[str]) -> list[str]:
        """名字 / group:xxx / tag:xxx / all（或 *）→ 去重后的服务器名列表。"""
        cfg = self.cfg
        out: list[str] = []
        for t in targets:
            if t in ("all", "*"):
                names = list(cfg.servers)
            elif t.startswith("group:"):
                g = t[6:]
                if g not in cfg.groups:
                    raise ConfigError(f"未知分组 {g!r}。已有：{', '.join(cfg.groups) or '(空)'}")
                names = cfg.groups[g]
            elif t.startswith("tag:"):
                tag = t[4:]
                names = [n for n, s in cfg.servers.items() if tag in s.tags]
                if not names:
                    raise ConfigError(f"没有服务器带标签 {tag!r}")
            elif t in cfg.groups and t not in cfg.servers:
                names = cfg.groups[t]
            else:
                self.server(t)
                names = [t]
            for n in names:
                if n not in out:
                    out.append(n)
        return out

    def all_secrets(self) -> list[str]:
        try:
            cfg = self.cfg
        except ConfigError:
            return []
        vals: set[str] = set()
        for s in cfg.servers.values():
            vals.update(s.secrets())
        if cfg.http.token:
            vals.add(cfg.http.token)
        return sorted(vals, key=len, reverse=True)

    def redact(self, text: str) -> str:
        if not text:
            return text
        for s in self.all_secrets():
            if s in text:
                text = text.replace(s, "***")
        return text

    def audit_path(self) -> Path:
        p = self.cfg.audit.path
        if p:
            return Path(os.path.expanduser(p))
        return self.path.parent / "audit.jsonl"


EXAMPLE_CONFIG = """{
  // ssh-mcp-fifine 服务器配置（支持 // 注释与尾随逗号）
  // 所有 Code Agent 共用这一份文件。含明文密码，请保持权限 600。
  "version": 1,

  // 每台服务器都会继承 defaults，服务器里写的字段优先
  "defaults": {
    "port": 22,
    "known_hosts": "auto-update",  // strict | accept-new | auto-update | off
    "connect_timeout": 15,
    "command_timeout": 600         // 秒；0 = 不限时
  },

  "servers": {
    "example-password": {
      "host": "192.168.1.10",
      "username": "ubuntu",
      "password": "change-me",
      "sudo_password": "change-me",
      "tags": ["lab"],
      "description": "密码登录示例"
    },
    "example-key": {
      "host": "example.com",
      "username": "root",
      "key": "~/.ssh/id_ed25519",
      // "passphrase": "私钥口令（如有）",
      "description": "密钥登录示例"
    },
    "example-behind-jump": {
      "host": "10.0.0.5",
      "username": "ubuntu",
      "password": "change-me",
      "jump": "example-key",
      "description": "经跳板机 example-key 访问"
    },
    "example-windows": {
      "host": "192.168.1.20",
      "username": "Administrator",
      "password": "change-me",
      "os": "windows",
      "description": "Windows OpenSSH Server"
    }
  },

  "groups": {
    "lab": ["example-password", "example-behind-jump"]
  },

  // HTTP 共享服务模式（ssh-mcp-fifine serve --transport http）
  "http": {
    "host": "127.0.0.1",
    "port": 8765,
    "path": "/mcp",
    "token": "__TOKEN__"
  }
}
"""
