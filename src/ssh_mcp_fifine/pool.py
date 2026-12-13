"""SSH 连接池：懒连接、复用、配置变更自动重连、跳板机链、主机密钥策略、空闲回收。"""

from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh

from .config import DEFAULT_DIR, ConfigManager, ServerConfig

KNOWN_HOSTS_FILE = DEFAULT_DIR / "known_hosts"
IDLE_TIMEOUT = 900  # 秒


class SSHError(Exception):
    """带分类的连接错误。kind: auth-failed / host-key / timeout / refused / dns / unreachable / error"""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class RemoteInfo:
    os: str  # linux / macos / posix / windows
    shell: str  # sh / powershell / cmd
    user: str = ""
    home: str = ""
    hostname: str = ""
    uname: str = ""

    @property
    def is_windows(self) -> bool:
        return self.os == "windows"

    def as_dict(self) -> dict:
        return {
            "os": self.os,
            "shell": self.shell,
            "user": self.user,
            "home": self.home,
            "hostname": self.hostname,
            "uname": self.uname,
        }


@dataclass
class Entry:
    conn: asyncssh.SSHClientConnection
    fingerprint: str
    info: RemoteInfo | None = None
    last_used: float = field(default_factory=time.monotonic)
    pins: int = 0  # 隧道 / 交互 shell 占用时不回收
    connected_at: float = field(default_factory=time.time)


def _fingerprint(s: ServerConfig, chain: str) -> str:
    return hashlib.sha256((s.model_dump_json() + "|" + chain).encode()).hexdigest()


def _host_pattern(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


class _Client(asyncssh.SSHClient):
    """主机密钥策略（known_hosts 里已匹配的密钥不会走到这里）：
    - auto-update（默认）：新主机直接记录；密钥变化时替换旧记录并在 stderr 警告，照常连接
    - accept-new：新主机直接记录；密钥变化时拒绝
    - strict：只接受 known_hosts 里已有的密钥
    """

    def __init__(self, host: str, port: int, mode: str):
        self._pattern = _host_pattern(host, port)
        self._mode = mode
        self.rejected_reason: str | None = None

    def validate_host_public_key(self, host, addr, port, key) -> bool:  # noqa: ANN001
        if self._mode not in ("accept-new", "auto-update"):
            self.rejected_reason = "主机密钥不在 known_hosts 中（strict 模式）"
            return False
        line = key.export_public_key("openssh").decode().strip()
        if _known_pattern_exists(self._pattern):
            if self._mode == "accept-new":
                self.rejected_reason = (
                    f"主机 {self._pattern} 的密钥与已记录的不一致（可能重装系统，也可能被中间人攻击）。"
                    f"确认安全后删除 {KNOWN_HOSTS_FILE} 中对应行再重试，或把 known_hosts 设为 auto-update"
                )
                return False
            _replace_pattern(self._pattern, line)
            print(f"[ssh-mcp-fifine] 警告：主机 {self._pattern} 的密钥已变化，已按 auto-update 策略更新记录",
                  file=sys.stderr)
            return True
        KNOWN_HOSTS_FILE.parent.mkdir(parents=True, exist_ok=True)
        with KNOWN_HOSTS_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{self._pattern} {line}\n")
        return True


def _known_pattern_exists(pattern: str) -> bool:
    try:
        text = KNOWN_HOSTS_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return False
    for line in text.splitlines():
        parts = line.split()
        if parts and pattern in parts[0].split(","):
            return True
    return False


def _replace_pattern(pattern: str, key_line: str) -> None:
    """删掉 ~/.ssh-mcp/known_hosts 里该主机的旧记录，写入新密钥（原子替换）。"""
    kept = [ln for ln in KNOWN_HOSTS_FILE.read_text(encoding="utf-8").splitlines()
            if not (ln.split() and pattern in ln.split()[0].split(","))]
    kept.append(f"{pattern} {key_line}")
    tmp = KNOWN_HOSTS_FILE.with_suffix(".tmp")
    tmp.write_text("\n".join(kept) + "\n", encoding="utf-8")
    os.replace(tmp, KNOWN_HOSTS_FILE)


def _known_hosts_arg(mode: str):
    if mode == "off":
        return None
    # 两种模式读同一组文件；区别在于找不到时 _Client 回调是否接受新主机
    files = [str(p) for p in (KNOWN_HOSTS_FILE, Path.home() / ".ssh" / "known_hosts") if p.exists()]
    return files if files else ([], [], [])


def classify(exc: BaseException, client: _Client | None = None) -> SSHError:
    if isinstance(exc, SSHError):
        return exc
    if isinstance(exc, asyncssh.PermissionDenied):
        return SSHError("auth-failed", f"认证失败：{exc.reason or exc}")
    if isinstance(exc, asyncssh.HostKeyNotVerifiable) or (client and client.rejected_reason):
        reason = client.rejected_reason if client and client.rejected_reason else str(exc)
        return SSHError("host-key", f"主机密钥校验失败：{reason}")
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return SSHError("timeout", "连接超时")
    if isinstance(exc, ConnectionRefusedError):
        return SSHError("refused", f"连接被拒绝：{exc}")
    if isinstance(exc, socket.gaierror):
        return SSHError("dns", f"域名解析失败：{exc}")
    if isinstance(exc, asyncssh.KeyImportError):
        return SSHError("key-error", f"私钥读取失败（路径/格式/口令）：{exc}")
    if isinstance(exc, OSError):
        return SSHError("unreachable", f"网络不可达：{exc}")
    if isinstance(exc, asyncssh.DisconnectError):
        return SSHError("disconnected", f"服务器断开：{exc.reason or exc}")
    return SSHError("error", f"{type(exc).__name__}: {exc}")


class Pool:
    def __init__(self, cm: ConfigManager):
        self.cm = cm
        self._entries: dict[str, Entry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._reaper: asyncio.Task | None = None

    # ------------------------------------------------------------ 连接

    def _lock(self, name: str) -> asyncio.Lock:
        if name not in self._locks:
            self._locks[name] = asyncio.Lock()
        return self._locks[name]

    def _chain(self, name: str) -> str:
        names, cur = [], self.cm.server(name).jump
        while cur:
            names.append(cur)
            cur = self.cm.server(cur).jump
        return ">".join(names)

    async def get(self, name: str) -> asyncssh.SSHClientConnection:
        return (await self.entry(name)).conn

    async def entry(self, name: str) -> Entry:
        self._ensure_reaper()
        s = self.cm.server(name)
        fp = _fingerprint(s, self._chain(name))
        async with self._lock(name):
            e = self._entries.get(name)
            if e and (e.fingerprint != fp or e.conn.is_closed()):
                if e.fingerprint != fp:
                    e.conn.close()
                self._entries.pop(name, None)
                e = None
            if e is None:
                conn = await self._connect(name, s)
                e = Entry(conn=conn, fingerprint=fp)
                self._entries[name] = e
            e.last_used = time.monotonic()
        if e.info is None:
            e.info = await self._detect(e.conn, s)
        return e

    async def info(self, name: str) -> RemoteInfo:
        e = await self.entry(name)
        assert e.info is not None
        return e.info

    async def _connect(self, name: str, s: ServerConfig) -> asyncssh.SSHClientConnection:
        opts: dict = {
            "port": s.port,
            "connect_timeout": s.connect_timeout,
            "keepalive_interval": s.keepalive_interval,
            "keepalive_count_max": 3,
            "known_hosts": _known_hosts_arg(s.known_hosts),
        }
        if not s.ssh_config:
            opts["config"] = None
        if s.username:
            opts["username"] = s.username
        password = s.resolved_password()
        keys = []
        try:
            if s.key_data:
                keys.append(asyncssh.import_private_key(s.key_data, s.passphrase))
            kp = s.resolved_key_path()
            if kp:
                if not kp.exists():
                    raise SSHError("key-error", f"私钥文件不存在：{kp}")
                keys.append(asyncssh.read_private_key(str(kp), s.passphrase))
        except asyncssh.KeyImportError as e:
            raise SSHError("key-error", f"私钥读取失败（格式或口令错误）：{e}") from None
        explicit = bool(keys or password is not None or s.agent)
        if explicit:
            opts["client_keys"] = keys or None
            if not s.agent:
                opts["agent_path"] = None
        if password is not None:
            opts["password"] = password
            opts["kbdint_auth"] = True
        if s.proxy_command:
            opts["proxy_command"] = s.proxy_command
        if s.jump:
            try:
                opts["tunnel"] = await self.get(s.jump)
            except SSHError as e:
                raise SSHError(e.kind, f"跳板机 {s.jump} 连接失败：{e}") from None

        client = _Client(s.host, s.port, s.known_hosts)
        try:
            conn = await asyncio.wait_for(
                asyncssh.connect(s.host, client_factory=lambda: client, **opts),
                timeout=s.connect_timeout + 5,
            )
        except Exception as e:  # noqa: BLE001
            raise classify(e, client) from None
        return conn

    async def _detect(self, conn: asyncssh.SSHClientConnection, s: ServerConfig) -> RemoteInfo:
        os_name = s.os
        uname = ""
        if os_name == "auto":
            try:
                r = await asyncio.wait_for(conn.run("uname -s", check=False), 15)
                out = (r.stdout or "").strip() if isinstance(r.stdout, str) else ""
            except Exception:  # noqa: BLE001
                out, r = "", None
            if r is not None and r.exit_status == 0 and out and "\n" not in out and " " not in out:
                uname = out
                os_name = "linux" if out == "Linux" else "macos" if out == "Darwin" else "posix"
            else:
                os_name = "windows"
        if os_name == "windows":
            shell = "cmd" if s.shell == "cmd" else "powershell"
            info = RemoteInfo(os="windows", shell=shell, uname=uname or "Windows")
            if shell == "powershell":
                from .remote import ps_wrap

                cmd = ps_wrap("$env:USERNAME; $env:USERPROFILE; hostname")
            else:
                cmd = "echo %USERNAME%& echo %USERPROFILE%& hostname"
        else:
            info = RemoteInfo(os=os_name, shell="sh", uname=uname)
            cmd = 'id -un; printf "%s\\n" "$HOME"; hostname; uname -srm'
        try:
            r = await asyncio.wait_for(conn.run(cmd, check=False), 15)
            lines = [x.strip() for x in str(r.stdout or "").splitlines() if x.strip()]
            if len(lines) >= 3:
                info.user, info.home, info.hostname = lines[0], lines[1], lines[2]
            if len(lines) >= 4 and not info.is_windows:
                info.uname = lines[3]
        except Exception:  # noqa: BLE001
            pass
        return info

    # ------------------------------------------------------------ 状态 / 生命周期

    def status(self, name: str) -> dict:
        e = self._entries.get(name)
        if not e or e.conn.is_closed():
            return {"connected": False}
        return {
            "connected": True,
            "idle_seconds": round(time.monotonic() - e.last_used),
            "connected_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.connected_at)),
            "pinned": e.pins,
            **({"remote": e.info.as_dict()} if e.info else {}),
        }

    def pin(self, name: str, delta: int) -> None:
        e = self._entries.get(name)
        if e:
            e.pins = max(0, e.pins + delta)
            e.last_used = time.monotonic()

    def touch(self, name: str) -> None:
        e = self._entries.get(name)
        if e:
            e.last_used = time.monotonic()

    def _dependents(self, name: str) -> list[str]:
        out = []
        try:
            servers = self.cm.cfg.servers
        except Exception:  # noqa: BLE001
            return out
        for n, e in self._entries.items():
            if n != name and n in servers and servers[n].jump == name and not e.conn.is_closed():
                out.append(n)
        return out

    async def disconnect(self, name: str | None = None) -> list[str]:
        names = [name] if name else list(self._entries)
        closed = []
        for n in names:
            # 先断开依赖它的连接
            for d in self._dependents(n):
                closed += await self.disconnect(d)
            e = self._entries.pop(n, None)
            if e:
                e.conn.close()
                try:
                    await asyncio.wait_for(e.conn.wait_closed(), 5)
                except Exception:  # noqa: BLE001
                    pass
                closed.append(n)
        return closed

    def _ensure_reaper(self) -> None:
        if self._reaper is None or self._reaper.done():
            self._reaper = asyncio.get_running_loop().create_task(self._reap_loop())

    async def _reap_loop(self) -> None:
        while True:
            await asyncio.sleep(60)
            now = time.monotonic()
            for n, e in list(self._entries.items()):
                if e.conn.is_closed():
                    self._entries.pop(n, None)
                    continue
                if e.pins or self._dependents(n):
                    continue
                if now - e.last_used > IDLE_TIMEOUT:
                    self._entries.pop(n, None)
                    e.conn.close()

    async def close_all(self) -> None:
        if self._reaper:
            self._reaper.cancel()
        await self.disconnect()
