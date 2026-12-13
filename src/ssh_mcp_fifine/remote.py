"""远程命令构造与执行：POSIX sh / Windows PowerShell / cmd，sudo，超时，输出截断，打码。"""

from __future__ import annotations

import asyncio
import base64
import re
import shlex
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .pool import RemoteInfo, SSHError, classify

if TYPE_CHECKING:
    from .app import App

PS_PRELUDE = (
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$OutputEncoding=[Text.Encoding]::UTF8;"
)


class ToolFailure(Exception):
    """给 Agent 看的业务错误（不是 bug）。"""


def sh_quote(s: str) -> str:
    return shlex.quote(s)


def sh_path(p: str) -> str:
    """引用路径，同时保留开头 ~ 的展开。"""
    if p == "~":
        return '"$HOME"'
    if p.startswith("~/"):
        return '"$HOME"/' + shlex.quote(p[2:])
    return shlex.quote(p)


def sftp_path(p: str, home: str = "", windows: bool = False) -> str:
    """SFTP 不展开 ~：换成家目录绝对路径（不知道时用相对路径，SFTP 默认就在家目录）。"""
    if windows:
        p, home = p.replace("\\", "/"), home.replace("\\", "/")
    if p == "~":
        return home or "."
    if p.startswith("~/"):
        return f"{home.rstrip('/')}/{p[2:]}" if home else p[2:]
    return p


def ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def ps_wrap(script: str) -> str:
    """把 PowerShell 脚本编码成一条命令，无论远程默认 shell 是 cmd 还是 powershell 都能执行。"""
    full = PS_PRELUDE + "\n" + script + (
        "\nif ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"
    )
    enc = base64.b64encode(full.encode("utf-16-le")).decode()
    return f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}"


def win_path(p: str) -> str:
    """SFTP 侧统一用正斜杠。"""
    return p.replace("\\", "/")


def build_command(
    info: RemoteInfo,
    command: str,
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    sudo: bool = False,
    sudo_password: str | None = None,
) -> tuple[str, bytes]:
    """返回 (远程命令行, 需要先写入 stdin 的字节)。"""
    env = env or {}
    if info.is_windows:
        if sudo:
            raise ToolFailure("Windows 目标不支持 sudo；请用管理员账号登录")
        if info.shell == "cmd":
            parts = [f'set "{k}={v}"' for k, v in env.items()]
            if cwd:
                parts.append(f'cd /d "{cwd}"')
            parts.append(command)
            return " && ".join(parts), b""
        lines = [f"$env:{k} = {ps_quote(v)}" for k, v in env.items()]
        if cwd:
            lines.append(f"Set-Location -LiteralPath {ps_quote(cwd)}")
        lines.append(command)
        return ps_wrap("\n".join(lines)), b""

    parts = [f"export {k}={sh_quote(v)}" for k, v in env.items() if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k)]
    if cwd:
        parts.append(f"cd -- {sh_path(cwd)} || exit 1")
    body = "\n".join(parts + [command])
    if not sudo or info.user == "root":
        return body, b""
    if sudo_password:
        return f"sudo -S -p '' sh -c {sh_quote(body)}", (sudo_password + "\n").encode()
    return f"sudo -n sh -c {sh_quote(body)}", b""


def decode(data: bytes, encoding: str, windows: bool) -> str:
    try:
        return data.decode(encoding)
    except (UnicodeDecodeError, LookupError):
        if windows:
            try:
                return data.decode("gbk")
            except UnicodeDecodeError:
                pass
        return data.decode("utf-8", "replace")


class Capture:
    """有上限的输出收集：保留开头和结尾，中间截断。"""

    def __init__(self, limit: int):
        self.limit = max(limit, 1024)
        self.head_limit = self.limit // 4
        self.tail_limit = self.limit - self.head_limit
        self.head = bytearray()
        self.tail = bytearray()
        self.total = 0

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        if len(self.head) < self.head_limit:
            take = self.head_limit - len(self.head)
            self.head += chunk[:take]
            chunk = chunk[take:]
        if chunk:
            self.tail += chunk
            if len(self.tail) > self.tail_limit * 2:
                del self.tail[: len(self.tail) - self.tail_limit]

    @property
    def truncated(self) -> bool:
        return self.total > len(self.head) + min(len(self.tail), self.tail_limit)

    def render(self, encoding: str, windows: bool) -> str:
        tail = bytes(self.tail[-self.tail_limit :]) if self.tail else b""
        if not self.truncated:
            return decode(bytes(self.head) + bytes(self.tail), encoding, windows)
        skipped = self.total - len(self.head) - len(tail)
        return (
            decode(bytes(self.head), encoding, windows)
            + f"\n\n…[已截断 {skipped} 字节，共 {self.total} 字节；需要完整输出请重定向到文件后用 ssh_file_read 分段读]…\n\n"
            + decode(tail, encoding, windows)
        )


@dataclass
class ExecResult:
    server: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    signal: str | None = None

    def as_dict(self) -> dict:
        d = {
            "server": self.server,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
        }
        if self.timed_out:
            d["timed_out"] = True
        if self.truncated:
            d["truncated"] = True
        if self.signal:
            d["signal"] = self.signal
        return d


async def run_raw(
    app: App,
    server: str,
    cmdline: str,
    *,
    stdin: bytes = b"",
    timeout: float | None = None,
    pty: bool = False,
    max_output: int | None = None,
) -> ExecResult:
    """执行已经按目标 shell 构造好的命令行。"""
    s = app.cm.server(server)
    info = await app.pool.info(server)
    conn = await app.pool.get(server)
    timeout = s.command_timeout if timeout is None else timeout
    timeout = timeout if timeout and timeout > 0 else None  # 0 = 不限时
    limit = max_output or s.max_output
    out, err = Capture(limit), Capture(limit)
    start = time.monotonic()
    try:
        proc = await conn.create_process(
            cmdline,
            encoding=None,
            term_type="xterm" if pty else None,
            term_size=(200, 50) if pty else None,
        )
    except Exception as e:  # noqa: BLE001
        raise classify(e) from None

    async def pump(stream, cap: Capture) -> None:
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            cap.feed(chunk)

    if stdin:
        proc.stdin.write(stdin)
    if not pty:
        proc.stdin.write_eof()
    timed_out = False
    try:
        await asyncio.wait_for(
            asyncio.gather(pump(proc.stdout, out), pump(proc.stderr, err), proc.wait_closed()),
            timeout,
        )
    except (asyncio.TimeoutError, TimeoutError):
        timed_out = True
        for sig in ("INT", "KILL"):
            try:
                proc.send_signal(sig)
            except Exception:  # noqa: BLE001
                pass
        proc.close()
    app.pool.touch(server)
    redact = app.cm.redact
    stdout = redact(out.render(s.encoding, info.is_windows))
    stderr = redact(err.render(s.encoding, info.is_windows))
    if timed_out:
        stderr += f"\n[超时] {timeout}s 内未结束，已尝试终止。长任务请用 ssh_job start。"
    return ExecResult(
        server=server,
        exit_code=None if timed_out else proc.exit_status,
        stdout=stdout,
        stderr=stderr,
        duration_ms=int((time.monotonic() - start) * 1000),
        timed_out=timed_out,
        truncated=out.truncated or err.truncated,
        signal=proc.exit_signal[0] if proc.exit_signal else None,
    )


async def run(
    app: App,
    server: str,
    command: str,
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    sudo: bool = False,
    stdin: str | None = None,
    timeout: float | None = None,
    pty: bool = False,
    max_output: int | None = None,
) -> ExecResult:
    """执行用户命令（用目标机器的默认 shell 语义）。"""
    s = app.cm.server(server)
    info = await app.pool.info(server)
    merged_env = {**s.env, **(env or {})}
    cmdline, pre = build_command(
        info,
        command,
        cwd=cwd or s.default_cwd,
        env=merged_env,
        sudo=sudo,
        sudo_password=s.sudo_password,
    )
    data = pre + (stdin.encode() if stdin else b"")
    r = await run_raw(app, server, cmdline, stdin=data, timeout=timeout, pty=pty, max_output=max_output)
    if sudo and not s.sudo_password and r.exit_code == 1 and "password is required" in r.stderr:
        r.stderr += "\n[提示] 该服务器未配置 sudo_password，sudo 需要密码。请在 servers.json 中添加。"
    return r


async def sh(app: App, server: str, script: str, *, sudo: bool = False, timeout: float | None = None,
             max_output: int | None = None) -> ExecResult:
    """内部用：在 POSIX 目标上跑一段 sh 脚本。"""
    info = await app.pool.info(server)
    if info.is_windows:
        raise ToolFailure("该操作只支持 Linux/macOS 目标")
    return await run(app, server, script, sudo=sudo, timeout=timeout, max_output=max_output)


async def ps(app: App, server: str, script: str, *, timeout: float | None = None,
             max_output: int | None = None) -> ExecResult:
    """内部用：在 Windows 目标上跑一段 PowerShell 脚本（与默认 shell 无关）。"""
    return await run_raw(app, server, ps_wrap(script), timeout=timeout, max_output=max_output)


def ensure_ok(r: ExecResult, what: str) -> ExecResult:
    if r.timed_out or r.exit_code not in (0,):
        msg = (r.stderr or r.stdout).strip()[-2000:]
        raise ToolFailure(f"{what} 失败（exit={r.exit_code}）：{msg}")
    return r


__all__ = [
    "SSHError",
    "ToolFailure",
    "ExecResult",
    "build_command",
    "ensure_ok",
    "ps",
    "ps_quote",
    "ps_wrap",
    "run",
    "run_raw",
    "sh",
    "sh_quote",
    "win_path",
]
