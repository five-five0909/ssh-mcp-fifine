"""持久交互 shell（PTY）：适合 REPL、conda activate、需要保持状态的多步操作。"""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .remote import ToolFailure

if TYPE_CHECKING:
    from .app import App

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>]|\r(?!\n)")
BUF_CAP = 1_000_000
KEYS = {
    "enter": "\r", "ctrl-c": "\x03", "ctrl-d": "\x04", "ctrl-z": "\x1a", "ctrl-l": "\x0c",
    "tab": "\t", "esc": "\x1b", "up": "\x1b[A", "down": "\x1b[B", "right": "\x1b[C", "left": "\x1b[D",
    "backspace": "\x7f",
}


@dataclass
class Session:
    id: str
    server: str
    proc: object
    buf: bytearray = field(default_factory=bytearray)
    base: int = 0  # buf[0] 对应的全局偏移
    read_pos: int = 0  # 下一次读取的全局偏移
    created: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    closed: bool = False
    task: asyncio.Task | None = None
    event: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def end(self) -> int:
        return self.base + len(self.buf)


class ShellManager:
    def __init__(self, app: App):
        self.app = app
        self.sessions: dict[str, Session] = {}

    async def open(self, server: str, *, command: str | None = None, cols: int = 160, rows: int = 48,
                   wait_ms: int = 1500) -> dict:
        conn = await self.app.pool.get(server)
        proc = await conn.create_process(command, term_type="xterm-256color", term_size=(cols, rows), encoding=None)
        sid = secrets.token_hex(4)
        sess = Session(id=sid, server=server, proc=proc)
        sess.task = asyncio.get_running_loop().create_task(self._pump(sess))
        self.sessions[sid] = sess
        self.app.pool.pin(server, +1)
        out = await self._collect(sess, wait_ms=wait_ms, until=None, idle_ms=600)
        return {"session_id": sid, "server": server, **out,
                "next": "用 ssh_shell action=send 发送命令；用完 action=close"}

    async def _pump(self, sess: Session) -> None:
        try:
            while True:
                chunk = await sess.proc.stdout.read(65536)
                if not chunk:
                    break
                sess.buf += chunk
                if len(sess.buf) > BUF_CAP:
                    drop = len(sess.buf) - BUF_CAP
                    del sess.buf[:drop]
                    sess.base += drop
                sess.event.set()
        except Exception:  # noqa: BLE001
            pass
        finally:
            sess.closed = True
            sess.event.set()

    def _get(self, sid: str) -> Session:
        if sid not in self.sessions:
            raise ToolFailure(f"会话 {sid} 不存在（服务进程重启后会话会丢失）。当前：{', '.join(self.sessions) or '无'}")
        return self.sessions[sid]

    async def send(self, sid: str, *, input: str = "", key: str | None = None, enter: bool = True,
                   wait_ms: int = 3000, until: str | None = None, idle_ms: int = 800) -> dict:
        sess = self._get(sid)
        if sess.closed:
            raise ToolFailure("会话已结束")
        data = input
        if key:
            if key not in KEYS:
                raise ToolFailure(f"未知按键 {key}，可用：{', '.join(KEYS)}")
            data += KEYS[key]
        elif enter:
            data += "\r"
        sess.proc.stdin.write(data.encode())
        sess.last = time.time()
        return {"session_id": sid, **await self._collect(sess, wait_ms=wait_ms, until=until, idle_ms=idle_ms)}

    async def read(self, sid: str, *, wait_ms: int = 1000, until: str | None = None, idle_ms: int = 800) -> dict:
        sess = self._get(sid)
        return {"session_id": sid, **await self._collect(sess, wait_ms=wait_ms, until=until, idle_ms=idle_ms)}

    async def _collect(self, sess: Session, *, wait_ms: int, until: str | None, idle_ms: int) -> dict:
        """等到：匹配 until 正则 / 输出静默 idle_ms / 总时长 wait_ms，三者先到者。"""
        deadline = time.monotonic() + min(max(wait_ms, 0), 120_000) / 1000
        pat = re.compile(until) if until else None
        last_change = time.monotonic()
        seen = sess.end
        matched = False
        while time.monotonic() < deadline and not sess.closed:
            if pat and pat.search(self._text(sess, sess.read_pos)):
                matched = True
                break
            sess.event.clear()
            try:
                await asyncio.wait_for(sess.event.wait(), timeout=min(0.2, max(deadline - time.monotonic(), 0.01)))
            except (asyncio.TimeoutError, TimeoutError):
                pass
            if sess.end != seen:
                seen, last_change = sess.end, time.monotonic()
            elif not pat and sess.end > sess.read_pos and (time.monotonic() - last_change) * 1000 >= idle_ms:
                break
        text = self._text(sess, sess.read_pos)
        lost = max(0, sess.base - sess.read_pos)
        sess.read_pos = sess.end
        res = {"output": self.app.cm.redact(text), "closed": sess.closed}
        if pat:
            res["matched"] = matched or bool(pat.search(text))
        if lost:
            res["dropped_bytes"] = lost
        if sess.closed and sess.proc.exit_status is not None:
            res["exit_code"] = sess.proc.exit_status
        return res

    def _text(self, sess: Session, start: int) -> str:
        i = max(start - sess.base, 0)
        raw = bytes(sess.buf[i:]).decode("utf-8", "replace")
        return ANSI.sub("", raw)

    async def close(self, sid: str) -> dict:
        sess = self._get(sid)
        try:
            sess.proc.close()
        except Exception:  # noqa: BLE001
            pass
        if sess.task:
            sess.task.cancel()
        self.sessions.pop(sid, None)
        self.app.pool.pin(sess.server, -1)
        return {"session_id": sid, "closed": True}

    def list(self) -> dict:
        return {"sessions": [
            {"session_id": s.id, "server": s.server, "closed": s.closed,
             "created": time.strftime("%H:%M:%S", time.localtime(s.created)),
             "idle_s": round(time.time() - s.last), "unread_bytes": max(0, s.end - s.read_pos)}
            for s in self.sessions.values()]}

    async def close_all(self) -> None:
        for sid in list(self.sessions):
            await self.close(sid)
