"""端口转发：local（本机端口 → 远程目标）、remote（远程端口 → 本机目标）、dynamic（本机 SOCKS5 代理）。"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .remote import ToolFailure

if TYPE_CHECKING:
    from .app import App


@dataclass
class Tunnel:
    id: str
    server: str
    kind: str
    listen_host: str
    listen_port: int
    dest_host: str | None
    dest_port: int | None
    listener: object
    created: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        d = {"tunnel_id": self.id, "server": self.server, "kind": self.kind,
             "listen": f"{self.listen_host}:{self.listen_port}",
             "created": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created))}
        if self.dest_host:
            d["dest"] = f"{self.dest_host}:{self.dest_port}"
        if self.kind == "local":
            d["usage"] = f"在本机访问 {self.listen_host}:{self.listen_port} 即到达远程侧的 {self.dest_host}:{self.dest_port}"
        elif self.kind == "remote":
            d["usage"] = f"在 {self.server} 上访问 {self.listen_host}:{self.listen_port} 即到达本机的 {self.dest_host}:{self.dest_port}"
        else:
            d["usage"] = f"本机 SOCKS5 代理 socks5://{self.listen_host}:{self.listen_port}，流量从 {self.server} 出去"
        return d


class TunnelManager:
    def __init__(self, app: App):
        self.app = app
        self.tunnels: dict[str, Tunnel] = {}

    async def open(self, server: str, kind: str, *, listen_host: str = "127.0.0.1", listen_port: int = 0,
                   dest_host: str | None = None, dest_port: int | None = None) -> dict:
        conn = await self.app.pool.get(server)
        if kind in ("local", "remote") and (not dest_host or not dest_port):
            raise ToolFailure(f"{kind} 转发需要 dest_host 和 dest_port")
        try:
            if kind == "local":
                listener = await conn.forward_local_port(listen_host, listen_port, dest_host, dest_port)
            elif kind == "remote":
                listener = await conn.forward_remote_port(listen_host, listen_port, dest_host, dest_port)
            elif kind == "dynamic":
                listener = await conn.forward_socks(listen_host, listen_port)
            else:
                raise ToolFailure("kind 只能是 local / remote / dynamic")
        except ToolFailure:
            raise
        except Exception as e:  # noqa: BLE001
            raise ToolFailure(f"建立转发失败：{type(e).__name__}: {e}") from None
        t = Tunnel(id=secrets.token_hex(3), server=server, kind=kind, listen_host=listen_host,
                   listen_port=listener.get_port(), dest_host=dest_host, dest_port=dest_port, listener=listener)
        self.tunnels[t.id] = t
        self.app.pool.pin(server, +1)
        return {**t.as_dict(), "note": "隧道随 MCP 服务进程存在；stdio 模式下 Agent 会话结束即关闭，需长期保持请用 HTTP 服务模式"}

    async def close(self, tunnel_id: str) -> dict:
        t = self.tunnels.pop(tunnel_id, None)
        if not t:
            raise ToolFailure(f"隧道 {tunnel_id} 不存在")
        t.listener.close()
        self.app.pool.pin(t.server, -1)
        return {"tunnel_id": tunnel_id, "closed": True}

    def list(self) -> dict:
        return {"tunnels": [t.as_dict() for t in self.tunnels.values()]}

    async def close_all(self) -> None:
        for tid in list(self.tunnels):
            await self.close(tid)
