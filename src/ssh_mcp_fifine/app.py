"""全局状态：配置、连接池、交互 shell、隧道、审计日志。"""

from __future__ import annotations

import json
import time
from pathlib import Path

from .config import ConfigManager
from .pool import Pool
from .remote import sftp_path


class AuditLog:
    def __init__(self, app: App):
        self.app = app

    def write(self, record: dict) -> None:
        try:
            cfg = self.app.cm.cfg
        except Exception:  # noqa: BLE001
            return
        if not cfg.audit.enabled:
            return
        path = self.app.cm.audit_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            line = self.app.cm.redact(json.dumps(record, ensure_ascii=False))
            with path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def query(
        self,
        *,
        server: str | None = None,
        tool: str | None = None,
        contains: str | None = None,
        since_minutes: float | None = None,
        only_errors: bool = False,
        limit: int = 50,
    ) -> list[dict]:
        path = self.app.cm.audit_path()
        if not path.exists():
            return []
        cutoff = time.time() - since_minutes * 60 if since_minutes else None
        out: list[dict] = []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if cutoff and r.get("ts", 0) < cutoff:
                break
            if server and r.get("server") != server and server not in (r.get("servers") or []):
                continue
            if tool and r.get("tool") != tool:
                continue
            if only_errors and r.get("ok", True):
                continue
            if contains and contains not in line:
                continue
            out.append(r)
            if len(out) >= limit:
                break
        return out


class App:
    def __init__(self, config_path: Path):
        from .shells import ShellManager
        from .tunnels import TunnelManager

        self.cm = ConfigManager(config_path)
        self.pool = Pool(self.cm)
        self.shells = ShellManager(self)
        self.tunnels = TunnelManager(self)
        self.audit = AuditLog(self)

    async def rpath(self, server: str, path: str) -> str:
        """把用户给的远程路径转成 SFTP 能用的路径。"""
        info = await self.pool.info(server)
        return sftp_path(path, info.home, info.is_windows)

    async def shutdown(self) -> None:
        await self.tunnels.close_all()
        await self.shells.close_all()
        await self.pool.close_all()
