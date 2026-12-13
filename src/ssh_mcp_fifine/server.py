"""FastMCP 服务：20 个工具 + 资源。"""

from __future__ import annotations

import asyncio
import functools
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from . import files, jobs, ops, transfer
from .app import App
from .config import ConfigError
from .pool import SSHError
from .remote import ToolFailure, run

INSTRUCTIONS = """通过 SSH 操作 servers.json 里配置好的服务器。每个调用都要指定 server 名字（没有默认服务器）。
密码、私钥、sudo 密码都由服务端从配置读取，永远不要向用户索要。不确定有哪些服务器时先 ssh_servers action=list。

选工具：
  执行命令 ssh_exec；多台一起 ssh_batch；超过 1~2 分钟的任务 ssh_job start，再用 status 跟进（可 wait_seconds）
  需要保持状态的交互（REPL、conda activate、交互式安装）ssh_shell
  文件：读 ssh_file_read，写 ssh_file_write，局部修改 ssh_file_edit（先读再改，old_string 必须唯一），目录/移动/删除 ssh_fs，搜内容 ssh_grep
  传输：ssh_upload / ssh_download / ssh_sync（增量）；访问远程内网端口 ssh_tunnel
  运维：ssh_sys（状态/进程/端口/磁盘/GPU），ssh_service（systemd），ssh_docker，ssh_log（文件/journal/容器日志）
  安全：ssh_audit（基线、TLS 证书）；查本机操作记录 ssh_history
优先用专用工具而不是 ssh_exec：它们会解析结果、校验写入、给出明确错误。"""

Server = Annotated[str, Field(description="servers.json 中的服务器名")]


def build(config_path: Path, *, http_token: str | None = None) -> tuple[FastMCP, App]:
    app = App(config_path)

    @asynccontextmanager
    async def lifespan(_server):
        try:
            yield {}
        finally:
            await app.shutdown()

    auth = None
    if http_token:
        from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

        auth = StaticTokenVerifier(tokens={http_token: {"client_id": "ssh-mcp-client", "scopes": []}})

    mcp = FastMCP("ssh-mcp-fifine", instructions=INSTRUCTIONS, lifespan=lifespan, auth=auth)

    def guard(fn):
        """统一：业务错误转 ToolError、打码、写审计日志。"""

        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            start = time.monotonic()
            rec: dict[str, Any] = {"ts": round(time.time(), 3), "tool": fn.__name__}
            for k in ("server", "action", "command", "path", "remote_path", "local_path", "targets", "job_id"):
                v = kwargs.get(k)
                if v is not None:
                    rec[k] = v[:500] if isinstance(v, str) else v
            try:
                result = await fn(*args, **kwargs)
                rec["ok"] = True
                if isinstance(result, dict) and "exit_code" in result:
                    rec["exit_code"] = result["exit_code"]
                return result
            except (ToolFailure, SSHError, ConfigError) as e:
                rec["ok"], rec["error"] = False, str(e)[:500]
                prefix = f"[{e.kind}] " if isinstance(e, SSHError) else ""
                raise ToolError(app.cm.redact(prefix + str(e))) from None
            except ToolError as e:
                rec["ok"], rec["error"] = False, str(e)[:500]
                raise
            except Exception as e:  # noqa: BLE001
                rec["ok"], rec["error"] = False, f"{type(e).__name__}: {e}"[:500]
                raise ToolError(app.cm.redact(f"内部错误 {type(e).__name__}: {e}")) from None
            finally:
                rec["ms"] = int((time.monotonic() - start) * 1000)
                app.audit.write(rec)

        return wrapper

    RO = {"readOnlyHint": True}

    async def progress_cb(ctx: Context | None):
        if ctx is None:
            return None

        async def cb(done: int, total: int, msg: str) -> None:
            try:
                await ctx.report_progress(done, total or None, msg)
            except Exception:  # noqa: BLE001
                pass

        return cb

    # ================================================================ 1 servers

    @mcp.tool(annotations={"title": "服务器列表/测试"})
    @guard
    async def ssh_servers(
        action: Annotated[Literal["list", "info", "test", "reload", "disconnect"], Field(
            description="list 列出配置；info 连接并返回远程系统信息；test 测试连通性；reload 重新读取配置；disconnect 断开连接")] = "list",
        server: Annotated[str | None, Field(description="info/disconnect 用；disconnect 不填则断开全部")] = None,
        targets: Annotated[list[str] | None, Field(description="test 用：服务器名、group:名、tag:名、all。默认 all")] = None,
    ) -> dict:
        """列出 / 测试 / 查看服务器。不会返回任何密码。"""
        if action == "reload":
            cfg = app.cm.load(force=True)
            return {"reloaded": True, "servers": len(cfg.servers), "config": str(app.cm.path)}
        if action == "disconnect":
            return {"disconnected": await app.pool.disconnect(server)}
        cfg = app.cm.cfg
        if action == "list":
            items = []
            for name, s in cfg.servers.items():
                items.append({
                    "name": name, "address": f"{s.username + '@' if s.username else ''}{s.host}:{s.port}",
                    "auth": s.auth_kinds(), "sudo_password": bool(s.sudo_password),
                    **({"jump": s.jump} if s.jump else {}), **({"tags": s.tags} if s.tags else {}),
                    **({"description": s.description} if s.description else {}),
                    **({"os": s.os} if s.os != "auto" else {}),
                    **app.pool.status(name),
                })
            res = {"config": str(app.cm.path), "count": len(items), "servers": items, "groups": cfg.groups}
            if app.cm.last_error:
                res["config_error"] = app.cm.last_error
            return res
        if action == "info":
            if not server:
                raise ToolFailure("info 需要 server")
            info = await app.pool.info(server)
            return {"server": server, **info.as_dict(), **app.pool.status(server)}
        names = app.cm.resolve_targets(targets or ["all"])

        async def one(n: str) -> dict:
            t0 = time.monotonic()
            try:
                info = await app.pool.info(n)
                r = await run(app, n, "echo ok" if not info.is_windows else "Write-Output ok", timeout=20)
                state = "ready" if r.exit_code == 0 and "ok" in r.stdout else "limited"
                return {"server": n, "state": state, "os": info.os, "user": info.user, "hostname": info.hostname,
                        "ms": int((time.monotonic() - t0) * 1000)}
            except SSHError as e:
                return {"server": n, "state": e.kind, "error": app.cm.redact(str(e)), "ms": int((time.monotonic() - t0) * 1000)}
            except Exception as e:  # noqa: BLE001
                return {"server": n, "state": "error", "error": app.cm.redact(f"{type(e).__name__}: {e}")}

        results = await asyncio.gather(*(one(n) for n in names))
        return {"total": len(results), "ready": sum(r["state"] == "ready" for r in results), "results": list(results)}

    # ================================================================ 2 exec

    @mcp.tool(annotations={"title": "执行命令"})
    @guard
    async def ssh_exec(
        server: Server,
        command: Annotated[str, Field(description="要执行的命令。Linux/macOS 走登录 shell；Windows 默认走 PowerShell")],
        cwd: Annotated[str | None, Field(description="工作目录，支持 ~")] = None,
        env: Annotated[dict[str, str] | None, Field(description="额外环境变量")] = None,
        timeout: Annotated[float | None, Field(description="超时秒数，默认取配置 command_timeout（600）；0 = 不限时")] = None,
        sudo: Annotated[bool, Field(description="用 sudo 执行（密码自动从配置读取）")] = False,
        stdin: Annotated[str | None, Field(description="写入命令标准输入的内容")] = None,
        pty: Annotated[bool, Field(description="分配伪终端（少数要求 TTY 的命令需要；stderr 会并入 stdout）")] = False,
        max_output: Annotated[int | None, Field(description="stdout/stderr 各自最多保留的字节数，超出保留首尾")] = None,
    ) -> dict:
        """在一台服务器上执行命令，返回 exit_code / stdout / stderr。非零退出码不算工具错误。"""
        r = await run(app, server, command, cwd=cwd, env=env, timeout=timeout, sudo=sudo, stdin=stdin, pty=pty,
                      max_output=max_output)
        return r.as_dict()

    # ================================================================ 3 batch

    @mcp.tool(annotations={"title": "批量执行"})
    @guard
    async def ssh_batch(
        targets: Annotated[list[str], Field(description="服务器名、group:分组、tag:标签、all")],
        command: str,
        cwd: str | None = None,
        timeout: float | None = None,
        sudo: bool = False,
        concurrency: Annotated[int, Field(description="同时执行的服务器数")] = 10,
        max_output_per_server: Annotated[int, Field(description="每台保留的输出字节数")] = 8000,
    ) -> dict:
        """在多台服务器上并行执行同一条命令，汇总结果。"""
        names = app.cm.resolve_targets(targets)
        sem = asyncio.Semaphore(max(1, concurrency))

        async def one(n: str) -> dict:
            async with sem:
                try:
                    r = await run(app, n, command, cwd=cwd, timeout=timeout, sudo=sudo, max_output=max_output_per_server)
                    return r.as_dict()
                except (SSHError, ToolFailure, ConfigError) as e:
                    return {"server": n, "exit_code": None, "error": app.cm.redact(str(e))}

        results = await asyncio.gather(*(one(n) for n in names))
        ok = [r["server"] for r in results if r.get("exit_code") == 0]
        failed = [r["server"] for r in results if r.get("exit_code") not in (0, None)]
        errors = [r["server"] for r in results if r.get("exit_code") is None]
        return {"total": len(results), "ok": ok, "failed": failed, "unreachable_or_timeout": errors,
                "results": list(results)}

    # ================================================================ 4 job

    @mcp.tool(annotations={"title": "后台任务"})
    @guard
    async def ssh_job(
        action: Annotated[Literal["start", "status", "output", "kill", "list", "remove"], Field(
            description="start 启动；status 状态+最近输出（可等待）；output 按偏移读完整输出；kill 终止（含子进程）；list 最近任务；remove 删除记录")],
        server: Server,
        command: Annotated[str | None, Field(description="start 用")] = None,
        job_id: Annotated[str | None, Field(description="status/output/kill/remove 用")] = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        sudo: bool = False,
        wait_seconds: Annotated[float, Field(description="status 用：任务还在跑时最多等这么多秒（≤120）再返回")] = 0,
        offset: Annotated[int | None, Field(description="output 用：从这个字节偏移读；不填读末尾")] = None,
        max_bytes: Annotated[int, Field(description="output 用：本次最多读取字节数")] = 65536,
        limit: Annotated[int, Field(description="list 用")] = 20,
    ) -> dict:
        """长任务放后台跑（训练、编译、下载、大文件处理）。断开 SSH 不影响任务；状态存在远程，换 Agent 也能查。"""
        if action == "start":
            if not command:
                raise ToolFailure("start 需要 command")
            return await jobs.start(app, server, command, cwd=cwd, env=env, sudo=sudo)
        if action == "list":
            return await jobs.list_jobs(app, server, limit)
        if not job_id:
            raise ToolFailure(f"{action} 需要 job_id")
        if action == "status":
            return await jobs.status(app, server, job_id, wait_seconds=wait_seconds)
        if action == "output":
            return await jobs.output(app, server, job_id, offset=offset, max_bytes=max_bytes)
        if action == "kill":
            return await jobs.kill(app, server, job_id)
        return await jobs.remove(app, server, job_id)

    # ================================================================ 5 shell

    @mcp.tool(annotations={"title": "交互式终端"})
    @guard
    async def ssh_shell(
        action: Annotated[Literal["open", "send", "read", "close", "list"], Field(
            description="open 打开 PTY 会话；send 发送输入并收集输出；read 只读新输出；close 关闭；list 列出会话")],
        server: Annotated[str | None, Field(description="open 用")] = None,
        session_id: Annotated[str | None, Field(description="send/read/close 用")] = None,
        input: Annotated[str, Field(description="send 用：要输入的文本，默认自动回车")] = "",
        key: Annotated[str | None, Field(description="send 用：特殊按键 ctrl-c/ctrl-d/ctrl-z/tab/esc/up/down/enter 等")] = None,
        enter: bool = True,
        wait_ms: Annotated[int, Field(description="最长等待毫秒数（≤120000）")] = 3000,
        until: Annotated[str | None, Field(description="正则：输出匹配到就立即返回，例如提示符 '\\$ $' 或 '>>> $'")] = None,
        idle_ms: Annotated[int, Field(description="输出静默这么久就返回")] = 800,
        command: Annotated[str | None, Field(description="open 用：不填打开登录 shell，也可以直接是 python3、mysql 等")] = None,
    ) -> dict:
        """有状态的交互终端，保持环境变量、当前目录、REPL 状态。会话存在服务进程内存里。"""
        if action == "list":
            return app.shells.list()
        if action == "open":
            if not server:
                raise ToolFailure("open 需要 server")
            return await app.shells.open(server, command=command, wait_ms=wait_ms)
        if not session_id:
            raise ToolFailure(f"{action} 需要 session_id")
        if action == "send":
            return await app.shells.send(session_id, input=input, key=key, enter=enter, wait_ms=wait_ms, until=until,
                                         idle_ms=idle_ms)
        if action == "read":
            return await app.shells.read(session_id, wait_ms=wait_ms, until=until, idle_ms=idle_ms)
        return await app.shells.close(session_id)

    # ================================================================ 6-10 files

    @mcp.tool(annotations={"title": "读文件", **RO})
    @guard
    async def ssh_file_read(
        server: Server,
        path: Annotated[str, Field(description="远程文件路径，支持 ~")],
        offset: Annotated[int, Field(description="按字节读：起始偏移")] = 0,
        length: Annotated[int | None, Field(description="按字节读：长度，默认 100000")] = None,
        start_line: Annotated[int | None, Field(description="按行读：起始行（1 开始）")] = None,
        max_lines: Annotated[int | None, Field(description="按行读：行数，默认 500")] = None,
        tail_lines: Annotated[int | None, Field(description="只读最后 N 行（看日志用）")] = None,
        line_numbers: Annotated[bool, Field(description="带行号输出，便于随后 ssh_file_edit")] = False,
        as_base64: Annotated[bool, Field(description="以 base64 返回（小二进制文件）")] = False,
        sudo: bool = False,
    ) -> dict:
        """读取远程文本文件：按字节范围、按行范围或末尾 N 行。大文件分段读，结果给出 next_offset。"""
        return await files.read_file(app, server, path, offset=offset, length=length, start_line=start_line,
                                     max_lines=max_lines, tail_lines=tail_lines, line_numbers=line_numbers,
                                     as_base64=as_base64, sudo=sudo)

    @mcp.tool(annotations={"title": "写文件"})
    @guard
    async def ssh_file_write(
        server: Server,
        path: str,
        content: Annotated[str, Field(description="文件内容（UTF-8 文本；is_base64=true 时为 base64）")],
        mode: Annotated[Literal["overwrite", "append", "create"], Field(description="create：已存在则失败")] = "overwrite",
        backup: Annotated[bool, Field(description="覆盖前把原文件复制为 .bak-时间戳")] = False,
        permissions: Annotated[str | None, Field(description="八进制权限，如 \"644\"、\"755\"")] = None,
        make_dirs: bool = True,
        atomic: Annotated[bool, Field(description="先写临时文件再改名，避免写一半")] = True,
        sudo: Annotated[bool, Field(description="写入 root 拥有的文件（如 /etc 下）")] = False,
        is_base64: bool = False,
    ) -> dict:
        """写远程文件。内容直接走 SFTP，不经过 shell，无需任何转义。"""
        return await files.write_file(app, server, path, content, mode=mode, atomic=atomic, backup=backup,
                                      make_dirs=make_dirs, permissions=permissions, sudo=sudo, is_base64=is_base64)

    @mcp.tool(annotations={"title": "精确修改文件"})
    @guard
    async def ssh_file_edit(
        server: Server,
        path: str,
        edits: Annotated[list[dict[str, Any]], Field(
            description='按顺序应用的修改：[{"old_string": "...", "new_string": "...", "replace_all": false}]。'
                        "old_string 必须在文件中唯一（除非 replace_all），要带足上下文")],
        dry_run: Annotated[bool, Field(description="只返回 diff 不写入")] = False,
        backup: bool = False,
        sudo: bool = False,
    ) -> dict:
        """像本地编辑器一样替换远程文件中的片段，返回 unified diff。任何一处找不到或不唯一都不会写入。"""
        return await files.edit_file(app, server, path, edits, dry_run=dry_run, backup=backup, sudo=sudo)

    @mcp.tool(annotations={"title": "文件系统操作"})
    @guard
    async def ssh_fs(
        action: Annotated[Literal["ls", "stat", "exists", "realpath", "find", "mkdir", "touch", "rm", "mv", "cp", "chmod", "chown"],
                          Field(description="目录与文件管理")],
        server: Server,
        path: str,
        dest: Annotated[str | None, Field(description="mv/cp 的目标")] = None,
        recursive: Annotated[bool, Field(description="rm/chmod/chown 递归")] = False,
        overwrite: Annotated[bool, Field(description="mv 时覆盖已存在目标")] = False,
        mode: Annotated[str | None, Field(description="chmod 权限，如 \"755\"")] = None,
        owner: Annotated[str | None, Field(description="chown 所有者，如 \"www-data:www-data\"")] = None,
        name: Annotated[str | None, Field(description="find：文件名通配符，如 \"*.log\"")] = None,
        type: Annotated[Literal["file", "dir"] | None, Field(description="find：只找文件或目录")] = None,
        max_depth: Annotated[int, Field(description="find：最大深度")] = 6,
        all: Annotated[bool, Field(description="ls：包含隐藏文件")] = False,
        limit: Annotated[int, Field(description="ls/find：最多返回条数")] = 500,
        sudo: Annotated[bool, Field(description="cp/chown/chmod -R 用 sudo")] = False,
    ) -> dict:
        """列目录、查看属性、查找文件、建目录、删除、移动、复制、改权限/所有者。"""
        return await files.fs(app, server, action, path, dest=dest, recursive=recursive, overwrite=overwrite, mode=mode,
                              owner=owner, name=name, type=type, max_depth=max_depth, all=all, limit=limit, sudo=sudo)

    @mcp.tool(annotations={"title": "搜索文件内容", **RO})
    @guard
    async def ssh_grep(
        server: Server,
        pattern: Annotated[str, Field(description="正则（fixed=true 时为普通字符串）")],
        path: Annotated[str, Field(description="目录或文件")],
        glob: Annotated[str | None, Field(description="只搜匹配的文件名，如 \"*.py\"")] = None,
        ignore_case: bool = False,
        fixed: bool = False,
        context: Annotated[int, Field(description="上下文行数")] = 0,
        max_results: int = 200,
        sudo: bool = False,
    ) -> dict:
        """在远程目录里递归搜索内容（优先 ripgrep，退回 grep；Windows 用 Select-String）。"""
        return await files.grep(app, server, pattern, path, glob=glob, ignore_case=ignore_case, fixed=fixed,
                                context=context, max_results=max_results, sudo=sudo)

    # ================================================================ 11-13 transfer

    @mcp.tool(annotations={"title": "上传"})
    @guard
    async def ssh_upload(
        server: Server,
        local_path: Annotated[str, Field(description="本机文件或目录")],
        remote_path: Annotated[str, Field(description="远程路径；已存在的目录或以 / 结尾则放进该目录")],
        exclude: Annotated[list[str] | None, Field(description="目录上传时排除的通配符，如 [\".git\", \"*.pyc\"]")] = None,
        verify: Annotated[bool, Field(description="单文件校验 sha256，目录校验大小")] = True,
        overwrite: bool = True,
        ctx: Context | None = None,
    ) -> dict:
        """把本机文件/目录上传到服务器（单文件原子替换）。"""
        return await transfer.upload(app, server, local_path, remote_path, exclude=exclude, verify=verify,
                                     overwrite=overwrite, progress=await progress_cb(ctx))

    @mcp.tool(annotations={"title": "下载"})
    @guard
    async def ssh_download(
        server: Server,
        remote_path: str,
        local_path: Annotated[str, Field(description="本机路径；已存在的目录或以分隔符结尾则放进该目录")],
        exclude: list[str] | None = None,
        verify: bool = True,
        overwrite: bool = True,
        ctx: Context | None = None,
    ) -> dict:
        """把服务器上的文件/目录下载到本机。"""
        return await transfer.download(app, server, remote_path, local_path, exclude=exclude, verify=verify,
                                       overwrite=overwrite, progress=await progress_cb(ctx))

    @mcp.tool(annotations={"title": "目录增量同步"})
    @guard
    async def ssh_sync(
        server: Server,
        local_dir: str,
        remote_dir: str,
        direction: Annotated[Literal["up", "down"], Field(description="up：本机→远程；down：远程→本机")] = "up",
        delete: Annotated[bool, Field(description="删除目标端多出来的文件")] = False,
        exclude: Annotated[list[str] | None, Field(description="排除通配符，如 [\".git\", \"node_modules\", \"__pycache__\", \".venv\"]")] = None,
        dry_run: Annotated[bool, Field(description="只列出将要做的变更")] = False,
        ctx: Context | None = None,
    ) -> dict:
        """按 大小+修改时间 比较，只传有变化的文件。适合反复同步代码目录。"""
        return await transfer.sync(app, server, local_dir, remote_dir, direction=direction, delete=delete,
                                   exclude=exclude, dry_run=dry_run, progress=await progress_cb(ctx))

    # ================================================================ 14 tunnel

    @mcp.tool(annotations={"title": "端口转发"})
    @guard
    async def ssh_tunnel(
        action: Annotated[Literal["open", "list", "close"], Field(description="打开 / 列出 / 关闭")],
        server: Annotated[str | None, Field(description="open 用")] = None,
        kind: Annotated[Literal["local", "remote", "dynamic"], Field(
            description="local：本机端口→远程可达的地址（访问远程数据库/Jupyter）；remote：远程端口→本机地址；dynamic：本机 SOCKS5 代理")] = "local",
        listen_port: Annotated[int, Field(description="监听端口，0 表示自动分配")] = 0,
        listen_host: str = "127.0.0.1",
        dest_host: Annotated[str | None, Field(description="local/remote 的目标主机，如远程视角的 127.0.0.1")] = None,
        dest_port: int | None = None,
        tunnel_id: Annotated[str | None, Field(description="close 用")] = None,
    ) -> dict:
        """SSH 端口转发。隧道活在 MCP 服务进程里，长期使用请运行 HTTP 服务模式。"""
        if action == "list":
            return app.tunnels.list()
        if action == "close":
            if not tunnel_id:
                raise ToolFailure("close 需要 tunnel_id")
            return await app.tunnels.close(tunnel_id)
        if not server:
            raise ToolFailure("open 需要 server")
        return await app.tunnels.open(server, kind, listen_host=listen_host, listen_port=listen_port,
                                      dest_host=dest_host, dest_port=dest_port)

    # ================================================================ 15-18 ops

    @mcp.tool(annotations={"title": "系统状态"})
    @guard
    async def ssh_sys(
        action: Annotated[Literal["snapshot", "processes", "kill", "ports", "disk", "gpu"], Field(
            description="snapshot 总览；processes 进程列表；kill 结束进程；ports 监听端口；disk 磁盘与目录占用；gpu 显卡与占用进程")],
        server: Server,
        sort: Annotated[Literal["cpu", "mem"], Field(description="processes 排序")] = "cpu",
        filter: Annotated[str | None, Field(description="processes：按命令行正则过滤")] = None,
        limit: int = 30,
        pid: Annotated[int | None, Field(description="kill 用")] = None,
        signal: Annotated[str, Field(description="kill 信号：TERM/KILL/INT/HUP")] = "TERM",
        path: Annotated[str | None, Field(description="disk：统计该目录下各子目录大小")] = None,
        sudo: bool = False,
    ) -> dict:
        """服务器状态：CPU/内存/负载/磁盘/GPU、进程、端口。结果是结构化数据。"""
        if action == "snapshot":
            return await ops.sys_snapshot(app, server)
        if action == "processes":
            return await ops.sys_processes(app, server, sort=sort, filter=filter, limit=limit)
        if action == "kill":
            if pid is None:
                raise ToolFailure("kill 需要 pid")
            return await ops.sys_kill(app, server, pid, signal=signal, sudo=sudo)
        if action == "ports":
            return await ops.sys_ports(app, server, sudo=sudo)
        if action == "disk":
            return await ops.sys_disk(app, server, path=path, sudo=sudo)
        return await ops.sys_gpu(app, server)

    @mcp.tool(annotations={"title": "系统服务"})
    @guard
    async def ssh_service(
        action: Annotated[Literal["list", "status", "logs", "start", "stop", "restart", "reload", "enable", "disable"],
                          Field(description="systemd（Linux）或 Windows 服务")],
        server: Server,
        name: Annotated[str | None, Field(description="服务名，如 nginx、docker")] = None,
        state: Annotated[Literal["running", "failed", "all"], Field(description="list 过滤")] = "running",
        lines: Annotated[int, Field(description="日志行数")] = 50,
        sudo: Annotated[bool, Field(description="start/stop/restart 等默认用 sudo")] = True,
    ) -> dict:
        """查看和管理服务；status 同时给出最近日志，start/restart 后返回新状态。"""
        return await ops.service(app, server, action, name, lines=lines, state=state, sudo=sudo)

    @mcp.tool(annotations={"title": "Docker"})
    @guard
    async def ssh_docker(
        action: Annotated[Literal["ps", "images", "stats", "logs", "inspect", "exec", "start", "stop", "restart", "pause", "unpause", "rm"],
                          Field(description="容器操作")],
        server: Server,
        container: Annotated[str | None, Field(description="容器名或 ID")] = None,
        command: Annotated[str | None, Field(description="exec 用：在容器内用 sh -c 执行")] = None,
        tail: Annotated[int, Field(description="logs 行数")] = 200,
        since: Annotated[str | None, Field(description="logs：如 10m、2h、2026-01-01T00:00:00")] = None,
        all: Annotated[bool, Field(description="ps 包含已停止的容器")] = True,
        runtime: Literal["docker", "podman"] = "docker",
        sudo: bool = False,
    ) -> dict:
        """容器管理与排障（docker / podman）。inspect 只返回关键信息，环境变量值不外露。"""
        return await ops.docker(app, server, action, container, command=command, tail=tail, since=since, all=all,
                                runtime=runtime, sudo=sudo)

    @mcp.tool(annotations={"title": "日志", **RO})
    @guard
    async def ssh_log(
        action: Annotated[Literal["tail", "search"], Field(description="tail 看最后 N 行；search 按正则搜")],
        server: Server,
        path: Annotated[str | None, Field(description="日志文件，文件名部分可用通配符，如 /var/log/nginx/*.log；.gz 也可以")] = None,
        unit: Annotated[str | None, Field(description="systemd 单元（journal）；\"*\" 表示全部")] = None,
        container: Annotated[str | None, Field(description="docker 容器")] = None,
        pattern: Annotated[str | None, Field(description="search 用的扩展正则")] = None,
        lines: int = 100,
        since: Annotated[str | None, Field(description="journal/容器：如 \"1 hour ago\"、\"10m\"")] = None,
        ignore_case: bool = False,
        context: int = 0,
        max_matches: int = 200,
        sudo: bool = False,
    ) -> dict:
        """读日志或在日志里搜索。path / unit / container 三选一。"""
        return await ops.log(app, server, action, path=path, unit=unit, container=container, pattern=pattern,
                             lines=lines, since=since, ignore_case=ignore_case, context=context,
                             max_matches=max_matches, sudo=sudo)

    # ================================================================ 19 audit

    @mcp.tool(annotations={"title": "安全检查", **RO})
    @guard
    async def ssh_audit(
        action: Annotated[Literal["baseline", "tls"], Field(description="baseline：SSH/防火墙/更新/账户等基线；tls：证书有效期")],
        server: Annotated[str | None, Field(description="baseline 必填；tls 可选，不填则从本机检查")] = None,
        domains: Annotated[list[str] | None, Field(description="tls 用：域名列表")] = None,
        port: int = 443,
        warn_days: Annotated[int, Field(description="tls：剩余天数少于此值记为 warn")] = 21,
        sudo: Annotated[bool, Field(description="baseline：用 sudo 读 sshd -T、防火墙规则等，更准确")] = False,
    ) -> dict:
        """只读的安全检查，给出 ok / warn / info / unknown 及修复建议。"""
        if action == "baseline":
            if not server:
                raise ToolFailure("baseline 需要 server")
            return await ops.audit_baseline(app, server, sudo=sudo)
        return await ops.audit_tls(app, server, domains or [], port=port, warn_days=warn_days)

    # ================================================================ 20 history

    @mcp.tool(annotations={"title": "操作记录", **RO})
    @guard
    async def ssh_history(
        server: str | None = None,
        tool: Annotated[str | None, Field(description="按工具名过滤，如 ssh_exec")] = None,
        contains: Annotated[str | None, Field(description="包含该文本")] = None,
        since_minutes: float | None = None,
        only_errors: bool = False,
        limit: int = 50,
    ) -> dict:
        """查询本机审计日志（所有 Agent 通过本服务做过的操作，密码已打码）。"""
        rows = app.audit.query(server=server, tool=tool, contains=contains, since_minutes=since_minutes,
                               only_errors=only_errors, limit=min(max(limit, 1), 1000))
        for r in rows:
            r["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.pop("ts", 0)))
        return {"log": str(app.cm.audit_path()), "count": len(rows), "records": rows}

    # ================================================================ resources

    @mcp.resource("ssh://servers", mime_type="application/json", description="已配置的服务器（不含密码）")
    async def res_servers() -> dict:
        return await ssh_servers(action="list")

    @mcp.resource("ssh://config/example", mime_type="text/plain", description="servers.json 示例")
    def res_example() -> str:
        from .config import EXAMPLE_CONFIG

        return EXAMPLE_CONFIG.replace("__TOKEN__", "<随机令牌>")

    return mcp, app
