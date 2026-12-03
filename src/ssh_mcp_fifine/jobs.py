"""后台任务：状态存放在远程 ~/.ssh-mcp-jobs/<id>/，任何 Agent、任何进程都能接着查。

文件：cmd.sh|cmd.ps1（用户命令）、run.sh|run.ps1（包装器）、pid、out.log、exit（结束后写入）、killed、meta.json
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from typing import TYPE_CHECKING, Any

from .remote import ToolFailure, ensure_ok, ps, ps_quote, run_raw, sh, sh_path, sh_quote, sftp_path

if TYPE_CHECKING:
    from .app import App

JOBS_DIR = ".ssh-mcp-jobs"


def _new_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)


async def _dirs(app: App, server: str, job_id: str = "") -> tuple[str, str, bool]:
    """返回 (shell 中用的目录, SFTP 用的目录, 是否 Windows)"""
    info = await app.pool.info(server)
    if job_id and not all(c.isalnum() or c == "-" for c in job_id):
        raise ToolFailure("job_id 格式不对")
    if info.is_windows:
        base = f"{info.home}\\{JOBS_DIR}" + (f"\\{job_id}" if job_id else "")
    else:
        base = f"{info.home or '~'}/{JOBS_DIR}" + (f"/{job_id}" if job_id else "")
    return base, sftp_path(base, info.home, info.is_windows), info.is_windows


async def start(
    app: App,
    server: str,
    command: str,
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    sudo: bool = False,
) -> dict:
    s = app.cm.server(server)
    job_id = _new_id()
    d, sd, windows = await _dirs(app, server, job_id)
    env = {**s.env, **(env or {})}
    cwd = cwd or s.default_cwd
    meta = {"id": job_id, "command": command, "cwd": cwd, "sudo": sudo, "started": time.time()}
    if windows:
        if sudo:
            raise ToolFailure("Windows 目标不支持 sudo")
        lines = [f"$D = {ps_quote(d)}"]
        if cwd:
            lines.append(f"Set-Location -LiteralPath {ps_quote(cwd)}")
        lines += [f"$env:{k} = {ps_quote(v)}" for k, v in env.items()]
        lines += [
            "$code = 0",
            "try {",
            '  & powershell -NoProfile -ExecutionPolicy Bypass -File "$D\\cmd.ps1" 2>&1 | '
            'ForEach-Object { "$_" } | Out-File -FilePath "$D\\out.log" -Encoding utf8',
            "  $code = $LASTEXITCODE",
            '} catch { "$_" | Out-File -FilePath "$D\\out.log" -Append -Encoding utf8; $code = 1 }',
            "if ($null -eq $code) { $code = 0 }",
            'Set-Content -LiteralPath "$D\\exit" -Value $code',
        ]
        files = {"cmd.ps1": command, "run.ps1": "\r\n".join(lines), "meta.json": json.dumps(meta, ensure_ascii=False)}
    else:
        exports = "\n".join(f"export {k}={sh_quote(v)}" for k, v in env.items())
        runner = "if command -v bash >/dev/null 2>&1; then R=bash; else R=sh; fi"
        if sudo and app.cm.server(server).sudo_password:
            exec_line = 'printf "%s\\n" "$PW" | sudo -S -p "" $R "$D/cmd.sh"'
        elif sudo:
            exec_line = 'sudo -n $R "$D/cmd.sh" </dev/null'
        else:
            exec_line = '$R "$D/cmd.sh" </dev/null'
        script = f"""#!/bin/sh
D={sh_path(d)}
{'IFS= read -r PW' if sudo else ''}
exec </dev/null
{f'cd -- {sh_path(cwd)} || {{ echo "cd 失败：{cwd}" > "$D/out.log"; echo 127 > "$D/exit"; exit 0; }}' if cwd else ''}
{exports}
{runner}
{exec_line} > "$D/out.log" 2>&1
echo $? > "$D/exit.tmp" && mv "$D/exit.tmp" "$D/exit"
"""
        files = {"cmd.sh": command, "run.sh": script, "meta.json": json.dumps(meta, ensure_ascii=False)}

    conn = await app.pool.get(server)
    async with conn.start_sftp_client() as sftp:
        await sftp.makedirs(sd, exist_ok=True)
        for name, content in files.items():
            async with sftp.open(f"{sd}/{name}", "wb") as f:
                await f.write(content.encode())

    if windows:
        script = (
            f"$D = {ps_quote(d)}\n"
            "$cl = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"' + $D + '\\run.ps1\"'\n"
            "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cl }\n"
            "Set-Content -LiteralPath \"$D\\pid\" -Value $r.ProcessId\n"
            "$r.ProcessId"
        )
        r = ensure_ok(await ps(app, server, script), "启动后台任务")
    else:
        q = sh_path(d)
        cleanup = (f'for e in $(find {sh_path(app_jobs_root(d))} -mindepth 2 -maxdepth 2 -name exit -mtime +7 '
                   f'2>/dev/null); do rm -rf -- "$(dirname -- "$e")"; done; ')
        launch = (
            f"{cleanup}exec 3<&0; "
            f"if command -v setsid >/dev/null 2>&1; then setsid sh {q}/run.sh <&3 >/dev/null 2>&1 & "
            f"else nohup sh {q}/run.sh <&3 >/dev/null 2>&1 & fi; "
            f"echo $! > {q}/pid; echo $!"
        )
        pw = (s.sudo_password + "\n").encode() if sudo and s.sudo_password else b"\n"
        r = ensure_ok(await run_raw(app, server, launch, stdin=pw, timeout=30), "启动后台任务")
    pid = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else None
    return {"server": server, "job_id": job_id, "pid": pid, "state": "running", "dir": d,
            "next": f"用 ssh_job action=status job_id={job_id} 查看进度"}


def app_jobs_root(d: str) -> str:
    return d.rsplit("/", 1)[0]


async def status(app: App, server: str, job_id: str, *, wait_seconds: float = 0, tail_bytes: int = 4000) -> dict:
    deadline = time.monotonic() + min(max(wait_seconds, 0), 120)
    while True:
        st = await _state(app, server, job_id)
        if st["state"] != "running" or time.monotonic() >= deadline:
            break
        await asyncio.sleep(2)
    if tail_bytes:
        out = await output(app, server, job_id, tail_bytes=tail_bytes)
        st["output_tail"] = out["content"]
        st["output_size"] = out["size"]
    return st


async def _state(app: App, server: str, job_id: str) -> dict:
    d, _, windows = await _dirs(app, server, job_id)
    if windows:
        script = f"""$D = {ps_quote(d)}
if (-not (Test-Path -LiteralPath $D)) {{ 'missing'; exit 0 }}
$p = (Get-Content -LiteralPath "$D\\pid" -ErrorAction SilentlyContinue | Select-Object -First 1)
if (Test-Path -LiteralPath "$D\\exit") {{ 'exited ' + (Get-Content -LiteralPath "$D\\exit" | Select-Object -First 1) + ' ' + [int][double]::Parse((Get-Date (Get-Item -LiteralPath "$D\\exit").LastWriteTimeUtc -UFormat %s)) }}
elseif (Test-Path -LiteralPath "$D\\killed") {{ 'killed' }}
elseif ($p -and (Get-Process -Id $p -ErrorAction SilentlyContinue)) {{ 'running' }}
else {{ 'lost' }}"""
        r = await ps(app, server, script)
    else:
        q = sh_path(d)
        script = (
            f"D={q}; [ -d \"$D\" ] || {{ echo missing; exit 0; }}; P=$(cat \"$D/pid\" 2>/dev/null); "
            "if [ -f \"$D/exit\" ]; then echo \"exited $(cat \"$D/exit\") $(date -r \"$D/exit\" +%s 2>/dev/null || stat -c %Y \"$D/exit\" 2>/dev/null || stat -f %m \"$D/exit\" 2>/dev/null)\"; "
            "elif [ -f \"$D/killed\" ]; then echo killed; "
            "elif [ -n \"$P\" ] && ps -p \"$P\" >/dev/null 2>&1; then echo running; "
            "else echo lost; fi"
        )
        r = await sh(app, server, script)
    parts = r.stdout.strip().split()
    if not parts or parts[0] == "missing":
        raise ToolFailure(f"找不到任务 {job_id}（可能已被清理，或不在这台服务器上）")
    meta = await _meta(app, server, job_id)
    res: dict[str, Any] = {"server": server, "job_id": job_id, "state": parts[0], "command": meta.get("command")}
    if meta.get("started"):
        res["started"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(meta["started"]))
    if parts[0] == "exited":
        res["exit_code"] = int(parts[1]) if len(parts) > 1 and parts[1].lstrip("-").isdigit() else None
        if len(parts) > 2 and parts[2].isdigit() and meta.get("started"):
            res["duration_s"] = round(int(parts[2]) - meta["started"], 1)
    elif meta.get("started"):
        res["elapsed_s"] = round(time.time() - meta["started"], 1)
    if parts[0] == "lost":
        res["hint"] = "进程不在了但没有写出退出码：可能被系统杀掉（OOM）或机器重启过"
    return res


async def _meta(app: App, server: str, job_id: str) -> dict:
    _, sd, _ = await _dirs(app, server, job_id)
    conn = await app.pool.get(server)
    try:
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(f"{sd}/meta.json", "rb") as f:
                return json.loads((await f.read()).decode("utf-8-sig"))
    except Exception:  # noqa: BLE001
        return {}


async def output(app: App, server: str, job_id: str, *, offset: int | None = None, tail_bytes: int = 8000,
                 max_bytes: int = 65536) -> dict:
    _, sd, _ = await _dirs(app, server, job_id)
    conn = await app.pool.get(server)
    try:
        async with conn.start_sftp_client() as sftp:
            path = f"{sd}/out.log"
            if not await sftp.exists(path):
                return {"job_id": job_id, "size": 0, "content": "", "next_offset": 0}
            size = (await sftp.stat(path)).size or 0
            if offset is None:
                offset = max(0, size - tail_bytes)
            async with sftp.open(path, "rb") as f:
                data = await f.read(min(max_bytes, max(size - offset, 0)), offset) if size > offset else b""
    except Exception as e:  # noqa: BLE001
        raise ToolFailure(f"读取任务输出失败：{e}") from None
    text = data.decode("utf-8", "replace").lstrip("\ufeff")
    end = offset + len(data)
    return {"job_id": job_id, "size": size, "range": [offset, end], "next_offset": end, "eof": end >= size,
            "content": app.cm.redact(text)}


async def kill(app: App, server: str, job_id: str) -> dict:
    d, _, windows = await _dirs(app, server, job_id)
    meta = await _meta(app, server, job_id)
    if windows:
        script = f"""$D = {ps_quote(d)}
$p = Get-Content -LiteralPath "$D\\pid" | Select-Object -First 1
Set-Content -LiteralPath "$D\\killed" -Value (Get-Date -Format o)
taskkill /PID $p /T /F 2>&1 | Out-String"""
        r = await ps(app, server, script)
    else:
        q = sh_path(d)
        script = (
            f"D={q}; P=$(cat \"$D/pid\"); date +%s > \"$D/killed\"; "
            "kill -TERM -- -\"$P\" 2>/dev/null || kill -TERM \"$P\" 2>/dev/null; "
            "for i in 1 2 3 4 5; do ps -p \"$P\" >/dev/null 2>&1 || break; sleep 1; done; "
            "if ps -p \"$P\" >/dev/null 2>&1; then kill -KILL -- -\"$P\" 2>/dev/null || kill -KILL \"$P\"; echo forced; else echo terminated; fi"
        )
        r = await sh(app, server, script, sudo=bool(meta.get("sudo")))
    return {"server": server, "job_id": job_id, "result": r.stdout.strip() or r.stderr.strip()}


async def list_jobs(app: App, server: str, limit: int = 20) -> dict:
    d, _, windows = await _dirs(app, server)
    limit = max(1, min(int(limit), 200))
    if windows:
        script = f"""$R = {ps_quote(d)}
if (-not (Test-Path -LiteralPath $R)) {{ exit 0 }}
Get-ChildItem -LiteralPath $R -Directory | Sort-Object Name -Descending | Select-Object -First {limit} | ForEach-Object {{
  $D = $_.FullName; $p = Get-Content -LiteralPath "$D\\pid" -ErrorAction SilentlyContinue | Select-Object -First 1
  if (Test-Path "$D\\exit") {{ $s = 'exited:' + (Get-Content "$D\\exit" | Select-Object -First 1) }}
  elseif (Test-Path "$D\\killed") {{ $s = 'killed' }}
  elseif ($p -and (Get-Process -Id $p -ErrorAction SilentlyContinue)) {{ $s = 'running' }} else {{ $s = 'lost' }}
  $c = (Get-Content -LiteralPath "$D\\cmd.ps1" -Raw -ErrorAction SilentlyContinue)
  if ($c) {{ $c = $c.Substring(0, [Math]::Min(200, $c.Length)) -replace "[`r`n`t]", ' ' }}
  "$($_.Name)`t$s`t$c"
}}"""
        r = await ps(app, server, script)
    else:
        script = (
            f"R={sh_path(d)}; [ -d \"$R\" ] || exit 0; "
            f"for j in $(ls -1 \"$R\" | sort -r | head -n {limit}); do D=\"$R/$j\"; P=$(cat \"$D/pid\" 2>/dev/null); "
            "if [ -f \"$D/exit\" ]; then S=\"exited:$(cat \"$D/exit\")\"; elif [ -f \"$D/killed\" ]; then S=killed; "
            "elif [ -n \"$P\" ] && ps -p \"$P\" >/dev/null 2>&1; then S=running; else S=lost; fi; "
            "C=$(head -c 200 \"$D/cmd.sh\" 2>/dev/null | tr '\\n\\t' '  '); printf '%s\\t%s\\t%s\\n' \"$j\" \"$S\" \"$C\"; done"
        )
        r = await sh(app, server, script)
    jobs = []
    for ln in r.stdout.splitlines():
        parts = ln.split("\t", 2)
        if len(parts) >= 2:
            state, _, code = parts[1].partition(":")
            j = {"job_id": parts[0], "state": state, "command": parts[2] if len(parts) > 2 else ""}
            if code:
                j["exit_code"] = int(code) if code.strip().lstrip("-").isdigit() else code
            jobs.append(j)
    return {"server": server, "count": len(jobs), "jobs": jobs}


async def remove(app: App, server: str, job_id: str) -> dict:
    st = await _state(app, server, job_id)
    if st["state"] == "running":
        raise ToolFailure("任务仍在运行，先 kill")
    d, _, windows = await _dirs(app, server, job_id)
    if windows:
        ensure_ok(await ps(app, server, f"Remove-Item -LiteralPath {ps_quote(d)} -Recurse -Force"), "删除任务目录")
    else:
        ensure_ok(await sh(app, server, f"rm -rf -- {sh_path(d)}", sudo=bool((await _meta(app, server, job_id)).get("sudo"))), "删除任务目录")
    return {"server": server, "job_id": job_id, "removed": True}
