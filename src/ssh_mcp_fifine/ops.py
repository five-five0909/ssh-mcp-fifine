"""运维工具：系统状态、服务、Docker、日志、安全基线、TLS 证书。输出解析成结构化数据。"""

from __future__ import annotations

import asyncio
import calendar
import json
import re
import socket
import ssl
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .remote import ToolFailure, ensure_ok, ps, ps_quote, run, sh, sh_path, sh_quote

if TYPE_CHECKING:
    from .app import App


def _sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur = None
    for ln in text.splitlines():
        if ln.startswith("@@"):
            cur = ln[2:].strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(ln.rstrip())
    return out


def _gb(n: float | int | None) -> float | None:
    return None if n is None else round(n / 1024**3, 2)


def _pjson(text: str) -> Any:
    text = text.strip().lstrip("﻿")
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise ToolFailure(f"解析远程输出失败：{text[:500]}") from None


def _aslist(v: Any) -> list:
    return [] if v is None else v if isinstance(v, list) else [v]


# ===================================================================== sys

POSIX_SNAPSHOT = r"""
k() { printf '@@%s\n' "$1"; }
k now; date +%s
k os; uname -srm; grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"'; sw_vers -productVersion 2>/dev/null
k host; hostname
k uptime; cat /proc/uptime 2>/dev/null || sysctl -n kern.boottime 2>/dev/null
k load; cat /proc/loadavg 2>/dev/null || sysctl -n vm.loadavg 2>/dev/null
k cpus; nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null
k mem; free -b 2>/dev/null
k memmac; sysctl -n hw.memsize 2>/dev/null; vm_stat 2>/dev/null
k disk; df -kP 2>/dev/null
k top; ps -eo pid=,user=,pcpu=,pmem=,rss=,comm= 2>/dev/null | sort -k3 -nr | head -n 8
k gpu; nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv,noheader,nounits 2>/dev/null
"""

PSEUDO_FS = {"tmpfs", "devtmpfs", "overlay", "squashfs", "udev", "none", "shm", "devfs", "map", "efivarfs", "cgroup"}


def _parse_df(lines: list[str]) -> list[dict]:
    out = []
    for ln in lines[1:]:
        p = ln.split()
        if len(p) < 6 or not p[1].isdigit():
            continue
        fs, mnt = p[0], " ".join(p[5:])
        if fs in PSEUDO_FS or fs.startswith(("/dev/loop", "map ")) or mnt.startswith(("/snap/", "/System/Volumes/", "/dev", "/run", "/sys", "/proc")):
            continue
        total, used, avail = int(p[1]) * 1024, int(p[2]) * 1024, int(p[3]) * 1024
        out.append({"mount": mnt, "fs": fs, "total_gb": _gb(total), "used_gb": _gb(used), "avail_gb": _gb(avail),
                    "use_pct": round(used / total * 100, 1) if total else None})
    return out


def _parse_gpu(lines: list[str]) -> list[dict]:
    gpus = []
    for ln in lines:
        p = [x.strip() for x in ln.split(",")]
        if len(p) >= 6 and p[0].isdigit():
            def num(x: str) -> float | None:
                try:
                    return float(x)
                except ValueError:
                    return None
            gpus.append({"index": int(p[0]), "name": p[1], "util_pct": num(p[2]), "mem_used_mb": num(p[3]),
                         "mem_total_mb": num(p[4]), "temp_c": num(p[5]), "power_w": num(p[6]) if len(p) > 6 else None})
    return gpus


async def sys_snapshot(app: App, server: str) -> dict:
    info = await app.pool.info(server)
    if info.is_windows:
        script = r"""
$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
$load = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { @{mount=$_.DeviceID; total=$_.Size; free=$_.FreeSpace} })
$top = @(Get-Process | Sort-Object CPU -Descending | Select-Object -First 8 | ForEach-Object { @{pid=$_.Id; name=$_.ProcessName; cpu_s=[math]::Round([double]$_.CPU,1); rss=$_.WorkingSet64} })
$gpu = @(); try { $gpu = @(nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw --format=csv,noheader,nounits 2>$null) } catch {}
@{ os=$os.Caption; version=$os.Version; hostname=$env:COMPUTERNAME; uptime_s=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds;
   cpus=$cs.NumberOfLogicalProcessors; cpu_load_pct=$load; mem_total=[double]$os.TotalVisibleMemorySize*1024; mem_free=[double]$os.FreePhysicalMemory*1024;
   disks=$disks; top=$top; gpu=$gpu } | ConvertTo-Json -Depth 4 -Compress"""
        d = _pjson(ensure_ok(await ps(app, server, script), "采集系统信息").stdout)
        mt, mf = d.get("mem_total") or 0, d.get("mem_free") or 0
        return {
            "server": server, "os": f"{d.get('os')} {d.get('version')}", "hostname": d.get("hostname"),
            "uptime_h": round((d.get("uptime_s") or 0) / 3600, 1), "cpus": d.get("cpus"),
            "cpu_load_pct": d.get("cpu_load_pct"),
            "memory": {"total_gb": _gb(mt), "used_gb": _gb(mt - mf), "used_pct": round((mt - mf) / mt * 100, 1) if mt else None},
            "disks": [{"mount": x["mount"], "total_gb": _gb(x["total"]), "avail_gb": _gb(x["free"]),
                       "use_pct": round((1 - x["free"] / x["total"]) * 100, 1) if x.get("total") else None}
                      for x in _aslist(d.get("disks"))],
            "top_processes": _aslist(d.get("top")),
            "gpus": _parse_gpu(_aslist(d.get("gpu"))),
        }
    r = await sh(app, server, POSIX_SNAPSHOT)
    s = _sections(r.stdout)
    now = int((s.get("now") or ["0"])[0] or 0)
    res: dict[str, Any] = {"server": server}
    osl = s.get("os", [])
    res["os"] = (osl[1] if len(osl) > 1 else "") + (f"  ({osl[0]})" if osl else "")
    res["hostname"] = (s.get("host") or [""])[0]
    up = (s.get("uptime") or [""])[0]
    if up and up[0].isdigit():
        res["uptime_h"] = round(float(up.split()[0]) / 3600, 1)
    elif "sec =" in up:
        m = re.search(r"sec = (\d+)", up)
        if m and now:
            res["uptime_h"] = round((now - int(m.group(1))) / 3600, 1)
    load = re.findall(r"\d+\.\d+", (s.get("load") or [""])[0])
    res["load"] = [float(x) for x in load[:3]]
    cpus = (s.get("cpus") or [""])[0]
    res["cpus"] = int(cpus) if cpus.isdigit() else None
    mem: dict[str, Any] = {}
    for ln in s.get("mem", []):
        p = ln.split()
        if p and p[0] == "Mem:" and len(p) >= 7:
            total, avail = int(p[1]), int(p[6])
            mem = {"total_gb": _gb(total), "used_gb": _gb(total - avail), "avail_gb": _gb(avail),
                   "used_pct": round((total - avail) / total * 100, 1)}
        elif p and p[0] == "Swap:" and len(p) >= 3:
            mem["swap_total_gb"], mem["swap_used_gb"] = _gb(int(p[1])), _gb(int(p[2]))
    if not mem and s.get("memmac"):
        ml = s["memmac"]
        total = int(ml[0]) if ml and ml[0].isdigit() else 0
        page = int((re.search(r"page size of (\d+)", "\n".join(ml)) or [0, 4096])[1])

        def pages(key: str) -> int:
            m = re.search(rf"{key}:\s+(\d+)", "\n".join(ml))
            return int(m.group(1)) if m else 0
        used = (pages("Pages active") + pages("Pages wired down") + pages("Pages occupied by compressor")) * page
        if total:
            mem = {"total_gb": _gb(total), "used_gb": _gb(used), "used_pct": round(used / total * 100, 1)}
    res["memory"] = mem
    res["disks"] = _parse_df(s.get("disk", []))
    top = []
    for ln in s.get("top", []):
        p = ln.split(None, 5)
        if len(p) == 6 and p[0].isdigit():
            top.append({"pid": int(p[0]), "user": p[1], "cpu_pct": float(p[2]), "mem_pct": float(p[3]),
                        "rss_mb": round(int(p[4]) / 1024, 1), "command": p[5]})
    res["top_processes"] = top
    res["gpus"] = _parse_gpu(s.get("gpu", []))
    if res["cpus"] and res["load"] and res["load"][0] > res["cpus"]:
        res["warning"] = f"1 分钟负载 {res['load'][0]} 超过 CPU 数 {res['cpus']}"
    return res


async def sys_processes(app: App, server: str, *, sort: str = "cpu", filter: str | None = None,
                        limit: int = 30) -> dict:
    info = await app.pool.info(server)
    limit = max(1, min(int(limit), 500))
    procs: list[dict] = []
    if info.is_windows:
        script = ("@(Get-Process | ForEach-Object { @{pid=$_.Id; name=$_.ProcessName; cpu_s=[math]::Round([double]$_.CPU,1); "
                  "rss=$_.WorkingSet64; path=$_.Path} }) | ConvertTo-Json -Compress")
        for p in _aslist(_pjson(ensure_ok(await ps(app, server, script, max_output=5_000_000), "列进程").stdout)):
            procs.append({"pid": p["pid"], "command": p.get("path") or p["name"], "name": p["name"],
                          "cpu_s": p.get("cpu_s"), "rss_mb": round((p.get("rss") or 0) / 1048576, 1)})
        key = {"cpu": "cpu_s", "mem": "rss_mb"}.get(sort, "cpu_s")
    else:
        r = ensure_ok(await sh(app, server, "ps -eo pid=,user=,pcpu=,pmem=,rss=,etime=,args=", max_output=5_000_000), "列进程")
        for ln in r.stdout.splitlines():
            p = ln.split(None, 6)
            if len(p) == 7 and p[0].isdigit():
                procs.append({"pid": int(p[0]), "user": p[1], "cpu_pct": float(p[2]), "mem_pct": float(p[3]),
                              "rss_mb": round(int(p[4]) / 1024, 1), "elapsed": p[5], "command": p[6][:300]})
        key = {"cpu": "cpu_pct", "mem": "rss_mb"}.get(sort, "cpu_pct")
    if filter:
        pat = re.compile(filter, re.I)
        procs = [p for p in procs if pat.search(p["command"]) or pat.search(str(p.get("name", "")))]
    procs.sort(key=lambda p: p.get(key) or 0, reverse=True)
    return {"server": server, "total": len(procs), "sort": sort, "processes": procs[:limit]}


async def sys_kill(app: App, server: str, pid: int, *, signal: str = "TERM", sudo: bool = False) -> dict:
    info = await app.pool.info(server)
    if info.is_windows:
        r = await ps(app, server, f"Stop-Process -Id {int(pid)} -Force; 'ok'")
    else:
        sig = re.sub(r"[^A-Z0-9]", "", signal.upper()) or "TERM"
        r = await run(app, server, f"kill -{sig} {int(pid)}", sudo=sudo)
    ensure_ok(r, f"kill {pid}")
    return {"server": server, "pid": pid, "signal": signal, "sent": True}


async def sys_ports(app: App, server: str, *, sudo: bool = False) -> dict:
    info = await app.pool.info(server)
    ports: list[dict] = []
    if info.is_windows:
        script = r"""
$names = @{}; Get-Process | ForEach-Object { $names[$_.Id] = $_.ProcessName }
$t = @(Get-NetTCPConnection -State Listen | ForEach-Object { @{proto='tcp'; addr=$_.LocalAddress; port=$_.LocalPort; pid=$_.OwningProcess; process=$names[[int]$_.OwningProcess]} })
$u = @(Get-NetUDPEndpoint | ForEach-Object { @{proto='udp'; addr=$_.LocalAddress; port=$_.LocalPort; pid=$_.OwningProcess; process=$names[[int]$_.OwningProcess]} })
@($t + $u) | ConvertTo-Json -Compress"""
        ports = _aslist(_pjson(ensure_ok(await ps(app, server, script, max_output=3_000_000), "列端口").stdout))
    elif info.os == "macos":
        r = await sh(app, server, "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null; lsof -nP -iUDP 2>/dev/null", sudo=sudo)
        for ln in r.stdout.splitlines()[1:]:
            p = ln.split()
            if len(p) >= 9 and p[1].isdigit():
                addr, _, port = p[8].rpartition(":")
                ports.append({"proto": p[7].lower(), "addr": addr, "port": int(port) if port.isdigit() else port,
                              "pid": int(p[1]), "process": p[0]})
    else:
        r = await sh(app, server, "ss -Htulpn 2>/dev/null || netstat -tulpn 2>/dev/null", sudo=sudo)
        for ln in r.stdout.splitlines():
            p = ln.split()
            if len(p) < 5:
                continue
            if p[0] in ("tcp", "udp", "tcp6", "udp6") and len(p) >= 6 and p[1] in ("LISTEN", "UNCONN"):  # ss
                local, proc = p[4], " ".join(p[6:])
                m = re.search(r'"([^"]+)",pid=(\d+)', proc)
                proto = p[0]
            elif p[0].startswith(("tcp", "udp")) and len(p) >= 6:  # netstat
                local = p[3]
                last = p[-1]
                m2 = re.match(r"(\d+)/(.+)", last)
                m = None
                proto = p[0]
                addr, _, port = local.rpartition(":")
                ports.append({"proto": proto.rstrip("6"), "addr": addr, "port": int(port) if port.isdigit() else port,
                              "pid": int(m2.group(1)) if m2 else None, "process": m2.group(2) if m2 else None})
                continue
            else:
                continue
            addr, _, port = local.rpartition(":")
            ports.append({"proto": proto.rstrip("6"), "addr": addr, "port": int(port) if port.isdigit() else port,
                          "pid": int(m.group(2)) if m else None, "process": m.group(1) if m else None})
    seen, uniq = set(), []
    for x in sorted(ports, key=lambda x: (str(x.get("proto")), x.get("port") if isinstance(x.get("port"), int) else 0)):
        k = (x.get("proto"), x.get("addr"), x.get("port"))
        if k not in seen:
            seen.add(k)
            uniq.append(x)
    res: dict[str, Any] = {"server": server, "count": len(uniq), "ports": uniq}
    if not info.is_windows and not sudo and any(x.get("process") is None for x in uniq):
        res["hint"] = "部分端口看不到进程名，加 sudo=true 可看到全部"
    return res


async def sys_disk(app: App, server: str, *, path: str | None = None, sudo: bool = False, top: int = 15) -> dict:
    info = await app.pool.info(server)
    if info.is_windows:
        snap = await sys_snapshot(app, server)
        res: dict[str, Any] = {"server": server, "filesystems": snap["disks"]}
        if path:
            script = (f"Get-ChildItem -LiteralPath {ps_quote(path)} -Force -ErrorAction SilentlyContinue | ForEach-Object {{ "
                      "$s = if ($_.PSIsContainer) { (Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum } else { $_.Length }; "
                      "@{path=$_.FullName; bytes=[double]$s} } | Sort-Object { $_.bytes } -Descending | Select-Object -First " + str(int(top)) + " | ConvertTo-Json -Compress")
            items = _aslist(_pjson((await ps(app, server, script, timeout=300)).stdout))
            res["breakdown"] = [{"path": x["path"], "size_gb": _gb(x.get("bytes") or 0)} for x in items]
        return res
    script = "df -kP 2>/dev/null"
    if path:
        script += f"; echo '@@du'; du -x -k -d 1 -- {sh_path(path)} 2>/dev/null | sort -rn | head -n {int(top) + 1}"
    r = await sh(app, server, script, sudo=sudo, timeout=300)
    head, _, du = r.stdout.partition("@@du")
    res = {"server": server, "filesystems": _parse_df(head.splitlines())}
    if path:
        rows = []
        for ln in du.strip().splitlines():
            p = ln.split(None, 1)
            if len(p) == 2 and p[0].isdigit():
                rows.append({"path": p[1], "size_gb": _gb(int(p[0]) * 1024)})
        res["breakdown"] = rows
        if not sudo:
            res["hint"] = "没有权限的目录不计入，sudo=true 更准确"
    return res


async def sys_gpu(app: App, server: str) -> dict:
    info = await app.pool.info(server)
    q = ("nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,uuid "
         "--format=csv,noheader,nounits")
    qa = "nvidia-smi --query-compute-apps=pid,process_name,used_memory,gpu_uuid --format=csv,noheader,nounits"
    if info.is_windows:
        r = await ps(app, server, f"{q}; '@@apps'; {qa}")
    else:
        r = await sh(app, server, f"command -v nvidia-smi >/dev/null || {{ echo NO_NVIDIA_SMI; exit 0; }}; {q}; echo @@apps; {qa}")
    if "NO_NVIDIA_SMI" in r.stdout or (r.exit_code and "not recognized" in r.stderr + r.stdout):
        return {"server": server, "gpus": [], "note": "没有 nvidia-smi（无 NVIDIA GPU 或驱动未装）"}
    gp, _, ap = r.stdout.partition("@@apps")
    gpus = _parse_gpu(gp.strip().splitlines())
    uuid_idx = {}
    for ln in gp.strip().splitlines():
        p = [x.strip() for x in ln.split(",")]
        if len(p) >= 8 and p[0].isdigit():
            uuid_idx[p[7]] = int(p[0])
    apps = []
    for ln in ap.strip().splitlines():
        p = [x.strip() for x in ln.split(",")]
        if len(p) >= 4 and p[0].isdigit():
            apps.append({"pid": int(p[0]), "process": p[1], "mem_mb": float(p[2]) if p[2].replace(".", "").isdigit() else p[2],
                         "gpu": uuid_idx.get(p[3])})
    for g in gpus:
        g["processes"] = [a for a in apps if a["gpu"] == g["index"]]
        g["idle"] = (g.get("util_pct") or 0) < 5 and not g["processes"]
    return {"server": server, "gpus": gpus, "free_gpus": [g["index"] for g in gpus if g["idle"]]}


# ===================================================================== service


async def service(app: App, server: str, action: str, name: str | None = None, *, lines: int = 50,
                  state: str = "running", sudo: bool = True) -> dict:
    info = await app.pool.info(server)
    if info.is_windows:
        return await _win_service(app, server, action, name, state)
    if info.os == "macos":
        raise ToolFailure("macOS 使用 launchd，ssh_service 暂不支持；请用 ssh_exec 执行 launchctl")
    if action == "list":
        st = {"running": "running", "failed": "failed", "all": "all"}.get(state, "running")
        flag = "--all" if st == "all" else f"--state={st}"
        r = ensure_ok(await sh(app, server, f"systemctl list-units --type=service {flag} --no-pager --no-legend --plain"), "列服务")
        units = []
        for ln in r.stdout.splitlines():
            p = ln.split(None, 4)
            if len(p) >= 4:
                units.append({"unit": p[0], "load": p[1], "active": p[2], "sub": p[3], "description": p[4] if len(p) > 4 else ""})
        return {"server": server, "state": st, "count": len(units), "units": units}
    if not name:
        raise ToolFailure("需要 name（服务名，如 nginx）")
    unit = sh_quote(name)
    if action == "status":
        props = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStartTimestamp,NRestarts,MemoryCurrent,Result,FragmentPath"
        r = await sh(app, server, f"systemctl show {unit} -p {props} --no-pager; echo @@log; "
                                  f"journalctl -u {unit} -n {int(lines)} --no-pager -o short-iso 2>&1", sudo=False)
        head, _, logs = r.stdout.partition("@@log")
        d = dict(ln.split("=", 1) for ln in head.strip().splitlines() if "=" in ln)
        if d.get("LoadState") == "not-found":
            raise ToolFailure(f"服务 {name} 不存在")
        mem = d.get("MemoryCurrent", "")
        res = {
            "server": server, "unit": d.get("Id"), "description": d.get("Description"),
            "active": d.get("ActiveState"), "sub": d.get("SubState"), "enabled": d.get("UnitFileState"),
            "main_pid": int(d["MainPID"]) if d.get("MainPID", "").isdigit() else None,
            "since": d.get("ExecMainStartTimestamp"), "restarts": d.get("NRestarts"), "result": d.get("Result"),
            "memory_mb": round(int(mem) / 1048576, 1) if mem.isdigit() else None,
            "unit_file": d.get("FragmentPath"), "recent_logs": logs.strip(),
        }
        if "No journal files" in logs or "insufficient permissions" in logs.lower():
            res["hint"] = "日志无权限读取，可用 ssh_log source=journal sudo=true"
        return res
    if action == "logs":
        r = await sh(app, server, f"journalctl -u {unit} -n {int(lines)} --no-pager -o short-iso", sudo=sudo)
        return {"server": server, "unit": name, "logs": r.stdout or r.stderr}
    if action in ("start", "stop", "restart", "reload", "enable", "disable"):
        r = await sh(app, server, f"systemctl {action} {unit} && systemctl is-active {unit}; true", sudo=sudo)
        if r.stderr.strip() and "Failed" in r.stderr:
            raise ToolFailure(f"systemctl {action} {name} 失败：{r.stderr.strip()[-1500:]}")
        after = await service(app, server, "status", name, lines=15)
        return {"server": server, "action": action, "unit": name, "now": {k: after[k] for k in ("active", "sub", "enabled", "main_pid")},
                "recent_logs": after["recent_logs"]}
    raise ToolFailure("action 可选：list / status / logs / start / stop / restart / reload / enable / disable")


async def _win_service(app: App, server: str, action: str, name: str | None, state: str) -> dict:
    if action == "list":
        flt = {"running": "| Where-Object Status -eq 'Running'", "failed": "| Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -ne 'Running' }"}.get(state, "")
        r = ensure_ok(await ps(app, server, f"@(Get-Service {flt} | ForEach-Object {{ @{{name=$_.Name; display=$_.DisplayName; status=\"$($_.Status)\"; start=\"$($_.StartType)\"}} }}) | ConvertTo-Json -Compress", max_output=3_000_000), "列服务")
        units = _aslist(_pjson(r.stdout))
        return {"server": server, "state": state, "count": len(units), "units": units}
    if not name:
        raise ToolFailure("需要 name")
    q = ps_quote(name)
    cmd = {
        "start": f"Start-Service -Name {q}", "stop": f"Stop-Service -Name {q} -Force", "restart": f"Restart-Service -Name {q} -Force",
        "enable": f"Set-Service -Name {q} -StartupType Automatic", "disable": f"Set-Service -Name {q} -StartupType Disabled",
        "status": "", "logs": "",
    }
    if action not in cmd:
        raise ToolFailure("Windows 支持的 action：list / status / start / stop / restart / enable / disable")
    if action == "logs":
        raise ToolFailure("Windows 服务日志在事件查看器中，请用 ssh_exec 执行 Get-WinEvent")
    script = (cmd[action] + "\n" if cmd[action] else "") + (
        f"$s = Get-Service -Name {q}; @{{name=$s.Name; display=$s.DisplayName; status=\"$($s.Status)\"; start=\"$($s.StartType)\"}} | ConvertTo-Json -Compress")
    d = _pjson(ensure_ok(await ps(app, server, script), f"服务 {action}").stdout)
    return {"server": server, "action": action, **(d or {})}


# ===================================================================== docker


async def docker(app: App, server: str, action: str, container: str | None = None, *, command: str | None = None,
                 tail: int = 200, since: str | None = None, all: bool = True, runtime: str = "docker",
                 sudo: bool = False) -> dict:
    if runtime not in ("docker", "podman"):
        raise ToolFailure("runtime 只能是 docker / podman")
    info = await app.pool.info(server)
    q = (lambda s: ps_quote(s)) if info.is_windows else sh_quote
    rt = runtime

    async def go(cmd: str, what: str, max_output: int | None = None, check: bool = True):
        r = await run(app, server, cmd, sudo=sudo and not info.is_windows, max_output=max_output, timeout=180)
        if check and r.exit_code != 0:
            err = (r.stderr or r.stdout).strip()
            if "permission denied" in err.lower() and "docker.sock" in err:
                err += "\n[提示] 当前用户无权访问 docker，可加 sudo=true"
            raise ToolFailure(f"{what} 失败：{err[-2000:]}")
        return r

    def jl(text: str) -> list[dict]:
        out = []
        for ln in text.splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    out.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
        return out

    fmt = q("{{json .}}")
    if action == "ps":
        rows = jl((await go(f"{rt} ps {'-a ' if all else ''}--no-trunc --format {fmt}", "ps")).stdout)
        items = [{"name": x.get("Names"), "image": x.get("Image"), "status": x.get("Status"), "state": x.get("State"),
                  "ports": x.get("Ports"), "id": (x.get("ID") or "")[:12], "created": x.get("CreatedAt") or x.get("RunningFor")}
                 for x in rows]
        return {"server": server, "count": len(items), "containers": items}
    if action == "images":
        rows = jl((await go(f"{rt} images --format {fmt}", "images")).stdout)
        return {"server": server, "count": len(rows), "images": [
            {"repo": x.get("Repository"), "tag": x.get("Tag"), "id": x.get("ID"), "size": x.get("Size"),
             "created": x.get("CreatedSince")} for x in rows]}
    if action == "stats":
        rows = jl((await go(f"{rt} stats --no-stream --format {fmt}", "stats")).stdout)
        return {"server": server, "stats": [{"name": x.get("Name"), "cpu": x.get("CPUPerc"), "mem": x.get("MemUsage"),
                                              "mem_pct": x.get("MemPerc"), "net": x.get("NetIO"), "block": x.get("BlockIO"),
                                              "pids": x.get("PIDs")} for x in rows]}
    if not container:
        raise ToolFailure("该 action 需要 container")
    c = q(container)
    if action == "logs":
        cmd = f"{rt} logs --tail {int(tail)} --timestamps " + (f"--since {q(since)} " if since else "") + f"{c} 2>&1"
        r = await go(cmd, "logs", max_output=500_000)
        return {"server": server, "container": container, "logs": r.stdout, "truncated": r.truncated}
    if action == "inspect":
        d = _pjson((await go(f"{rt} inspect {c}", "inspect")).stdout)
        d = d[0] if isinstance(d, list) and d else d
        st_ = d.get("State", {})
        cfg = d.get("Config", {})
        hc = d.get("HostConfig", {})
        return {
            "server": server, "name": (d.get("Name") or "").lstrip("/"), "image": cfg.get("Image"),
            "state": {k: st_.get(k) for k in ("Status", "Running", "ExitCode", "Error", "StartedAt", "FinishedAt", "OOMKilled")},
            "health": (st_.get("Health") or {}).get("Status"), "restart_count": d.get("RestartCount"),
            "restart_policy": (hc.get("RestartPolicy") or {}).get("Name"),
            "ports": (d.get("NetworkSettings") or {}).get("Ports"),
            "mounts": [{"src": m.get("Source"), "dst": m.get("Destination"), "rw": m.get("RW")} for m in d.get("Mounts", [])],
            "env": [app.cm.redact(e.split("=", 1)[0] + "=…") for e in cfg.get("Env") or []],
            "cmd": cfg.get("Cmd"), "entrypoint": cfg.get("Entrypoint"),
            "networks": list(((d.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        }
    if action == "exec":
        if not command:
            raise ToolFailure("exec 需要 command")
        r = await go(f"{rt} exec {c} sh -c {q(command)}", "exec", check=False)
        return {"server": server, "container": container, **r.as_dict()}
    if action in ("start", "stop", "restart", "pause", "unpause", "rm"):
        await go(f"{rt} {action} {c}", action)
        return {"server": server, "container": container, "action": action, "ok": True}
    raise ToolFailure("action 可选：ps / images / stats / logs / inspect / exec / start / stop / restart / pause / unpause / rm")


# ===================================================================== log


def _glob_path(path: str) -> str:
    if any(ch in path for ch in "*?["):
        d, _, base = path.rpartition("/")
        if not re.fullmatch(r"[\w.*?\-\[\]]+", base):
            raise ToolFailure("通配符只允许出现在文件名部分，如 /var/log/nginx/*.log")
        return f"{sh_path(d or '/')}/{base}"
    return sh_path(path)


async def log(app: App, server: str, action: str, *, path: str | None = None, unit: str | None = None,
              container: str | None = None, pattern: str | None = None, lines: int = 100, since: str | None = None,
              ignore_case: bool = False, context: int = 0, max_matches: int = 200, sudo: bool = False) -> dict:
    if sum(x is not None for x in (path, unit, container)) != 1:
        raise ToolFailure("path / unit / container 三选一（unit=\"*\" 表示整个 journal）")
    if action not in ("tail", "search"):
        raise ToolFailure("action 只能是 tail / search")
    if action == "search" and not pattern:
        raise ToolFailure("search 需要 pattern")
    info = await app.pool.info(server)
    lines = max(1, min(int(lines), 5000))
    max_matches = max(1, min(int(max_matches), 5000))
    src = {"path": path} if path else {"unit": unit} if unit else {"container": container}
    if info.is_windows:
        if not path:
            raise ToolFailure("Windows 目标只支持 path（文件日志）")
        if action == "tail":
            r = await ps(app, server, f"Get-Content -Path {ps_quote(path)} -Tail {lines}", max_output=2_000_000)
        else:
            cs = "" if ignore_case else " -CaseSensitive"
            ctx = f" -Context {int(context)},{int(context)}" if context else ""
            r = await ps(app, server, f"Select-String -Path {ps_quote(path)} -Pattern {ps_quote(pattern)}{cs}{ctx} | "
                                      f"Select-Object -Last {max_matches} | ForEach-Object {{ $_.ToString() }}", max_output=2_000_000)
        return {"server": server, **src, "action": action, "output": r.stdout, "truncated": r.truncated}

    if path:
        p = _glob_path(path)
        reader = f"cat -- {p}" if not path.endswith(".gz") else f"zcat -f -- {p}"
        if action == "tail":
            cmd = f"tail -n {lines} -- {p}" if not path.endswith(".gz") else f"{reader} | tail -n {lines}"
    elif unit:
        u = "" if unit == "*" else f"-u {sh_quote(unit)} "
        sn = f"--since {sh_quote(since)} " if since else ""
        reader = f"journalctl {u}{sn}--no-pager -o short-iso"
        cmd = f"journalctl {u}{sn}-n {lines} --no-pager -o short-iso"
    else:
        sn = f"--since {sh_quote(since)} " if since else ""
        reader = f"docker logs --timestamps {sn}{sh_quote(container)} 2>&1"
        cmd = f"docker logs --timestamps --tail {lines} {sn}{sh_quote(container)} 2>&1"
    if action == "search":
        flags = "-nE" + ("i" if ignore_case else "") + (f" -C {int(context)}" if context else "")
        multi = " -H" if path and any(ch in path for ch in "*?[") and not path.endswith(".gz") else ""
        if path and not path.endswith(".gz"):
            cmd = f"grep {flags}{multi} -- {sh_quote(pattern)} {_glob_path(path)} | tail -n {max_matches}"
        else:
            cmd = f"{reader} | grep {flags} -- {sh_quote(pattern)} | tail -n {max_matches}"
    r = await sh(app, server, cmd, sudo=sudo, max_output=2_000_000, timeout=180)
    out = r.stdout
    res: dict[str, Any] = {"server": server, **src, "action": action, "output": out, "truncated": r.truncated}
    if action == "search":
        res["matches"] = sum(1 for ln in out.splitlines() if re.match(r"^(\S+:)?\d+:", ln))
    if r.exit_code not in (0, 1) and not out.strip():
        res["error"] = r.stderr.strip()[-1500:]
        if "Permission denied" in r.stderr and not sudo:
            res["hint"] = "权限不足，加 sudo=true"
    return res


# ===================================================================== audit

BASELINE = r"""
k() { printf '@@%s\n' "$1"; }
k sshd; (sshd -T 2>/dev/null || grep -hvE '^\s*(#|$)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null) | grep -iE '^\s*(port|permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|maxauthtries|x11forwarding)\s'
k ufw; command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -n 1
k firewalld; command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null
k iptables; command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -c '^-A'
k nft; command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -cE '\b(accept|drop|reject)\b'
k updates; if command -v apt >/dev/null 2>&1; then apt list --upgradable 2>/dev/null | grep -c upgradable; elif command -v dnf >/dev/null 2>&1; then dnf -q check-update 2>/dev/null | grep -cE '^[A-Za-z0-9]'; elif command -v yum >/dev/null 2>&1; then yum -q check-update 2>/dev/null | grep -cE '^[A-Za-z0-9]'; fi
k security; command -v apt >/dev/null 2>&1 && apt list --upgradable 2>/dev/null | grep -ci -- '-security'
k reboot; [ -f /var/run/reboot-required ] && echo yes || echo no
k failed; systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}'
k uid0; awk -F: '$3==0{print $1}' /etc/passwd
k emptypw; awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null
k ntp; timedatectl show -p NTPSynchronized --value 2>/dev/null
k fail2ban; systemctl is-active fail2ban 2>/dev/null
k autoupd; systemctl is-enabled unattended-upgrades 2>/dev/null || systemctl is-enabled dnf-automatic.timer 2>/dev/null
k listen; ss -Htln 2>/dev/null | awk '{print $4}'
k root; df -kP / | tail -n 1
k kernel; uname -r
"""


async def audit_baseline(app: App, server: str, *, sudo: bool = False) -> dict:
    info = await app.pool.info(server)
    if info.os != "linux":
        raise ToolFailure("安全基线检查目前只支持 Linux 目标")
    r = await sh(app, server, BASELINE, sudo=sudo, timeout=180)
    s = _sections(r.stdout)
    findings: list[dict] = []

    def add(check: str, level: str, value: Any, advice: str = "") -> None:
        findings.append({"check": check, "level": level, "value": value, **({"advice": advice} if advice else {})})

    sshd = {}
    for ln in s.get("sshd", []):
        p = ln.split(None, 1)
        if len(p) == 2:
            sshd.setdefault(p[0].lower(), p[1].strip())
    if not sshd:
        add("sshd 配置", "unknown", None, "读取不到 sshd 配置，sudo=true 后重试")
    else:
        prl = sshd.get("permitrootlogin", "未设置(默认 prohibit-password)")
        add("PermitRootLogin", "warn" if prl == "yes" else "ok", prl, "改为 prohibit-password 或 no" if prl == "yes" else "")
        pa = sshd.get("passwordauthentication", "未设置(默认 yes)")
        add("PasswordAuthentication", "warn" if pa.startswith(("yes", "未设置")) else "ok", pa,
            "开放了密码登录，建议配合 fail2ban 或改用密钥" if pa.startswith(("yes", "未设置")) else "")
        if sshd.get("permitemptypasswords") == "yes":
            add("PermitEmptyPasswords", "warn", "yes", "必须关闭")
        add("SSH 端口", "info", sshd.get("port", "22"))
    ufw = " ".join(s.get("ufw", []))
    fwd = " ".join(s.get("firewalld", []))
    ipt = int((s.get("iptables") or ["0"])[0] or 0) if (s.get("iptables") or ["0"])[0].isdigit() else 0
    nft = int((s.get("nft") or ["0"])[0] or 0) if (s.get("nft") or ["0"])[0].isdigit() else 0
    fw_on = "active" in ufw and "inactive" not in ufw or "running" in fwd or ipt > 0 or nft > 0
    fw_desc = {"ufw": ufw or None, "firewalld": fwd or None, "iptables_rules": ipt, "nft_rules": nft}
    if not fw_on and not sudo:
        add("防火墙", "unknown", fw_desc, "未检测到启用的防火墙；iptables/nft 需要 root 才能读，sudo=true 再确认")
    else:
        add("防火墙", "ok" if fw_on else "warn", fw_desc, "" if fw_on else "没有启用的防火墙规则")
    upd = (s.get("updates") or [""])[0]
    sec = (s.get("security") or [""])[0]
    if upd.isdigit():
        add("待更新软件包", "warn" if sec.isdigit() and int(sec) > 0 else "ok" if upd == "0" else "info",
            {"total": int(upd), "security": int(sec) if sec.isdigit() else None})
    if (s.get("reboot") or [""])[0] == "yes":
        add("需要重启", "warn", True, "内核或关键库已更新，重启后才生效")
    failed = [x for x in s.get("failed", []) if x.strip()]
    add("失败的 systemd 单元", "warn" if failed else "ok", failed)
    uid0 = [x for x in s.get("uid0", []) if x.strip()]
    add("UID 0 账户", "warn" if set(uid0) - {"root"} else "ok", uid0)
    if s.get("emptypw") and any(x.strip() for x in s["emptypw"]):
        add("空密码账户", "warn", [x for x in s["emptypw"] if x.strip()])
    ntp = (s.get("ntp") or [""])[0]
    if ntp:
        add("时间同步", "ok" if ntp == "yes" else "warn", ntp)
    f2b = (s.get("fail2ban") or [""])[0]
    add("fail2ban", "ok" if f2b == "active" else "info", f2b or "未安装")
    au = (s.get("autoupd") or [""])[0]
    add("自动安全更新", "ok" if au == "enabled" else "info", au or "未配置")
    exposed = sorted({ln.rpartition(":")[2] for ln in s.get("listen", []) if ln.startswith(("0.0.0.0:", "*:", "[::]:"))},
                     key=lambda x: int(x) if x.isdigit() else 0)
    add("对外监听端口(TCP)", "info", exposed)
    rt = (s.get("root") or [""])[0].split()
    if len(rt) >= 5:
        pct = int(rt[4].rstrip("%")) if rt[4].rstrip("%").isdigit() else 0
        add("根分区使用率", "warn" if pct >= 90 else "ok", f"{pct}%")
    add("内核", "info", (s.get("kernel") or [""])[0])
    summary = {lv: sum(1 for f in findings if f["level"] == lv) for lv in ("warn", "unknown", "ok", "info")}
    return {"server": server, "sudo": sudo, "summary": summary, "findings": findings}


def _parse_openssl_date(s: str) -> float | None:
    s = re.sub(r"\s+", " ", s.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return calendar.timegm(time.strptime(s, fmt))
        except ValueError:
            continue
    return None


def _tls_local(host: str, port: int, timeout: float = 10) -> dict:
    res: dict[str, Any] = {"domain": host, "port": port, "checked_from": "local"}
    ctx = ssl.create_default_context()
    cert = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                res["tls_version"] = ss.version()
        res["valid"] = True
    except ssl.SSLCertVerificationError as e:
        res["valid"] = False
        res["error"] = e.verify_message or str(e)
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        ctx2.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx2.wrap_socket(sock, server_hostname=host) as ss:
                    der = ss.getpeercert(binary_form=True)
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
                f.write(ssl.DER_cert_to_PEM_cert(der))
            try:
                cert = ssl._ssl._test_decode_cert(f.name)  # type: ignore[attr-defined]
            finally:
                Path(f.name).unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass
    except (OSError, ssl.SSLError) as e:
        return {**res, "valid": False, "error": f"连接失败：{e}"}
    if cert:
        exp = ssl.cert_time_to_seconds(cert["notAfter"]) if cert.get("notAfter") else None
        res["subject"] = dict(x[0] for x in cert.get("subject", ()))
        res["issuer"] = dict(x[0] for x in cert.get("issuer", ())).get("organizationName") or \
            dict(x[0] for x in cert.get("issuer", ())).get("commonName")
        res["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]
        if exp:
            res["expires"] = time.strftime("%Y-%m-%d", time.gmtime(exp))
            res["days_left"] = int((exp - time.time()) // 86400)
    return res


async def audit_tls(app: App, server: str | None, domains: list[str], *, port: int = 443, warn_days: int = 21) -> dict:
    if not domains:
        raise ToolFailure("需要 domains")
    results = []
    if server is None:
        results = await asyncio.gather(*(asyncio.to_thread(_tls_local, d, port) for d in domains))
    else:
        info = await app.pool.info(server)
        if info.is_windows:
            raise ToolFailure("从 Windows 目标发起 TLS 检查暂不支持；不传 server 可从本机检查")
        for d in domains:
            hp = sh_quote(f"{d}:{port}")
            script = (f"out=$(echo | timeout 15 openssl s_client -servername {sh_quote(d)} -connect {hp} 2>&1); "
                      "echo \"$out\" | grep -m1 'Verify return code'; echo @@cert; "
                      "echo \"$out\" | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName 2>/dev/null")
            r = await sh(app, server, script, timeout=30)
            head, _, cert = r.stdout.partition("@@cert")
            res: dict[str, Any] = {"domain": d, "port": port, "checked_from": server}
            m = re.search(r"Verify return code: (\d+) \(([^)]*)\)", head)
            if m:
                res["valid"] = m.group(1) == "0"
                if m.group(1) != "0":
                    res["error"] = m.group(2)
            for ln in cert.splitlines():
                ln = ln.strip()
                if ln.startswith("notAfter="):
                    exp = _parse_openssl_date(ln[9:])
                    if exp:
                        res["expires"] = time.strftime("%Y-%m-%d", time.gmtime(exp))
                        res["days_left"] = int((exp - time.time()) // 86400)
                elif ln.startswith("issuer="):
                    res["issuer"] = ln[7:].strip()
                elif ln.startswith("subject="):
                    res["subject"] = ln[8:].strip()
                elif "DNS:" in ln:
                    res["san"] = re.findall(r"DNS:([^,\s]+)", ln)[:20]
            if "expires" not in res and "valid" not in res:
                res["valid"] = False
                res["error"] = (r.stdout + r.stderr).strip()[-500:] or "无法获取证书（openssl 不存在或连接失败）"
            results.append(res)
    for x in results:
        dl = x.get("days_left")
        x["level"] = "warn" if (x.get("valid") is False or (dl is not None and dl < warn_days)) else "ok"
    return {"results": list(results), "warn_days": warn_days}
