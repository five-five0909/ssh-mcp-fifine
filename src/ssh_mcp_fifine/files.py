"""远程文件：读、写（原子/备份/sudo）、精确编辑、文件系统操作、内容搜索。"""

from __future__ import annotations

import base64
import difflib
import fnmatch
import posixpath
import secrets
import stat as st
import time
from typing import TYPE_CHECKING, Any

import asyncssh

from .pool import classify
from .remote import ToolFailure, ensure_ok, ps, ps_quote, run, sh, sh_path, sh_quote

if TYPE_CHECKING:
    from .app import App

READ_DEFAULT = 100_000
EDIT_CAP = 10_000_000


def _iso(ts: float | int | None) -> str | None:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else None


def _ftype(perm: int | None, t: int | None = None) -> str:
    if t is not None:
        return {1: "file", 2: "dir", 3: "link"}.get(t, "other")
    if perm is None:
        return "unknown"
    if st.S_ISDIR(perm):
        return "dir"
    if st.S_ISLNK(perm):
        return "link"
    if st.S_ISREG(perm):
        return "file"
    return "other"


def _attrs(a: asyncssh.SFTPAttrs) -> dict:
    return {
        "type": _ftype(a.permissions),
        "size": a.size,
        "mode": oct(st.S_IMODE(a.permissions)) if a.permissions is not None else None,
        "mtime": _iso(a.mtime),
        "uid": a.uid,
        "gid": a.gid,
    }


def _is_binary(data: bytes) -> bool:
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError as e:
        return e.start < len(sample) - 4  # 末尾被截断的多字节字符不算


def _sftp_err(e: Exception, path: str) -> ToolFailure:
    if isinstance(e, asyncssh.SFTPNoSuchFile):
        return ToolFailure(f"不存在：{path}")
    if isinstance(e, asyncssh.SFTPPermissionDenied):
        return ToolFailure(f"权限不足：{path}（可加 sudo=true）")
    if isinstance(e, asyncssh.SFTPError):
        return ToolFailure(f"SFTP 错误：{path}：{e.reason}")
    if isinstance(e, ToolFailure):
        return e
    return ToolFailure(str(classify(e)))


# ===================================================================== read


async def read_file(
    app: App,
    server: str,
    path: str,
    *,
    offset: int = 0,
    length: int | None = None,
    start_line: int | None = None,
    max_lines: int | None = None,
    tail_lines: int | None = None,
    line_numbers: bool = False,
    as_base64: bool = False,
    sudo: bool = False,
) -> dict:
    length = length or READ_DEFAULT
    if sudo:
        return await _read_sudo(app, server, path, offset, length, start_line, max_lines, tail_lines, line_numbers)
    p = await app.rpath(server, path)
    conn = await app.pool.get(server)
    try:
        async with conn.start_sftp_client() as sftp:
            a = await sftp.stat(p)
            if a.permissions is not None and st.S_ISDIR(a.permissions):
                raise ToolFailure(f"{path} 是目录，请用 ssh_fs action=ls")
            size = a.size or 0
            async with sftp.open(p, "rb") as f:
                if tail_lines:
                    data = await _read_tail(f, size, tail_lines)
                    text = app.cm.redact(data.decode("utf-8", "replace"))
                    lines = text.splitlines(keepends=True)[-tail_lines:]
                    return _fmt_lines(path, size, lines, None, line_numbers, extra={"mode": "tail"})
                if start_line or max_lines:
                    return await _read_lines(f, path, size, start_line or 1, max_lines or 500, line_numbers)
                data = await f.read(length, offset)
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, path) from None
    end = offset + len(data)
    res: dict[str, Any] = {"path": path, "size": size, "range": [offset, end], "eof": end >= size}
    if not res["eof"]:
        res["next_offset"] = end
    if as_base64:
        res["base64"] = base64.b64encode(data).decode()
        return res
    if _is_binary(data):
        raise ToolFailure(f"{path} 看起来是二进制文件（{size} 字节）。用 ssh_download 下载，或 as_base64=true 读取")
    text = data.decode("utf-8", "replace")
    if line_numbers:
        text = "".join(f"{i:6}\t{ln}" for i, ln in enumerate(text.splitlines(keepends=True), 1))
    res["content"] = app.cm.redact(text)
    return res


async def _read_tail(f, size: int, n: int) -> bytes:
    chunk, pos, data = 65536, size, b""
    while pos > 0 and data.count(b"\n") <= n and len(data) < 20_000_000:
        step = min(chunk, pos)
        pos -= step
        data = await f.read(step, pos) + data
    return data


async def _read_lines(f, path: str, size: int, start: int, count: int, numbers: bool) -> dict:
    pos, line_no, buf, out = 0, 1, b"", []
    done = False
    while not done:
        chunk = await f.read(65536, pos)
        if not chunk:
            break
        pos += len(chunk)
        buf += chunk
        *complete, buf = buf.split(b"\n")
        for ln in complete:
            if line_no >= start:
                out.append(ln + b"\n")
                if len(out) >= count:
                    done = True
                    break
            line_no += 1
    if not done and buf and line_no >= start:
        out.append(buf)
    lines = [x.decode("utf-8", "replace") for x in out]
    has_more = done and pos < size or done and bool(buf)
    return _fmt_lines(path, size, lines, start, numbers, extra={"has_more": has_more,
                                                                 **({"next_start_line": start + len(lines)} if has_more else {})})


def _fmt_lines(path: str, size: int, lines: list[str], start: int | None, numbers: bool, extra: dict) -> dict:
    if numbers and start:
        text = "".join(f"{i:6}\t{ln}" for i, ln in enumerate(lines, start))
    else:
        text = "".join(lines)
    return {"path": path, "size": size, "lines": len(lines), **({"start_line": start} if start else {}), **extra,
            "content": text}


async def _read_sudo(app, server, path, offset, length, start_line, max_lines, tail_lines, numbers) -> dict:
    q = sh_path(path)
    if tail_lines:
        cmd = f"tail -n {int(tail_lines)} -- {q}"
    elif start_line or max_lines:
        a = int(start_line or 1)
        b = a + int(max_lines or 500) - 1
        cmd = f"sed -n '{a},{b}p' -- {q}"
    else:
        cmd = f"tail -c +{int(offset) + 1} -- {q} | head -c {int(length)}"
    r = ensure_ok(await sh(app, server, cmd, sudo=True, max_output=max(length, 2_000_000)), f"sudo 读取 {path}")
    text = r.stdout
    if numbers and (start_line or max_lines):
        text = "".join(f"{i:6}\t{ln}" for i, ln in enumerate(text.splitlines(keepends=True), int(start_line or 1)))
    return {"path": path, "sudo": True, "content": text, "truncated": r.truncated}


async def read_text_whole(app: App, server: str, path: str, sudo: bool) -> str:
    if sudo:
        r = ensure_ok(await sh(app, server, f"cat -- {sh_path(path)}", sudo=True, max_output=EDIT_CAP * 2),
                      f"sudo 读取 {path}")
        if r.truncated:
            raise ToolFailure("文件过大，无法编辑")
        return r.stdout
    p = await app.rpath(server, path)
    conn = await app.pool.get(server)
    try:
        async with conn.start_sftp_client() as sftp:
            a = await sftp.stat(p)
            if (a.size or 0) > EDIT_CAP:
                raise ToolFailure(f"文件 {a.size} 字节，超过编辑上限 {EDIT_CAP}")
            async with sftp.open(p, "rb") as f:
                data = await f.read()
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, path) from None
    if b"\x00" in data[:8192]:
        raise ToolFailure(f"{path} 是二进制文件，不能按文本编辑")
    return data.decode("utf-8", "surrogateescape")


# ===================================================================== write


async def write_file(
    app: App,
    server: str,
    path: str,
    content: str,
    *,
    mode: str = "overwrite",
    atomic: bool = True,
    backup: bool = False,
    make_dirs: bool = True,
    permissions: str | None = None,
    sudo: bool = False,
    is_base64: bool = False,
) -> dict:
    if mode not in ("overwrite", "append", "create"):
        raise ToolFailure("mode 只能是 overwrite / append / create")
    data = base64.b64decode(content) if is_base64 else content.encode("utf-8", "surrogateescape")
    info = await app.pool.info(server)
    if sudo:
        if info.is_windows:
            raise ToolFailure("Windows 目标不支持 sudo")
        return await _write_sudo(app, server, path, data, mode, backup, make_dirs, permissions)
    p = await app.rpath(server, path)
    conn = await app.pool.get(server)
    result: dict[str, Any] = {"path": path, "bytes": len(data), "mode": mode}
    try:
        async with conn.start_sftp_client() as sftp:
            exists = await sftp.exists(p)
            if mode == "create" and exists:
                raise ToolFailure(f"{path} 已存在（mode=create）")
            parent = posixpath.dirname(p)
            if make_dirs and parent and not await sftp.exists(parent):
                await sftp.makedirs(parent, exist_ok=True)
            if backup and exists:
                bak = f"{p}.bak-{time.strftime('%Y%m%d%H%M%S')}"
                await sftp.copy(p, bak)
                result["backup"] = bak
            if mode == "append":
                async with sftp.open(p, "ab") as f:
                    await f.write(data)
            elif atomic:
                tmp = f"{parent + '/' if parent else ''}.{posixpath.basename(p)}.ssh-mcp-{secrets.token_hex(4)}.tmp"
                async with sftp.open(tmp, "wb") as f:
                    await f.write(data)
                if exists:
                    try:
                        old = await sftp.stat(p)
                        if old.permissions is not None:
                            await sftp.chmod(tmp, st.S_IMODE(old.permissions))
                    except asyncssh.SFTPError:
                        pass
                try:
                    await sftp.posix_rename(tmp, p)
                except (asyncssh.SFTPError, Exception):  # noqa: BLE001  服务器不支持 posix-rename（如 Windows）
                    if exists:
                        await sftp.remove(p)
                    await sftp.rename(tmp, p)
            else:
                async with sftp.open(p, "wb") as f:
                    await f.write(data)
            if permissions:
                await sftp.chmod(p, int(permissions, 8))
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, path) from None
    return result


async def _write_sudo(app, server, path, data, mode, backup, make_dirs, permissions) -> dict:
    conn = await app.pool.get(server)
    tmp = f"/tmp/.ssh-mcp-{secrets.token_hex(6)}"
    try:
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(tmp, "wb", asyncssh.SFTPAttrs(permissions=0o600)) as f:
                await f.write(data)
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, tmp) from None
    t, q = sh_quote(tmp), sh_path(path)
    steps = []
    if make_dirs:
        steps.append(f'mkdir -p -- "$(dirname -- {q})"')
    if mode == "create":
        steps.append(f"if [ -e {q} ]; then echo '已存在' >&2; exit 17; fi")
    bak = None
    if backup:
        bak = f"{path}.bak-{time.strftime('%Y%m%d%H%M%S')}"
        steps.append(f"if [ -e {q} ]; then cp -p -- {q} {sh_path(bak)}; fi")
    steps.append(f"cat {t} {'>>' if mode == 'append' else '>'} {q}")
    if permissions:
        steps.append(f"chmod {int(permissions, 8):o} -- {q}")
    try:
        ensure_ok(await sh(app, server, " && ".join(steps), sudo=True), f"sudo 写入 {path}")
    finally:
        await run(app, server, f"rm -f {t}")
    return {"path": path, "bytes": len(data), "mode": mode, "sudo": True, **({"backup": bak} if bak else {})}


# ===================================================================== edit


async def edit_file(
    app: App,
    server: str,
    path: str,
    edits: list[dict],
    *,
    dry_run: bool = False,
    backup: bool = False,
    sudo: bool = False,
) -> dict:
    if not edits:
        raise ToolFailure("edits 不能为空")
    original = await read_text_whole(app, server, path, sudo)
    text = original
    crlf = "\r\n" in original
    applied = []
    for i, e in enumerate(edits, 1):
        old, new = e.get("old_string", e.get("old")), e.get("new_string", e.get("new", ""))
        if old is None or old == "":
            raise ToolFailure(f"第 {i} 处修改缺少 old_string")
        if old == new:
            raise ToolFailure(f"第 {i} 处修改 old_string 与 new_string 相同")
        count = text.count(old)
        if count == 0 and crlf and "\n" in old and "\r\n" not in old:
            old, new = old.replace("\n", "\r\n"), new.replace("\n", "\r\n")
            count = text.count(old)
        if count == 0:
            hint = ""
            first = old.strip().splitlines()[0].strip() if old.strip() else ""
            if first and first in text:
                hint = "（第一行能找到，可能是缩进/空白不一致，先用 ssh_file_read line_numbers=true 核对）"
            raise ToolFailure(f"第 {i} 处修改：old_string 在文件中找不到{hint}")
        if count > 1 and not e.get("replace_all"):
            raise ToolFailure(f"第 {i} 处修改：old_string 出现 {count} 次，请提供更多上下文使其唯一，或设 replace_all=true")
        text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
        applied.append({"index": i, "replacements": count if e.get("replace_all") else 1})
    diff = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True), text.splitlines(keepends=True), f"a/{path}", f"b/{path}", n=2
        )
    )
    if len(diff) > 20000:
        diff = diff[:20000] + "\n…[diff 已截断]"
    res: dict[str, Any] = {"path": path, "applied": applied, "diff": app.cm.redact(diff), "dry_run": dry_run}
    if not dry_run:
        w = await write_file(app, server, path, text, mode="overwrite", backup=backup, sudo=sudo, make_dirs=False)
        if "backup" in w:
            res["backup"] = w["backup"]
    return res


# ===================================================================== fs


async def fs(app: App, server: str, action: str, path: str, **kw) -> dict:
    info = await app.pool.info(server)
    p = await app.rpath(server, path)
    conn = await app.pool.get(server)
    if action in ("cp", "chown") or (action == "chmod" and kw.get("recursive")):
        return await _fs_cmd(app, server, info.is_windows, action, path, **kw)
    try:
        async with conn.start_sftp_client() as sftp:
            if action == "ls":
                return await _ls(sftp, path, p, kw.get("all", False), int(kw.get("limit") or 1000))
            if action == "stat":
                a = await sftp.lstat(p)
                d = {"path": path, **_attrs(a)}
                if d["type"] == "link":
                    try:
                        d["target"] = await sftp.readlink(p)
                    except asyncssh.SFTPError:
                        pass
                return d
            if action == "exists":
                return {"path": path, "exists": await sftp.exists(p)}
            if action == "realpath":
                return {"path": path, "realpath": await sftp.realpath(p)}
            if action == "mkdir":
                await sftp.makedirs(p, exist_ok=True)
                return {"path": path, "created": True}
            if action == "rm":
                if p.rstrip("/") in ("", ".") or p in ("/", "C:/", "c:/") or p.rstrip("/") == info.home.replace("\\", "/").rstrip("/"):
                    raise ToolFailure(f"拒绝删除根目录或家目录本身：{path}")
                try:
                    a = await sftp.lstat(p)
                except asyncssh.SFTPNoSuchFile:
                    return {"path": path, "removed": False, "existed": False}
                if a.permissions is not None and st.S_ISDIR(a.permissions):
                    if kw.get("recursive"):
                        await sftp.rmtree(p)
                    else:
                        await sftp.rmdir(p)
                else:
                    await sftp.remove(p)
                return {"path": path, "removed": True}
            if action == "mv":
                dest = kw.get("dest")
                if not dest:
                    raise ToolFailure("mv 需要 dest")
                dp = await app.rpath(server, dest)
                if kw.get("overwrite"):
                    try:
                        await sftp.posix_rename(p, dp)
                    except Exception:  # noqa: BLE001
                        if await sftp.exists(dp):
                            await sftp.remove(dp)
                        await sftp.rename(p, dp)
                else:
                    if await sftp.exists(dp):
                        raise ToolFailure(f"目标已存在：{dest}（overwrite=true 可覆盖）")
                    await sftp.rename(p, dp)
                return {"path": path, "dest": dest, "moved": True}
            if action == "chmod":
                m = kw.get("mode")
                if not m:
                    raise ToolFailure("chmod 需要 mode，例如 \"644\"")
                await sftp.chmod(p, int(str(m), 8))
                return {"path": path, "mode": str(m)}
            if action == "find":
                return await _find(sftp, path, p, kw)
            if action == "touch":
                if await sftp.exists(p):
                    await sftp.utime(p, (time.time(), time.time()))
                else:
                    async with sftp.open(p, "wb"):
                        pass
                return {"path": path, "touched": True}
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, path) from None
    raise ToolFailure(f"未知 action：{action}")


async def _ls(sftp, path: str, p: str, show_all: bool, limit: int) -> dict:
    items = []
    for n in await sftp.readdir(p):
        if n.filename in (".", ".."):
            continue
        if not show_all and n.filename.startswith("."):
            continue
        a = n.attrs
        items.append({"name": n.filename, "type": _ftype(a.permissions), "size": a.size,
                      "mode": oct(st.S_IMODE(a.permissions)) if a.permissions is not None else None,
                      "mtime": _iso(a.mtime)})
    items.sort(key=lambda x: (x["type"] != "dir", x["name"]))
    total = len(items)
    return {"path": path, "count": total, "entries": items[:limit], **({"truncated": True} if total > limit else {})}


async def _find(sftp, path: str, p: str, kw: dict) -> dict:
    pattern = kw.get("name") or "*"
    ftype = kw.get("type")  # file / dir
    max_depth = int(kw.get("max_depth") or 6)
    limit = int(kw.get("limit") or 500)
    results: list[dict] = []
    stack = [(p, 0)]
    scanned = 0
    while stack and len(results) < limit:
        d, depth = stack.pop()
        try:
            names = await sftp.readdir(d)
        except asyncssh.SFTPError:
            continue
        for n in names:
            if n.filename in (".", ".."):
                continue
            full = f"{d.rstrip('/')}/{n.filename}"
            t = _ftype(n.attrs.permissions)
            scanned += 1
            if fnmatch.fnmatch(n.filename, pattern) and (not ftype or ftype == t):
                results.append({"path": full, "type": t, "size": n.attrs.size, "mtime": _iso(n.attrs.mtime)})
                if len(results) >= limit:
                    break
            if t == "dir" and depth + 1 < max_depth:
                stack.append((full, depth + 1))
    return {"path": path, "pattern": pattern, "count": len(results), "results": results,
            **({"truncated": True} if len(results) >= limit else {})}


async def _fs_cmd(app, server, windows: bool, action: str, path: str, **kw) -> dict:
    if action == "cp":
        dest = kw.get("dest")
        if not dest:
            raise ToolFailure("cp 需要 dest")
        if windows:
            r = await ps(app, server, f"Copy-Item -LiteralPath {ps_quote(path)} -Destination {ps_quote(dest)} -Recurse -Force")
        else:
            r = await run(app, server, f"cp -a -- {sh_path(path)} {sh_path(dest)}", sudo=kw.get("sudo", False))
        ensure_ok(r, "cp")
        return {"path": path, "dest": dest, "copied": True}
    if windows:
        raise ToolFailure(f"Windows 目标不支持 {action}")
    if action == "chown":
        owner = kw.get("owner")
        if not owner:
            raise ToolFailure("chown 需要 owner，例如 \"www-data:www-data\"")
        flag = "-R " if kw.get("recursive") else ""
        ensure_ok(await run(app, server, f"chown {flag}{sh_quote(owner)} -- {sh_path(path)}", sudo=kw.get("sudo", False)), "chown")
        return {"path": path, "owner": owner}
    if action == "chmod":
        ensure_ok(await run(app, server, f"chmod -R {sh_quote(str(kw.get('mode')))} -- {sh_path(path)}",
                            sudo=kw.get("sudo", False)), "chmod -R")
        return {"path": path, "mode": kw.get("mode"), "recursive": True}
    raise ToolFailure(f"未知 action：{action}")


# ===================================================================== grep


async def grep(
    app: App,
    server: str,
    pattern: str,
    path: str,
    *,
    glob: str | None = None,
    ignore_case: bool = False,
    fixed: bool = False,
    context: int = 0,
    max_results: int = 200,
    sudo: bool = False,
) -> dict:
    info = await app.pool.info(server)
    limit = max(1, min(int(max_results), 5000))
    if info.is_windows:
        files = f"Get-ChildItem -LiteralPath {ps_quote(path)} -Recurse -File -ErrorAction SilentlyContinue"
        if glob:
            files += f" -Filter {ps_quote(glob)}"
        sel = f"Select-String -Pattern {ps_quote(pattern)}"
        if fixed:
            sel += " -SimpleMatch"
        if not ignore_case:
            sel += " -CaseSensitive"
        if context:
            sel += f" -Context {int(context)},{int(context)}"
        script = (f"{files} | {sel} | Select-Object -First {limit} | "
                  "ForEach-Object { '{0}:{1}:{2}' -f $_.Path,$_.LineNumber,$_.Line }")
        r = await ps(app, server, script, max_output=2_000_000)
        engine = "Select-String"
    else:
        rg = ["rg", "-n", "--no-heading", "--color", "never"]
        gr = ["grep", "-rnI"]
        if ignore_case:
            rg.append("-i")
            gr.append("-i")
        if fixed:
            rg.append("-F")
            gr.append("-F")
        else:
            gr.append("-E")
        if context:
            rg += ["-C", str(int(context))]
            gr += ["-C", str(int(context))]
        if glob:
            rg += ["-g", sh_quote(glob)]
            gr.append(f"--include={sh_quote(glob)}")
        tail = f"-- {sh_quote(pattern)} {sh_path(path)} 2>/dev/null | head -n {limit}"
        script = (f"if command -v rg >/dev/null 2>&1; then echo '#rg'; {' '.join(rg)} {tail}; "
                  f"else echo '#grep'; {' '.join(gr)} {tail}; fi")
        r = await run(app, server, script, sudo=sudo, max_output=2_000_000)
        engine = "grep"
        lines = r.stdout.splitlines()
        if lines and lines[0] in ("#rg", "#grep"):
            engine = lines[0][1:]
            r.stdout = "\n".join(lines[1:])
    matches = []
    for ln in r.stdout.splitlines():
        parts = ln.split(":", 2) if not info.is_windows else _win_split(ln)
        if len(parts) == 3 and parts[1].isdigit():
            matches.append({"file": parts[0], "line": int(parts[1]), "text": parts[2][:500]})
    return {
        "pattern": pattern,
        "path": path,
        "engine": engine,
        "count": len(matches),
        "matches": matches,
        **({"raw": r.stdout[:50000]} if context else {}),
        **({"truncated": True} if len(r.stdout.splitlines()) >= limit else {}),
    }


def _win_split(line: str) -> list[str]:
    # C:\path\file.txt:12:text —— 盘符里的冒号要跳过
    start = 2 if len(line) > 2 and line[1] == ":" else 0
    i = line.find(":", start)
    if i < 0:
        return [line]
    j = line.find(":", i + 1)
    if j < 0:
        return [line]
    return [line[:i], line[i + 1 : j], line[j + 1 :]]
