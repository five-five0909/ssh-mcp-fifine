"""SFTP 传输：上传、下载（单文件原子写 + sha256 校验，目录递归 + 排除规则）、目录增量同步。"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import posixpath
import secrets
import stat as st
import time
from pathlib import Path
from typing import TYPE_CHECKING, Awaitable, Callable

import asyncssh

from .files import _sftp_err
from .remote import ToolFailure, ps, ps_quote, run, sh_quote

if TYPE_CHECKING:
    from .app import App

Progress = Callable[[int, int, str], Awaitable[None]] | None


def _excluded(rel: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    parts = rel.split("/")
    return any(fnmatch.fnmatch(rel, p) or any(fnmatch.fnmatch(x, p) for x in parts) for p in patterns)


def _local(p: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(p))).resolve()


def sha256_local(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


async def sha256_remote(app: App, server: str, rp: str) -> str | None:
    info = await app.pool.info(server)
    if info.is_windows:
        r = await ps(app, server, f"(Get-FileHash -Algorithm SHA256 -LiteralPath {ps_quote(rp)}).Hash.ToLower()")
    else:
        r = await run(app, server, f"(sha256sum -- {sh_quote(rp)} 2>/dev/null || shasum -a 256 -- {sh_quote(rp)}) | awk '{{print $1}}'")
    h = r.stdout.strip().lower()
    return h if len(h) == 64 else None


def _walk_local(root: Path, exclude: list[str]) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = [d for d in dirnames if not _excluded(f"{rel_dir}/{d}".lstrip("/"), exclude)]
        for fn in filenames:
            rel = f"{rel_dir}/{fn}".lstrip("/")
            if _excluded(rel, exclude):
                continue
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            s = fp.stat()
            out[rel] = (s.st_size, int(s.st_mtime))
    return out


async def _walk_remote(sftp, root: str, exclude: list[str]) -> dict[str, tuple[int, int]]:
    out: dict[str, tuple[int, int]] = {}
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        d = f"{root.rstrip('/')}/{rel_dir}" if rel_dir else root
        for n in await sftp.readdir(d):
            if n.filename in (".", ".."):
                continue
            rel = f"{rel_dir}/{n.filename}".lstrip("/")
            if _excluded(rel, exclude):
                continue
            perm = n.attrs.permissions or 0
            if st.S_ISDIR(perm):
                stack.append(rel)
            elif st.S_ISREG(perm):
                out[rel] = (n.attrs.size or 0, int(n.attrs.mtime or 0))
    return out


async def _put_atomic(sftp, local: Path, target: str, progress: Progress) -> None:
    parent = posixpath.dirname(target)
    tmp = f"{parent + '/' if parent else ''}.{posixpath.basename(target)}.ssh-mcp-{secrets.token_hex(4)}.part"

    total = local.stat().st_size
    await sftp.put(str(local), tmp, preserve=True)
    try:
        await sftp.posix_rename(tmp, target)
    except Exception:  # noqa: BLE001
        if await sftp.exists(target):
            await sftp.remove(target)
        await sftp.rename(tmp, target)
    if progress:
        await progress(total, total, target)


async def upload(app: App, server: str, local_path: str, remote_path: str, *, exclude: list[str] | None = None,
                 verify: bool = True, overwrite: bool = True, progress: Progress = None) -> dict:
    src = _local(local_path)
    if not src.exists():
        raise ToolFailure(f"本地路径不存在：{src}")
    exclude = exclude or []
    rp = await app.rpath(server, remote_path)
    conn = await app.pool.get(server)
    start = time.monotonic()
    try:
        async with conn.start_sftp_client() as sftp:
            target = rp
            if remote_path.endswith(("/", "\\")) or (await sftp.exists(rp) and await sftp.isdir(rp)):
                target = f"{rp.rstrip('/')}/{src.name}"
            if src.is_file():
                if not overwrite and await sftp.exists(target):
                    raise ToolFailure(f"远程已存在：{target}（overwrite=true 可覆盖）")
                parent = posixpath.dirname(target)
                if parent:
                    await sftp.makedirs(parent, exist_ok=True)
                await _put_atomic(sftp, src, target, progress)
                res = {"server": server, "local": str(src), "remote": target, "files": 1,
                       "bytes": src.stat().st_size}
            else:
                files = _walk_local(src, exclude)
                total = sum(s for s, _ in files.values())
                done_bytes = 0
                await sftp.makedirs(target, exist_ok=True)
                made: set[str] = set()
                for i, (rel, (size, _)) in enumerate(sorted(files.items()), 1):
                    dst = f"{target}/{rel}"
                    parent = posixpath.dirname(dst)
                    if parent not in made:
                        await sftp.makedirs(parent, exist_ok=True)
                        made.add(parent)
                    if not overwrite and await sftp.exists(dst):
                        continue
                    await sftp.put(str(src / rel), dst, preserve=True)
                    done_bytes += size
                    if progress and (i % 20 == 0 or i == len(files)):
                        await progress(done_bytes, total, rel)
                res = {"server": server, "local": str(src), "remote": target, "files": len(files), "bytes": total}
                if verify:
                    bad = []
                    for rel, (size, _) in files.items():
                        a = await sftp.stat(f"{target}/{rel}")
                        if a.size != size:
                            bad.append(rel)
                    res["verified"] = "size" if not bad else False
                    if bad:
                        res["size_mismatch"] = bad[:50]
                    verify = False
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, remote_path) from None
    if verify and src.is_file():
        lh, rh = sha256_local(src), await sha256_remote(app, server, target)
        res["sha256"] = lh
        res["verified"] = "sha256" if rh == lh else ("unavailable" if rh is None else False)
        if rh and rh != lh:
            raise ToolFailure(f"校验失败：本地 {lh} ≠ 远程 {rh}")
    res["duration_s"] = round(time.monotonic() - start, 2)
    return res


async def download(app: App, server: str, remote_path: str, local_path: str, *, exclude: list[str] | None = None,
                   verify: bool = True, overwrite: bool = True, progress: Progress = None) -> dict:
    rp = await app.rpath(server, remote_path)
    dst = _local(local_path)
    exclude = exclude or []
    conn = await app.pool.get(server)
    start = time.monotonic()
    try:
        async with conn.start_sftp_client() as sftp:
            a = await sftp.stat(rp)
            is_dir = st.S_ISDIR(a.permissions or 0)
            name = posixpath.basename(rp.rstrip("/")) or "download"
            target = dst / name if (local_path.endswith(("/", "\\")) or dst.is_dir()) else dst
            if not is_dir:
                if target.exists() and not overwrite:
                    raise ToolFailure(f"本地已存在：{target}")
                target.parent.mkdir(parents=True, exist_ok=True)
                part = target.with_name(target.name + f".ssh-mcp-{secrets.token_hex(3)}.part")
                await sftp.get(rp, str(part), preserve=True)
                os.replace(part, target)
                res = {"server": server, "remote": rp, "local": str(target), "files": 1, "bytes": a.size}
            else:
                files = await _walk_remote(sftp, rp, exclude)
                total = sum(s for s, _ in files.values())
                done_bytes = 0
                for i, (rel, (size, _)) in enumerate(sorted(files.items()), 1):
                    lp = target / rel
                    if lp.exists() and not overwrite:
                        continue
                    lp.parent.mkdir(parents=True, exist_ok=True)
                    await sftp.get(f"{rp.rstrip('/')}/{rel}", str(lp), preserve=True)
                    done_bytes += size
                    if progress and (i % 20 == 0 or i == len(files)):
                        await progress(done_bytes, total, rel)
                bad = [rel for rel, (size, _) in files.items() if (target / rel).stat().st_size != size]
                res = {"server": server, "remote": rp, "local": str(target), "files": len(files), "bytes": total,
                       "verified": "size" if not bad else False}
                if bad:
                    res["size_mismatch"] = bad[:50]
                verify = False
    except ToolFailure:
        raise
    except OSError as e:
        if isinstance(e, asyncssh.SFTPError):
            raise _sftp_err(e, remote_path) from None
        raise ToolFailure(f"本地写入失败：{e}") from None
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, remote_path) from None
    if verify:
        rh = await sha256_remote(app, server, rp)
        lh = sha256_local(target)
        res["sha256"] = lh
        res["verified"] = "sha256" if rh == lh else ("unavailable" if rh is None else False)
        if rh and rh != lh:
            raise ToolFailure(f"校验失败：远程 {rh} ≠ 本地 {lh}")
    res["duration_s"] = round(time.monotonic() - start, 2)
    return res


async def sync(app: App, server: str, local_dir: str, remote_dir: str, *, direction: str = "up",
               delete: bool = False, exclude: list[str] | None = None, dry_run: bool = False,
               progress: Progress = None) -> dict:
    """按 大小 + 修改时间 增量同步目录。传完会把目标文件 mtime 设成源文件的，下次比较才准确。"""
    if direction not in ("up", "down"):
        raise ToolFailure("direction 只能是 up（本机→远程）或 down（远程→本机）")
    exclude = exclude or []
    ld = _local(local_dir)
    rd = await app.rpath(server, remote_dir)
    conn = await app.pool.get(server)
    start = time.monotonic()
    try:
        async with conn.start_sftp_client() as sftp:
            if direction == "up":
                if not ld.is_dir():
                    raise ToolFailure(f"本地目录不存在：{ld}")
                src = _walk_local(ld, exclude)
                dst = await _walk_remote(sftp, rd, exclude) if await sftp.exists(rd) else {}
            else:
                if not await sftp.exists(rd):
                    raise ToolFailure(f"远程目录不存在：{remote_dir}")
                src = await _walk_remote(sftp, rd, exclude)
                dst = _walk_local(ld, exclude) if ld.exists() else {}
            changed = sorted(r for r, (s, m) in src.items() if r not in dst or dst[r][0] != s or dst[r][1] != m)
            new = [r for r in changed if r not in dst]
            modified = [r for r in changed if r in dst]
            removed = sorted(set(dst) - set(src)) if delete else []
            total = sum(src[r][0] for r in changed)
            plan = {"server": server, "direction": direction, "local": str(ld), "remote": rd,
                    "new": len(new), "modified": len(modified), "deleted": len(removed),
                    "unchanged": len(src) - len(changed), "bytes": total,
                    "files": {"new": new[:100], "modified": modified[:100], "deleted": removed[:100]}}
            if dry_run:
                return {**plan, "dry_run": True}
            done = 0
            made: set[str] = set()
            for i, rel in enumerate(changed, 1):
                size, mtime = src[rel]
                if direction == "up":
                    dp = f"{rd.rstrip('/')}/{rel}"
                    parent = posixpath.dirname(dp)
                    if parent not in made:
                        await sftp.makedirs(parent, exist_ok=True)
                        made.add(parent)
                    await sftp.put(str(ld / rel), dp)
                    await sftp.utime(dp, (mtime, mtime))
                else:
                    lp = ld / rel
                    lp.parent.mkdir(parents=True, exist_ok=True)
                    await sftp.get(f"{rd.rstrip('/')}/{rel}", str(lp))
                    os.utime(lp, (mtime, mtime))
                done += size
                if progress and (i % 20 == 0 or i == len(changed)):
                    await progress(done, total, rel)
            for rel in removed:
                if direction == "up":
                    await sftp.remove(f"{rd.rstrip('/')}/{rel}")
                else:
                    (ld / rel).unlink(missing_ok=True)
    except ToolFailure:
        raise
    except Exception as e:  # noqa: BLE001
        raise _sftp_err(e, remote_dir) from None
    return {**plan, "duration_s": round(time.monotonic() - start, 2)}
