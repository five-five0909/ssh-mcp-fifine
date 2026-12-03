"""命令行入口。

  ssh-mcp-fifine [--config PATH]                      # 默认：stdio MCP 服务
  ssh-mcp-fifine serve --transport http [--port 8765] # HTTP 共享服务（必须有 token）
  ssh-mcp-fifine init | list | test | doctor | print-config

配置文件路径优先级：--config > 环境变量 SSH_MCP_CONFIG > ~/.ssh-mcp/servers.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import shutil
import sys
from pathlib import Path

from .config import DEFAULT_PATH, ENV_CONFIG, EXAMPLE_CONFIG, IS_WINDOWS, ConfigError, ConfigManager, permission_warning, resolve_config_path

ENV_TOKEN = "SSH_MCP_TOKEN"
NAME = "ssh-mcp-fifine"


def err(*a) -> None:
    print(*a, file=sys.stderr)


def _token(args, cm: ConfigManager | None) -> str | None:
    tok = getattr(args, "token", None) or os.environ.get(ENV_TOKEN)
    if not tok and cm is not None:
        try:
            tok = cm.cfg.http.token
        except ConfigError:
            tok = None
    if tok in (None, "", "__TOKEN__"):
        return None
    return tok


# ---------------------------------------------------------------- serve


def cmd_serve(args) -> int:
    path = resolve_config_path(args.config)
    if w := permission_warning(path):
        err(f"[ssh-mcp-fifine] 警告：{w}")
    from .server import build

    if args.transport == "stdio":
        mcp, _ = build(path)
        mcp.run(transport="stdio", show_banner=False)
        return 0

    cm = ConfigManager(path)
    try:
        http = cm.cfg.http
    except ConfigError as e:
        err(f"配置错误：{e}")
        return 2
    token = _token(args, cm)
    if not token:
        err(f"HTTP 模式必须设置访问令牌：配置文件 http.token、--token 或环境变量 {ENV_TOKEN}。"
            f"可运行 `{NAME} init --force` 重新生成带令牌的配置，或手动填一个随机串。")
        return 2
    host, port, mpath = args.host or http.host, args.port or http.port, args.path or http.path
    if host not in ("127.0.0.1", "localhost", "::1"):
        err(f"[ssh-mcp-fifine] 注意：监听 {host}，局域网可访问；已启用令牌认证，建议配合防火墙或只在内网使用。")
    mcp, _ = build(path, http_token=token)
    err(f"[ssh-mcp-fifine] HTTP 服务 http://{host}:{port}{mpath}  配置 {path}")
    mcp.run(transport="http", host=host, port=port, path=mpath, show_banner=False)
    return 0


# ---------------------------------------------------------------- init


def cmd_init(args) -> int:
    path = resolve_config_path(args.config)
    if path.exists() and not args.force:
        err(f"{path} 已存在。用 --force 覆盖（会先备份为 .bak）。")
        return 1
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_name(path.name + ".bak")
        shutil.copy2(path, backup)
        print(f"已备份原文件到 {backup}")
    text = EXAMPLE_CONFIG.replace("__TOKEN__", secrets.token_urlsafe(32))
    # 先建 600 文件再写内容，避免明文短暂可读
    if not IS_WINDOWS:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o600)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    else:
        path.write_text(text, encoding="utf-8")
    print(f"已生成 {path}")
    print("编辑其中的 servers 后运行：")
    print(f"  {NAME} --config {path} test")
    print(f"  {NAME} --config {path} print-config --client claude")
    return 0


# ---------------------------------------------------------------- list / test / doctor


def _cm(args) -> ConfigManager:
    return ConfigManager(resolve_config_path(args.config))


def cmd_list(args) -> int:
    cm = _cm(args)
    try:
        cfg = cm.cfg
    except ConfigError as e:
        err(str(e))
        return 2
    print(f"配置：{cm.path}")
    for name, s in cfg.servers.items():
        addr = f"{s.username + '@' if s.username else ''}{s.host}:{s.port}"
        extra = []
        if s.jump:
            extra.append(f"via {s.jump}")
        if s.os != "auto":
            extra.append(s.os)
        if s.tags:
            extra.append("tags=" + ",".join(s.tags))
        print(f"  {name:<24} {addr:<36} {'+'.join(s.auth_kinds()):<16} {' '.join(extra)}")
    for g, members in cfg.groups.items():
        print(f"  group:{g} = {', '.join(members)}")
    return 0


def cmd_test(args) -> int:
    from .app import App
    from .pool import SSHError

    app = App(resolve_config_path(args.config))
    try:
        names = app.cm.resolve_targets(args.names or ["all"])
    except ConfigError as e:
        err(str(e))
        return 2

    async def one(n: str):
        try:
            info = await asyncio.wait_for(app.pool.info(n), timeout=app.cm.server(n).connect_timeout + 30)
            return n, True, f"{info.os} {info.user}@{info.hostname} home={info.home}"
        except SSHError as e:
            return n, False, f"[{e.kind}] {app.cm.redact(str(e))}"
        except Exception as e:  # noqa: BLE001
            return n, False, app.cm.redact(f"{type(e).__name__}: {e}")

    async def main():
        try:
            return await asyncio.gather(*(one(n) for n in names))
        finally:
            await app.shutdown()

    results = asyncio.run(main())
    bad = 0
    for n, ok, msg in results:
        bad += not ok
        print(f"  {'OK  ' if ok else 'FAIL'} {n:<24} {msg}")
    print(f"{len(results) - bad}/{len(results)} 可用")
    return 1 if bad else 0


def cmd_doctor(args) -> int:
    path = resolve_config_path(args.config)
    src = "--config" if args.config else (f"${ENV_CONFIG}" if os.environ.get(ENV_CONFIG) else "默认")
    print(f"配置路径：{path}（来源：{src}）")
    print(f"Python：{sys.version.split()[0]}  平台：{sys.platform}")
    if not path.exists():
        print(f"  ✗ 文件不存在，运行 `{NAME} init`")
        return 2
    if w := permission_warning(path):
        print(f"  ! {w}")
    else:
        print("  ✓ 文件权限")
    cm = ConfigManager(path)
    try:
        cfg = cm.cfg
    except ConfigError as e:
        print(f"  ✗ 配置无效：{e}")
        return 2
    print(f"  ✓ 配置有效：{len(cfg.servers)} 台服务器，{len(cfg.groups)} 个分组")
    for name, s in cfg.servers.items():
        kp = s.resolved_key_path()
        if kp and not kp.exists():
            print(f"  ✗ {name}: 私钥 {kp} 不存在")
        if s.password_env and not os.environ.get(s.password_env):
            print(f"  ! {name}: 环境变量 {s.password_env} 未设置")
        if not s.auth_kinds():
            print(f"  ! {name}: 没有配置任何认证方式，将只尝试 ssh-agent / 默认密钥")
    print(f"  {'✓' if _token(args, cm) else '!'} HTTP 令牌{'已设置' if _token(args, cm) else '未设置（仅 stdio 可用）'}")
    print(f"  审计日志：{cm.audit_path() if cfg.audit.enabled else '已关闭'}")
    return 0


# ---------------------------------------------------------------- print-config


def _launch_cmd() -> list[str]:
    exe = shutil.which(NAME)
    if exe:
        return [str(Path(exe).resolve())]
    return [sys.executable, "-m", "ssh_mcp_fifine"]


def cmd_print_config(args) -> int:
    path = resolve_config_path(args.config)
    cmd = _launch_cmd()
    full = cmd + ["--config", str(path)]
    if args.mode == "http":
        cm = ConfigManager(path)
        try:
            http = cm.cfg.http
        except ConfigError as e:
            err(str(e))
            return 2
        host = "127.0.0.1" if http.host in ("0.0.0.0", "::") else http.host
        url = f"http://{host}:{http.port}{http.path}"
        tok = _token(args, cm) if args.show_token else "<token>"
        if args.client == "claude":
            print(f"claude mcp add --transport http --scope user {NAME} {url} --header \"Authorization: Bearer {tok}\"")
        elif args.client == "json":
            print(json.dumps({"mcpServers": {NAME: {"type": "http", "url": url,
                                                    "headers": {"Authorization": f"Bearer {tok}"}}}},
                             indent=2, ensure_ascii=False))
        else:
            err("Codex 请使用 stdio 模式（--mode stdio）；HTTP 方式请按你所用 Codex 版本文档配置 url 与 Bearer 令牌。")
            return 2
        if not args.show_token:
            err(f"（令牌已隐藏；加 --show-token 显示，或从 {path} 的 http.token 复制）")
        err(f"先启动服务：{' '.join(cmd)} --config {path} serve --transport http")
        return 0

    if args.client == "claude":
        quoted = " ".join(f'"{c}"' if " " in c else c for c in full)
        print(f"claude mcp add --scope user {NAME} -- {quoted}")
    elif args.client == "json":
        print(json.dumps({"mcpServers": {NAME: {"command": full[0], "args": full[1:]}}}, indent=2, ensure_ascii=False))
    else:
        args_toml = ", ".join(json.dumps(c) for c in full[1:])
        print(f"[mcp_servers.{NAME}]\ncommand = {json.dumps(full[0])}\nargs = [{args_toml}]")
    err(f"也可以不写 --config，改为设置环境变量 {ENV_CONFIG}={path}")
    return 0


# ---------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", "-c", default=argparse.SUPPRESS,
                        help=f"servers.json 路径（默认取 ${ENV_CONFIG}，再默认 {DEFAULT_PATH}）")

    p = argparse.ArgumentParser(prog=NAME, parents=[common], description="SSH MCP 服务（AsyncSSH + FastMCP）")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("serve", parents=[common], help="启动 MCP 服务（默认 stdio）")
    s.add_argument("--transport", "-t", choices=["stdio", "http"], default="stdio")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.add_argument("--path")
    s.add_argument("--token", help=f"HTTP 令牌（也可用 ${ENV_TOKEN} 或配置 http.token）")
    s.set_defaults(fn=cmd_serve)

    i = sub.add_parser("init", parents=[common], help="生成示例配置（含随机 HTTP 令牌，权限 600）")
    i.add_argument("--force", action="store_true")
    i.set_defaults(fn=cmd_init)

    sub.add_parser("list", parents=[common], help="列出服务器").set_defaults(fn=cmd_list)

    t = sub.add_parser("test", parents=[common], help="测试连接")
    t.add_argument("names", nargs="*", help="服务器名 / group:x / tag:x / all")
    t.set_defaults(fn=cmd_test)

    sub.add_parser("doctor", parents=[common], help="检查配置").set_defaults(fn=cmd_doctor)

    pc = sub.add_parser("print-config", parents=[common], help="打印各 Agent 的 MCP 注册配置")
    pc.add_argument("--client", choices=["claude", "json", "codex"], default="claude")
    pc.add_argument("--mode", choices=["stdio", "http"], default="stdio")
    pc.add_argument("--show-token", action="store_true")
    pc.set_defaults(fn=cmd_print_config)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not hasattr(args, "config"):
        args.config = None
    if not getattr(args, "cmd", None):
        args.transport, args.host, args.port, args.path, args.token = "stdio", None, None, None, None
        args.fn = cmd_serve
    try:
        return args.fn(args) or 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
