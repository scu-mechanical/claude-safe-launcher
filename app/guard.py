"""Loopback HTTPS CONNECT gateway and IP check for a local Claude Desktop session."""

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from enum import Enum
from pathlib import Path
import preflight
import strict_guard
from runtime import STATE


HERE = STATE
PROBE_URL = "https://v4.api.ipinfo.io/ip"
BACKUP_URL = "https://api.ipify.org"
LOOPBACK = "127.0.0.1"
PERIOD = 20
PROBE_TIMEOUT = 8
HEADER_LIMIT = 8192
CONNECT = re.compile(rb"CONNECT ([a-zA-Z0-9.\-]+:443) HTTP/1\.[01]")

def report(stage, message):
    if os.environ.get("CLAUDE_START_EVENTS") == "1":
        print("GUARD " + json.dumps([stage, message], ensure_ascii=True), flush=True)
    else:
        print(message, flush=True)
        if "--check" in sys.argv:
            try:
                preflight.write_log(HERE / "启动检查.log", "独立检查/" + stage, message)
            except OSError:
                print("本地日志暂时无法写入。", flush=True)


def settings():
    try:
        cfg = json.loads((HERE / "config.json").read_text(encoding="utf-8-sig"))
        ip = ipaddress.IPv4Address(cfg["expected_ipv4"])
        if not ip.is_global or ip.is_multicast or type(cfg["upstream_port"]) is not int or not 1 <= cfg["upstream_port"] <= 65535:
            raise ValueError("固定 IP 或代理端口无效。")
        if not Path(cfg["xray_config"]).is_absolute() or len(cfg["xray_sha256"]) != 64:
            raise ValueError("代理配置基准不完整。")
    except (OSError, KeyError, TypeError):
        raise ValueError("请在设置里登记固定 IPv4、本地 HTTP 代理和 Xray 配置。") from None
    return cfg


def config_matches(cfg):
    try:
        digest = hashlib.sha256(Path(cfg["xray_config"]).read_bytes()).hexdigest()
        return digest == cfg["xray_sha256"]
    except OSError:
        return False


class Result(Enum):
    MATCH = "固定 IPv4 完全匹配"
    WRONG = "出口 IPv4 与订单地址不一致"
    UNKNOWN = "无法通过指定代理确认出口"
    CONFIG = "代理配置已变化或无法读取。请在「设置」核对 Xray 配置，再点「验证并登记」。固定 IPv4 未变时可沿用原值。"


def query_ipv4(cfg, proxy_port, url, timeout=PROBE_TIMEOUT):
    if not config_matches(cfg):
        return Result.CONFIG, None
    curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
    args = [str(curl), "-q", "--silent", "--fail", "--max-time", str(timeout),
            "--proto", "=https", "--noproxy", "never-bypass.invalid",
            "--proxy", f"http://{LOOPBACK}:{proxy_port}", url]
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout + 1,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode:
            return (Result.UNKNOWN if config_matches(cfg) else Result.CONFIG), None
        observed = ipaddress.ip_address(result.stdout.decode("ascii").strip())
        if str(observed) != cfg["expected_ipv4"]:
            return Result.WRONG, str(observed)
        if not config_matches(cfg):
            return Result.CONFIG, None
        return Result.MATCH, str(observed)
    except (ValueError, UnicodeError, OSError, subprocess.TimeoutExpired):
        return (Result.UNKNOWN if config_matches(cfg) else Result.CONFIG), None


def check_one(cfg, proxy_port, url, timeout=PROBE_TIMEOUT):
    return query_ipv4(cfg, proxy_port, url, timeout)[0]


def check_exit(cfg, proxy_port):
    result, observed = query_ipv4(cfg, proxy_port, PROBE_URL)
    if result == Result.UNKNOWN:
        result, observed = query_ipv4(cfg, proxy_port, BACKUP_URL)
    if result == Result.WRONG:
        return False, f"实测出口 {observed}，登记的固定 IPv4 为 {cfg['expected_ipv4']}。请检查所选代理节点。"
    if result == Result.UNKNOWN:
        return False, "无法通过指定代理查到出口。请确认 v2rayN 正在运行、节点可用，然后重试。"
    return result == Result.MATCH, result.value


class Gateway:
    def __init__(self, upstream_port):
        self.upstream_port = upstream_port
        self.last_good = None
        self.generation = 0
        self.writers = set()
        self.accepted = 0
        self.rejected = 0

    def allowed(self):
        return self.stream_allowed()

    def stream_allowed(self):
        return self.last_good is not None and time.monotonic() - self.last_good < PERIOD + PROBE_TIMEOUT + 3

    def set_status(self, passed):
        if passed:
            self.last_good = time.monotonic()
            return
        self.last_good = None
        self.generation += 1
        for writer in tuple(self.writers):
            writer.transport.abort()

    async def forward(self, source, destination, generation):
        while chunk := await source.read(65536):
            if generation != self.generation or not self.stream_allowed():
                return
            destination.write(chunk)
            await destination.drain()

    async def handle(self, client, downstream):
        upstream = None
        pumps = []
        generation = self.generation
        established = False
        try:
            if not self.allowed():
                self.rejected += 1
                downstream.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
                await downstream.drain()
                return
            self.writers.add(downstream)
            request = await asyncio.wait_for(client.readuntil(b"\r\n\r\n"), 5)
            match = CONNECT.fullmatch(request.split(b"\r\n", 1)[0])
            if not match or len(request) > HEADER_LIMIT:
                downstream.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                await downstream.drain()
                return
            target = match.group(1)
            source, upstream = await asyncio.wait_for(
                asyncio.open_connection(LOOPBACK, self.upstream_port, limit=HEADER_LIMIT), 4)
            self.writers.add(upstream)
            if generation != self.generation or not self.allowed():
                return
            upstream.write(b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n\r\n")
            await upstream.drain()
            response = await asyncio.wait_for(source.readuntil(b"\r\n\r\n"), 8)
            if not re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", response.split(b"\r\n", 1)[0]):
                downstream.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                await downstream.drain()
                return
            if generation != self.generation or not self.allowed():
                return
            downstream.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await downstream.drain()
            established = True
            self.accepted += 1
            pumps = [asyncio.create_task(self.forward(client, upstream, generation)),
                     asyncio.create_task(self.forward(source, downstream, generation))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            if not established and not downstream.is_closing():
                try:
                    downstream.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    await downstream.drain()
                except OSError:
                    pass
        finally:
            for task in pumps:
                task.cancel()
            if pumps:
                await asyncio.gather(*pumps, return_exceptions=True)
            for writer in (downstream, upstream):
                if writer:
                    self.writers.discard(writer)
                    writer.close()


async def serve(cfg, exe, check_only, hold=None, engines=(), *, confirm=None, skipped=()):
    if not check_only:
        if hold:
            raise ValueError("Legacy test-hold mode is unavailable in strict mode")
        paths = list(dict.fromkeys([exe, *engines]))
        return await strict_guard.launch(sys.modules[__name__], cfg, exe, paths,
                                        confirm=confirm or sys.stdin.readline, skipped=skipped)
    ok, reason = await asyncio.to_thread(check_exit, cfg, cfg["upstream_port"])
    if not ok:
        stage = "FAIL:配置" if reason == Result.CONFIG.value else "FAIL:IPv4"
        report(stage, reason)
        return 1
    report("IPv4", f"实测出口 {cfg['expected_ipv4']}，与固定 IPv4 匹配")
    gate = Gateway(cfg["upstream_port"])
    gate.set_status(True)
    server = await asyncio.start_server(gate.handle, LOOPBACK, 0, limit=HEADER_LIMIT)
    async with server:
        port = server.sockets[0].getsockname()[1]
        ok, reason = await asyncio.to_thread(check_exit, cfg, port)
        if not ok or not gate.accepted:
            report("FAIL", reason if not ok else "本机代理隧道测试失败")
            return 1
        gate.set_status(True)
        await asyncio.to_thread(preflight.check_network, cfg, port, report)
        gate.set_status(False)
    report("检查", "代理路径检查完成。直接 IPv6、受限 STUN 和持久规则在安全启动时另行核验。")
    return 0


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--desktop", type=Path)
    mode.add_argument("--sync-settings", action="store_true")
    parser.add_argument("--engines", nargs="+", type=Path)
    parser.add_argument("--skip-check", action="append", choices=("dns", "ipv6", "stun"), default=[])
    args = parser.parse_args()
    cfg = settings()
    if args.sync_settings:
        strict_guard.sync_settings(cfg["upstream_port"])
        print("Claude Code proxy settings verified.")
        return 0
    if args.desktop and not args.engines:
        parser.error("enrolled engine paths required")
    return asyncio.run(serve(cfg, args.desktop, args.check, engines=args.engines or [],
                             skipped=args.skip_check))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except preflight.CheckFailed as exc:
        report("FAIL:" + (exc.stage or "检查"), str(exc))
        sys.exit(1)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        report("FAIL", str(exc))
        sys.exit(1)
