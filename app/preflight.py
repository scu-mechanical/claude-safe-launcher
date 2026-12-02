"""Read-only checks through the selected loopback proxy. No system resolver fallback."""
import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess


HERE = Path(__file__).resolve().parent
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
DUAL = "https://api64.ipify.org"
V6 = "https://api6.ipify.org"


def write_log(path, stage, message):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf-8-sig") as file:
        file.write(f"{stamp} [{os.getpid()}] {stage}  {message}\n")


class CheckFailed(RuntimeError):
    stage = None


def fetch(port, url, timeout=7, *, accept=None):
    cmd = [str(SYSTEM / "curl.exe"), "-q", "--silent", "--fail", "--max-time", str(timeout),
           "--max-filesize", "16384", "--proto", "=https", "--noproxy", "never-bypass.invalid",
           "--proxy", f"http://127.0.0.1:{port}", url]
    if accept:
        cmd[-1:-1] = ["--header", "Accept: " + accept]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 2,
                           creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode:
        return None
    return r.stdout


def profile_hash(raw):
    """Fingerprint everything except login and endpoint fields of the first upstream."""
    profile = json.loads(raw.decode("utf-8-sig"))
    first = profile["outbounds"][0]
    if first["protocol"] not in ("http", "socks") or not isinstance(first["settings"], dict):
        raise CheckFailed("代理类型变化，需要重新核验分流。")
    settings = first["settings"]
    for key in ("address", "port", "user", "pass"):
        settings.pop(key, None)
    canonical = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


ASSET_NAMES = ("geosite.dat", "geoip.dat", "xray/xray.exe")


def capture_baseline(path):
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    assets = path.parents[1] / "bin"
    hashes = {}
    for name in ASSET_NAMES:
        with (assets / name).open("rb") as source:
            hashes[name] = hashlib.file_digest(source, "sha256").hexdigest()
    return {"xray_config": str(path), "xray_sha256": hashlib.sha256(raw).hexdigest(),
            "verified_profile_sha256": profile_hash(raw), "xray_assets": hashes}


def check_baseline(cfg):
    try:
        current = capture_baseline(Path(cfg["xray_config"]))
        if any(current[name] != cfg[name] for name in current):
            raise CheckFailed("Xray 配置、运行核心或分流数据库有变化，请核对并重新登记。")
    except (OSError, KeyError, IndexError, TypeError) as exc:
        raise CheckFailed("无法读取已核验的 DNS 基准或 Xray 数据文件。") from exc


def check_dns(port, expected):
    # A fresh authoritative lookup exercises the proxy's own resolution path.
    for _ in range(2):
        url = f"https://{secrets.token_hex(16)}.edns.ip-api.com/json"
        data = fetch(port, url)
        if data is None:
            continue
        try:
            record = json.loads(data)
            resolver = ipaddress.ip_address(record["dns"]["ip"])
            org = record["dns"]["geo"].rsplit(" - ", 1)[-1].strip().casefold()
            if not resolver.is_global or org not in {"cloudflare, inc.", "cloudflare, inc", "cloudflare"}:
                raise CheckFailed(f"DNS 抽测出现预期 Cloudflare 以外的解析器（{resolver}）。请检查 v2rayN 的 DNS 分流。")
            if "edns" in record:
                subnet = ipaddress.ip_network(record["edns"]["ip"], strict=False)
                if ipaddress.ip_address(expected) not in subnet or subnet.prefixlen == 0:
                    raise CheckFailed("DNS 抽测返回了无法与固定出口对应的客户端网段。请检查 DNS 配置。")
            return f"DNS 抽测通过 · Cloudflare（{resolver}），Claude 常用域名分流基准一致"
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    raise CheckFailed("DNS 检测站没有返回可核验的结果。请稍后重试。")


def native_ipv6():
    # Exit 0 means inventory succeeded; empty output or an error is inconclusive.
    ps = """
    $ErrorActionPreference = 'Stop'
    $ips = @(Get-NetIPAddress -AddressFamily IPv6 -PolicyStore ActiveStore |
        Where-Object { $_.AddressState -in 'Preferred','Deprecated' -and $_.IPAddress -match '^[23][0-9A-Fa-f]{3}:' })
    $routes = @(Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore |
        Where-Object { $_.DestinationPrefix -eq '::/0' -and $_.State -ne 'Dead' })
    if ($ips.Count -or $routes.Count) { 'present' } else { 'absent' }
    """
    cmd = [str(SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", ps]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=12, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode == 0 and r.stdout.strip() in (b"present", b"absent"):
            return r.stdout.strip().decode("ascii")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def check_ipv6(port, expected):
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        native = pool.submit(native_ipv6)
        dual = pool.submit(fetch, port, DUAL)
        six = pool.submit(fetch, port, V6)
        dual_result, six_result, local = dual.result(), six.result(), native.result()
    try:
        observed = ipaddress.ip_address((dual_result or b"").decode("ascii").strip())
    except (ValueError, UnicodeError):
        raise CheckFailed("双栈检测站没有确认固定 IPv4 出口。请稍后重试。") from None
    if str(observed) != expected:
        raise CheckFailed(f"双栈站实测出口 {observed}，与固定 IPv4 {expected} 不符。请检查代理。")
    if six_result is not None:
        try:
            addr = ipaddress.IPv6Address(six_result.decode("ascii").strip())
        except (ValueError, UnicodeError):
            raise CheckFailed("IPv6 专站返回了无效结果，请稍后重试。") from None
        raise CheckFailed(f"代理可以使用另一个 IPv6 出口 {addr}。请核对代理的 IPv4 出口设置。")
    if local != "absent":
        detail = "本机存在公网 IPv6 地址或默认路由" if local == "present" else "未能读取 Windows IPv6 状态"
        raise CheckFailed(f"{detail}，IPv6 专站也未能给出结论。请检查当前网卡或 VPN 设置。")
    return "本机未见公网 IPv6 地址及默认路由；双栈实测固定 IPv4；IPv6 专站未返回地址"


def check_network(cfg, port, report, *, dns=True, ipv6=True):
    try:
        check_baseline(cfg)
    except (CheckFailed, OSError, ValueError) as exc:
        error = CheckFailed(str(exc))
        error.stage = "DNS"
        raise error from exc
    # Gate each result; neither probe can bypass the selected proxy.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {}
        if dns:
            jobs[pool.submit(check_dns, port, cfg["expected_ipv4"])] = "DNS"
        if ipv6:
            jobs[pool.submit(check_ipv6, port, cfg["expected_ipv4"])] = "IPv6"
        for job in concurrent.futures.as_completed(jobs):
            stage = jobs[job]
            try:
                message = job.result()
            except CheckFailed as exc:
                exc.stage = stage
                raise
            report(stage, message)
