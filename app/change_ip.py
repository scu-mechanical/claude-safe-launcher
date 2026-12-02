"""Register an explicitly entered fixed exit after the normal network checks pass."""
import argparse
import asyncio
import ipaddress
import json
import msvcrt
import os
from pathlib import Path
import sys
import tempfile

import guard
from runtime import STATE

HERE = STATE


def public_ipv4(text):
    try:
        addr = ipaddress.IPv4Address(text.strip())
        if addr.is_global and not addr.is_multicast:
            return str(addr)
    except ValueError:
        pass
    raise ValueError("请输入服务商分配的公网 IPv4 地址，例如四段以点分隔的数字。")


def replace_config(path, cfg):
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ip-", suffix=".tmp", delete=False)
    tmp_path = Path(tmp.name)
    try:
        with tmp:
            tmp.write((json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def register(value, port, profile):
    expected = public_ipv4(value)
    if not 1 <= port <= 65535:
        raise ValueError("请输入 1 到 65535 之间的代理端口。")
    HERE.mkdir(parents=True, exist_ok=True)
    path = HERE / "config.json"
    # Windows drops the byte-range lock automatically if the updating process exits.
    with (HERE / ".ip-update.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise RuntimeError("另一个更换窗口正在核验，请等它结束后再试。") from exc
        initial = path.read_bytes() if path.exists() else None
        candidate = dict(guard.preflight.capture_baseline(profile), expected_ipv4=expected, upstream_port=port)
        if initial is not None:
            previous = json.loads(initial.decode("utf-8-sig"))
            if previous["verified_profile_sha256"] != candidate["verified_profile_sha256"]:
                print("检测到代理分流或协议变更，正在完整核对新配置。", flush=True)
        guard.preflight.check_baseline(candidate)
        print(f"正在通过当前 v2rayN 核验 {expected} …", flush=True)
        if asyncio.run(guard.serve(candidate, None, True)):
            raise RuntimeError("出口核验失败。")
        if (path.read_bytes() if path.exists() else None) != initial or not guard.config_matches(candidate):
            raise RuntimeError("核验期间配置发生变化，请重新运行。")
        guard.preflight.check_baseline(candidate)
        replace_config(path, candidate)
        print(f"已登记固定 IPv4 {expected} 和代理端口 {port}。")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", required=True, help="服务商分配的新固定 IPv4")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--xray-config", required=True, type=Path)
    args = parser.parse_args()
    try:
        register(args.ip, args.port, args.xray_config)
        return 0
    except (EOFError, KeyboardInterrupt):
        print("已取消。")
        return 1
    except (OSError, RuntimeError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(f"未完成更换：{exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
