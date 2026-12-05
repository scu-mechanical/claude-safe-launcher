"""Strict Windows launcher. Only the manual installer provisions firewall privileges."""
import asyncio
import csv
import ctypes as c
from ctypes import wintypes as w
import ipaddress
import json
import msvcrt
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid
import _winapi
import filters
from runtime import STATE, tool

HERE = STATE
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
ROOT = Path(os.environ["ProgramFiles"]) / "ClaudeSafeLauncher"
PROBE = ROOT / "ClaudeNetworkProbe.exe"
TASK = "ClaudeSafeLauncher-Emergency"
EVIDENCE_TASK = "ClaudeSafeLauncher-ProbeEvidence"
STUN = (("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302))
FLAGS = subprocess.CREATE_NO_WINDOW
RECEIPT_SHARE_MODE = 0x01 | 0x02 | 0x04  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE


class Leak(RuntimeError):
    pass


class IsolationChanged(RuntimeError):
    pass


class StunUnconfirmed(RuntimeError):
    pass


def proxy_env(port):
    proxy = f"http://127.0.0.1:{port}"
    return {"HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "NO_PROXY": "localhost,127.0.0.1"}


def sync_settings(port, path=None):
    path = path or Path(os.environ["USERPROFILE"]) / ".claude/settings.json"
    path.parent.mkdir(exist_ok=True, parents=True)
    old = path.read_bytes() if path.exists() else None
    data = json.loads(old.decode("utf-8-sig")) if old is not None else {}
    if not isinstance(data, dict) or not isinstance(data.setdefault("env", {}), dict):
        raise ValueError("Claude Code settings.json 的 env 必须是 JSON 对象")
    wanted = proxy_env(port)
    env = data["env"]
    merged = {k:v for k,v in env.items() if k.upper() not in wanted}
    merged.update(wanted)
    if env == merged:
        return
    data["env"] = merged
    tmp = path.with_name(path.name + ".claude-guard.tmp")
    with tmp.open("xb") as out:
        try:
            out.write((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        if (path.read_bytes() if path.exists() else None) != old:
            raise RuntimeError("Claude Code 设置被其他程序改动，请重试")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def command(args, timeout=12):
    return subprocess.run(list(map(str,args)), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, creationflags=FLAGS)


def verify_policy(cfg, paths):
    enrolled = {os.path.normcase(str(Path(p).resolve())) for p in (ROOT/"programs.txt").read_text(encoding="utf-8-sig").splitlines()}
    needed = [*paths, PROBE]
    if any(os.path.normcase(str(Path(p).resolve())) not in enrolled for p in needed):
        raise RuntimeError("当前 Claude 程序路径尚未登记到防火墙。请更新保护后重新检查。")
    if (ROOT/"incident.lock").exists():
        raise RuntimeError("上次异常触发了 Claude 网络锁定。核对出口后可在「设置 → 安装 / 修复」中解除。")
    result = command(tool("filters", "inspect", *needed, "--strict", "--port", cfg["upstream_port"]))
    if result.returncode:
        raise RuntimeError("持久出站规则未通过回读，请在「设置 → 安装 / 修复」中处理。")
    if command([SYSTEM/"schtasks.exe","/Query","/TN",TASK]).returncode:
        raise RuntimeError("应用断网任务未登记，请在「设置 → 安装 / 修复」中处理。")


def read_drop_receipt():
    path = str(ROOT / "probe-drops.txt")
    for attempt in range(5):
        try:
            handle = _winapi.CreateFile(path, _winapi.GENERIC_READ, RECEIPT_SHARE_MODE, 0,
                                        _winapi.OPEN_EXISTING, 0, 0)
            break
        except FileNotFoundError:
            return None, set()
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.05)
    # Let the helper atomically replace the receipt while we finish reading this version.
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _winapi.CloseHandle(handle)
        raise
    with open(fd, encoding="utf-8") as receipt:
        data = receipt.read().splitlines()
    token = uuid.UUID(data[0]).hex
    events = set()
    for row in data[1:]:
        stamp, address, remote, local, rule = row.split()
        events.add((int(stamp), str(ipaddress.IPv4Address(address)), int(remote), int(local), int(rule)))
    return token, events


def drop_snapshot():
    previous, _ = read_drop_receipt()
    for _ in range(2):
        result = command([SYSTEM / "schtasks.exe", "/Run", "/TN", EVIDENCE_TASK], timeout=5)
        if result.returncode:
            raise RuntimeError("无法运行只读探针核验任务")
        for _ in range(30):
            time.sleep(0.1)
            token, events = read_drop_receipt()
            if token is not None and token != previous:
                return events
    raise RuntimeError("只读探针核验任务未返回新记录")


def probe_block_ids():
    return filters.strict_ipv4_block_ids(PROBE)


def resolve_stun_targets(port, fetch):
    targets = []
    for host, udp_port in STUN:
        url = f"https://cloudflare-dns.com/dns-query?name={host}&type=A"
        for _ in range(2):
            try:
                data = fetch(port, url, accept="application/dns-json")
                records = json.loads(data or b"{}").get("Answer", [])
                remote = next(ip for r in records if r.get("type") == 1
                              for ip in [ipaddress.IPv4Address(r["data"])] if ip.is_global)
            except (ValueError, KeyError, AttributeError, TypeError, StopIteration, OSError, subprocess.SubprocessError):
                continue
            targets.append((host, remote, udp_port))
            break
        else:
            raise StunUnconfirmed(f"经代理两次均未解析到 {host} 的公网 IPv4。请检查代理和 DNS。")
    return targets


def stun_probe(targets, runner=command, snapshot=drop_snapshot, block_ids=probe_block_ids):
    errors = (ValueError, OSError, IndexError, RuntimeError, subprocess.SubprocessError)
    evidence_error = None
    try:
        baseline = snapshot()
    except errors as exc:
        baseline = None
        evidence_error = str(exc)
    unknown = []
    pending = {}
    for host, remote, udp_port in targets:
        try:
            proc = runner([PROBE, remote, udp_port], timeout=5)
            value = proc.stdout.decode("ascii").strip()
            if proc.returncode == 0:
                if value == "blocked":
                    continue
                mapped = ipaddress.ip_address(value)
                raise Leak(f"STUN {host}:{udp_port} 收到有效映射 {mapped}，受限程序仍可 UDP 直连")
            if proc.returncode == 2 and proc.stderr.startswith(b"source-port="):
                local_port = int(proc.stderr.strip().removeprefix(b"source-port="))
                if 0 < local_port <= 65535:
                    pending[host] = (str(remote), udp_port, local_port)
                    continue
        except (ValueError, OSError, subprocess.SubprocessError):
            pass
        unknown.append(f"{host}（探针未返回有效结果或本地端口）")
    if pending:
        proven = set()
        if baseline is not None:
            try:
                allowed_ids = block_ids()
                proven = {(addr, remote, local) for _, addr, remote, local, rule in snapshot() - baseline
                          if rule in allowed_ids}
            except errors as exc:
                evidence_error = str(exc)
        unknown.extend(f"{host}（缺少本轮内核拦截记录）"
                       for host, attempt in pending.items() if attempt not in proven)
    if unknown:
        detail = "、".join(unknown)
        if pending and evidence_error:
            detail += "。只读回执异常：" + evidence_error
        raise StunUnconfirmed("STUN 未能确认 Windows 拦截：" + detail)
    if pending:
        return f"两个公共 STUN 请求均被 Windows 拦截，其中 {len(pending)} 个已匹配本次套接字与内核拦截规则"
    return "两个公共 STUN 请求均被 Windows 拒绝（10013）"


async def retry_stun(targets, log):
    try:
        await asyncio.to_thread(stun_probe, targets)
        return
    except StunUnconfirmed as exc:
        log("STUN复查", str(exc) + "。2 秒后重新探测。")
    await asyncio.sleep(2)
    try:
        await asyncio.to_thread(stun_probe, targets)
    except StunUnconfirmed as exc:
        raise StunUnconfirmed("两轮 STUN 均未确认拦截，已保留会话并继续监测。" + str(exc)) from exc
    log("STUN复查", "再次探测已确认 Windows 拦截。")


def protected_proxy(port):
    result=command([PROBE,"proxy",port],timeout=6)
    if result.returncode or result.stdout.strip()!=b"proxy-ok":
        raise RuntimeError("受限探针无法通过已放行的本机端口建立 HTTPS 隧道，请检查 v2rayN 和防火墙。")


def direct_ipv6():
    uncertain = False
    for address in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.settimeout(2.5)
                sock.connect((address,443,0,0))
                raise IsolationChanged("本机 IPv6 可直接连通公网。请在当前网卡属性中取消 TCP/IPv6，并检查 VPN 网卡。")
        except OSError as exc:
            if getattr(exc, "winerror", None) not in (10047,10049,10051,10065,10013):
                uncertain = True
    if uncertain:
        raise RuntimeError("本机公网 IPv6 直连探测结果不确定，请检查当前网卡的 TCP/IPv6 设置。")
    return "两个公网 IPv6 地址的直连均被本机拒绝或无路由"


def session_id():
    sid = w.DWORD()
    if not c.windll.kernel32.ProcessIdToSessionId(os.getpid(),c.byref(sid)):
        raise c.WinError()
    return sid.value


def issue_kills():
    """Issue taskkill first, concurrently for the two native image names."""
    procs = []
    sid = session_id()
    for image in ("claude.exe","claude-code.exe"):
        procs.append(subprocess.Popen([str(SYSTEM/"taskkill.exe"),"/F","/T","/IM",image,
                                      "/FI",f"SESSION eq {sid}"],stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=FLAGS))
    return procs


def wait_for_kills(procs):
    for proc in procs:
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def claude_pids():
    r = command([SYSTEM/"tasklist.exe","/FO","CSV","/NH","/FI",f"SESSION eq {session_id()}"])
    if r.returncode:
        raise RuntimeError("无法确认旧 Claude 进程是否已退出")
    return [int(row[1]) for row in csv.reader(r.stdout.decode("mbcs", errors="replace").splitlines())
            if len(row)>1 and row[0].lower() in ("claude.exe","claude-code.exe")]


def remaining_claude():
    return bool(claude_pids())


class BasicLimits(c.Structure):
    _fields_ = [("per_process",c.c_int64),("per_job",c.c_int64),("flags",w.DWORD),
                ("min_ws",c.c_size_t),("max_ws",c.c_size_t),("active",w.DWORD),
                ("affinity",c.c_size_t),("priority",w.DWORD),("scheduling",w.DWORD)]


class Limits(c.Structure):
    _fields_ = [("basic",BasicLimits),("io",c.c_uint64*6),("memory",c.c_size_t*4)]


kernel = c.WinDLL("kernel32",use_last_error=True)
def native(name, result, *args):
    fn = getattr(kernel,name)
    fn.argtypes, fn.restype = args, result
    return fn

new_job = native("CreateJobObjectW",w.HANDLE,w.LPVOID,w.LPCWSTR)
set_job = native("SetInformationJobObject",w.BOOL,w.HANDLE,c.c_int,w.LPVOID,w.DWORD)
assign = native("AssignProcessToJobObject",w.BOOL,w.HANDLE,w.HANDLE)
end_job = native("TerminateJobObject",w.BOOL,w.HANDLE,w.UINT)
resume = native("ResumeThread",w.DWORD,w.HANDLE)
query_job = native("QueryInformationJobObject",w.BOOL,w.HANDLE,c.c_int,w.LPVOID,w.DWORD,w.LPVOID)
open_process = native("OpenProcess",w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
in_job = native("IsProcessInJob",w.BOOL,w.HANDLE,w.HANDLE,c.POINTER(w.BOOL))
image_path = native("QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD,
                    w.LPWSTR, c.POINTER(w.DWORD))


class ProcessTree:
    def __init__(self):
        self.job = new_job(None,None)
        limits = Limits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.job or not set_job(self.job,9,c.byref(limits),c.sizeof(limits)):
            if self.job:
                _winapi.CloseHandle(self.job)
            raise c.WinError(c.get_last_error())

    def start(self, exe, cfg):
        allowed = proxy_env(cfg["upstream_port"])
        env = {k:v for k,v in os.environ.items() if k.upper() not in {*allowed,"ALL_PROXY"}}
        env.update(allowed)
        args=[str(exe),"--proxy-server="+allowed["HTTP_PROXY"],
              "--force-webrtc-ip-handling-policy=disable_non_proxied_udp","--disable-quic"]
        hp,ht,pid,_ = _winapi.CreateProcess(str(exe),subprocess.list2cmdline(args), None,None,False,4,
                                            env,None,subprocess.STARTUPINFO())
        try:
            if not assign(self.job,hp) or resume(ht)==0xffffffff:
                raise c.WinError(c.get_last_error())
        except BaseException:
            _winapi.TerminateProcess(hp,1)
            raise
        finally:
            _winapi.CloseHandle(ht)
            _winapi.CloseHandle(hp)
        self.pid = pid

    def process_ids(self):
        capacity = 32
        while True:
            # Two DWORD counts followed by a pointer-sized PID array.
            buffer = c.create_string_buffer(8 + capacity * c.sizeof(c.c_size_t))
            counts = (w.DWORD * 2).from_buffer(buffer)
            ok = query_job(self.job, 3, buffer, c.sizeof(buffer), None)
            error = c.get_last_error()
            if ok and counts[0] == counts[1]:
                pids = (c.c_size_t * counts[1]).from_buffer(buffer, 8)
                return tuple(pids)
            if not ok and error not in (122, 234):
                raise c.WinError(error)
            capacity = max(capacity * 2, counts[0])

    def has_claude(self, paths):
        """Keep monitoring while the launched desktop or a Claude engine in its job is running."""
        tracked = {os.path.normcase(os.fspath(path)) for path in paths}
        for pid in self.process_ids():
            proc = open_process(0x101000, False, pid)  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            if not proc:
                if c.get_last_error() == 87:  # Process disappeared after the job snapshot.
                    continue
                return True  # An unreadable process is inconclusive.
            try:
                if _winapi.WaitForSingleObject(proc, 0) == _winapi.WAIT_OBJECT_0:
                    continue
                if pid == self.pid:
                    return True
                image = c.create_unicode_buffer(32768)
                length = w.DWORD(len(image))
                if not image_path(proc, 0, image, c.byref(length)):
                    return True
                name = os.path.normcase(image.value)
                if name in tracked or os.path.basename(name) in ("claude.exe", "claude-code.exe"):
                    return True
            finally:
                _winapi.CloseHandle(proc)
        return False

    def close(self):
        _winapi.CloseHandle(self.job)

    def terminate(self):
        if not end_job(self.job,1):
            raise c.WinError(c.get_last_error())

    def check_members(self):
        for pid in claude_pids():
            proc=open_process(0x1000,False,pid)
            if not proc:
                if c.get_last_error()==87:  # process exited after snapshot
                    continue
                raise c.WinError(c.get_last_error())
            try:
                joined=w.BOOL()
                if not in_job(proc,self.job,c.byref(joined)):
                    raise c.WinError(c.get_last_error())
                if not joined.value:
                    raise IsolationChanged("出现未加入受监控进程树的 Claude")
            finally:
                _winapi.CloseHandle(proc)


def notice(message):
    try:
        import threading
        threading.Thread(target=lambda: c.windll.user32.MessageBoxW(None,message,"Claude 网络保护",0x40030),
                         daemon=True).start()
    except OSError:
        pass


async def ip_round(g, cfg):
    port = cfg["upstream_port"]
    for attempt, url in enumerate((g.PROBE_URL, g.BACKUP_URL, g.BACKUP_URL, g.BACKUP_URL)):
        if attempt > 1:
            await asyncio.sleep(2)
        result, ip = await asyncio.to_thread(g.query_ipv4,cfg,port,url)
        if result != g.Result.UNKNOWN:
            return result, ip
    return g.Result.UNKNOWN, None


def quarantine():
    p = command([SYSTEM/"schtasks.exe","/Run","/TN",TASK], timeout=6)
    if p.returncode:
        raise RuntimeError("Windows 拒绝启动应用断网任务")
    for _ in range(60):
        if (ROOT/"incident.lock").is_file():
            return
        time.sleep(0.1)
    raise RuntimeError("未收到 Windows 应用断网确认")


def incident(tree, detail, log):
    errors=[]
    procs=[]
    try:
        procs=issue_kills()
    except OSError as exc:
        errors.append(str(exc))
    for action in (tree.terminate, quarantine, lambda: wait_for_kills(procs)):
        try:
            action()
        except Exception as exc:
            errors.append(str(exc))
    message = detail + ("；处置异常：" + "；".join(errors) if errors else "；已终止进程树并锁定 Claude 网络")
    try:
        log("ALARM",message)
    finally:
        # Main UI may already be dismissed. Keep the alert alive until acknowledged.
        c.windll.user32.MessageBoxW(None,message,"Claude 网络保护",0x40010)


async def monitor(g, cfg, paths, tree, log, stun_targets, *, ipv6=True):
    warned=set()
    async def watch(kind, interval, check):
        while True:
            await asyncio.sleep(interval)
            if not tree.has_claude(paths):
                return
            try:
                await check()
            except (Leak, IsolationChanged):
                raise
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                if kind not in warned:
                    if not tree.has_claude(paths):
                        return
                    log("WARN",str(exc))
                    notice(str(exc))
                    warned.add(kind)
            else:
                if kind in warned:
                    log("恢复",kind+" 已恢复")
                    warned.remove(kind)
    async def check_ip():
        result, ip = await ip_round(g,cfg)
        if result == g.Result.WRONG:
            raise Leak(f"出口已变为 {ip}，登记地址为 {cfg['expected_ipv4']}")
        if result == g.Result.CONFIG:
            raise IsolationChanged("受信任的代理配置已变化或无法读取")
        if result == g.Result.UNKNOWN:
            raise RuntimeError("主接口及备用接口三次均未确认出口；保留会话，稍后继续监测。")
        status("unconfirmed" if warned - {"IP"} else "ready", tree.pid, cfg,
               "、".join(sorted(warned - {"IP"})) + " 检查尚待确认" if warned - {"IP"} else "固定 IPv4 匹配", ip=ip)
    async def check_rules():
        try:
            await asyncio.to_thread(verify_policy,cfg,paths)
            await asyncio.to_thread(tree.check_members)
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:
            raise IsolationChanged("应用隔离无法核验：" + str(exc)) from exc
    async def check_udp():
        await retry_stun(stun_targets, log)
    async def check_v6():
        await asyncio.to_thread(direct_ipv6)
        for url in (g.preflight.DUAL,g.preflight.V6):
            raw = await asyncio.to_thread(g.preflight.fetch,cfg["upstream_port"],url)
            if raw:
                try:
                    observed=ipaddress.ip_address(raw.decode("ascii").strip())
                except (ValueError,UnicodeError):
                    continue
                if str(observed)!=cfg["expected_ipv4"]:
                    raise Leak(f"代理探测实测另一出口 {observed}")
    async def exited():
        while tree.has_claude(paths):
            await asyncio.sleep(0.4)
    checks = [("IP",20,check_ip),("规则",20,check_rules)]
    if stun_targets:
        checks.append(("STUN",60,check_udp))
    if ipv6:
        checks.append(("IPv6",60,check_v6))
    tasks = [asyncio.create_task(watch(k,n,f)) for k,n,f in checks]
    tasks.append(asyncio.create_task(exited()))
    try:
        done,_ = await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        # A simultaneous uncertain result must never mask a verified leak.
        for t in done:
            if isinstance(t.exception(),Leak):
                raise t.exception()
        for t in done:
            t.result()
    except Leak as exc:
        # No synchronous logging or polling delay before issuing termination.
        incident(tree,str(exc),log)
    except IsolationChanged as exc:
        message=str(exc)
        try:
            await asyncio.to_thread(quarantine)
            message+="；Claude 网络已锁定，工作进程保留"
        except (OSError,RuntimeError,subprocess.SubprocessError) as error:
            message+="；未确认断网："+str(error)
        log("ALARM",message)
        status("locked",tree.pid,cfg,message)
        notice(message)
        # Drop other watchers so they cannot overwrite the latched state.
        for t in tasks[:-1]:
            t.cancel()
        await tasks[-1]
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)


def status(state,pid,cfg,reason, *, ip=None, checked=None):
    path=HERE/"status.json"
    tmp=path.with_suffix(f".{os.getpid()}.tmp")
    data=dict(state=state,desktop_pid=pid,guard_pid=os.getpid(),port=cfg["upstream_port"],
              expected_ipv4=cfg["expected_ipv4"],time=time.time(),reason=reason)
    if checked is None:
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
            if previous["guard_pid"] == os.getpid():
                data.update(observed_ipv4=previous.get("observed_ipv4"), ip_checked_at=previous.get("ip_checked_at"))
        except (OSError, ValueError, KeyError):
            pass
    if ip is not None:
        data.update(observed_ipv4=ip, ip_checked_at=checked or time.time())
    try:
        tmp.write_text(json.dumps(data,ensure_ascii=False), encoding="utf-8")
        os.replace(tmp,path)
    except OSError:
        pass


async def run_preflight(g, cfg, paths, skipped):
    port = cfg["upstream_port"]
    try:
        verify_policy(cfg, paths)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        g.report("FAIL:规则", str(exc))
        return None
    g.report("规则", "已核验持久 IPv4 / IPv6 出站规则")
    ok, reason = await asyncio.to_thread(g.check_exit, cfg, port)
    if not ok:
        stage = "FAIL:配置" if reason == g.Result.CONFIG.value else "FAIL:IPv4"
        g.report(stage, reason)
        return None
    g.report("IPv4", "实测固定出口 " + cfg["expected_ipv4"])
    ipv6 = "ipv6" not in skipped
    detail = await asyncio.to_thread(direct_ipv6) if ipv6 else ""
    await asyncio.to_thread(g.preflight.check_network, cfg, port, g.report,
                            dns="dns" not in skipped, ipv6=ipv6)
    if ipv6:
        g.report("IPv6", detail + "；双栈代理出口匹配")
    await asyncio.to_thread(protected_proxy, port)
    if "stun" in skipped:
        return []
    targets = await asyncio.to_thread(resolve_stun_targets, port, g.preflight.fetch)
    g.report("STUN", await asyncio.to_thread(stun_probe, targets))
    return targets


async def launch(g,cfg,exe,paths, *, confirm, skipped=()):
    with (HERE/".strict-session.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            g.report("TRAY","已有安全启动检查或受监控的会话正在运行。")
            return 0
        if not (ROOT/"programs.txt").is_file():
            g.report("FAIL:规则", "尚未安装持久出站规则。请更新保护后重新检查。")
            return 1
        stun_targets = await run_preflight(g, cfg, paths, skipped)
        if stun_targets is None:
            return 1
        prepared = time.monotonic()
        g.report("PREPARED", "residual" if remaining_claude() else "")
        request = (await asyncio.to_thread(confirm)).strip()
        if request not in ("start", "start-cleanup"):
            return 0
        if cfg != g.settings():
            raise RuntimeError("检查后配置有变化，请重新检查。")
        if time.monotonic() - prepared > 120:
            g.report("RECHECK", "上次检查已超过 2 分钟，正在重新核验。")
            stun_targets = await run_preflight(g, cfg, paths, skipped)
            if stun_targets is None:
                return 1
        verify_policy(cfg,paths)
        ok,reason=await asyncio.to_thread(g.check_exit,cfg,cfg["upstream_port"])
        if not ok:
            raise RuntimeError(reason)
        if remaining_claude():
            if request != "start-cleanup":
                raise RuntimeError("发现 Claude 已在运行。请先退出该会话，再重新检查。")
            wait_for_kills(issue_kills())
            if remaining_claude():
                raise RuntimeError("旧 Claude 进程尚未完全退出，请先保存工作并从托盘退出。")
        sync_settings(cfg["upstream_port"])
        tree=ProcessTree()
        try:
            tree.start(exe,cfg)
            tree.check_members()
            status("ready",tree.pid,cfg,"启动检查通过",ip=cfg["expected_ipv4"])
            g.report("OPEN","检查通过，正在打开 Claude")
            def log(stage,message):
                try:
                    g.preflight.write_log(HERE/"启动检查.log",stage,message)
                except OSError:
                    pass
                if stage=="WARN":
                    status("unconfirmed",tree.pid,cfg,message)
            await monitor(g,cfg,paths,tree,log,stun_targets,ipv6="ipv6" not in skipped)
            log("停止", "Claude 会话已结束，出口监控已停止。")
        finally:
            tree.close()
            status("stopped",getattr(tree,"pid",None),cfg,"监控会话结束")
        return 0
