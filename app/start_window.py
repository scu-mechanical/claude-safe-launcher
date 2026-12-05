"""The user-facing launcher, settings and live status window."""
import ctypes
import datetime
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import _winapi
import preflight
from runtime import ASSETS, STATE, tool

HERE = STATE
TITLE = "Claude 安全启动"
LOG = HERE / "启动检查.log"
PREFS = HERE / "launcher-settings.json"
STATUS = HERE / "status.json"
SYSTEM = Path(os.environ["SystemRoot"]) / "System32"
POWERSHELL = SYSTEM / "WindowsPowerShell/v1.0/powershell.exe"
INSTALLED = Path(os.environ["ProgramFiles"]) / "ClaudeSafeLauncher"
FLAGS = subprocess.CREATE_NO_WINDOW
PS = [str(POWERSHELL), "-NoProfile", "-NonInteractive"]
DEFAULTS = {"auto": False, "countdown": 5, "dns": True, "ipv6": True, "stun": True, "floating": False}
ROWS = (("规则", "防火墙隔离", None), ("IPv4", "固定 IPv4", None),
        ("DNS", "DNS 解析", "dns"), ("IPv6", "公网 IPv6", "ipv6"), ("STUN", "WebRTC / STUN", "stun"))
BG, CARD, TEXT, MUTED, ACCENT = "#f1f4fa", "#ffffff", "#152444", "#4d5d77", "#2554bd"
GOOD, WARN, BAD = "#157053", "#856013", "#a1322c"
ERRORS = {"normal Windows session": "请用普通权限打开启动器。",
          "package missing": "没有找到 Claude 桌面版。",
          "engine missing": "没有找到本地 Code 引擎。"}

def load_preferences():
    if not PREFS.exists():
        return DEFAULTS.copy()
    data = json.loads(PREFS.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("启动偏好文件格式无效")
    result = DEFAULTS.copy()
    for name, default in DEFAULTS.items():
        value = data.get(name, default)
        if type(value) is not type(default) or (name == "countdown" and not 3 <= value <= 60):
            raise ValueError("启动偏好包含无效值")
        result[name] = value
    return result


def save_preferences(data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=HERE, delete=False) as f:
        tmp = Path(f.name)
        json.dump(data, f, ensure_ascii=False, indent=2)
    try:
        os.replace(tmp, PREFS)
    finally:
        tmp.unlink(missing_ok=True)


def registered_settings():
    try:
        cfg = json.loads((HERE / "config.json").read_text(encoding="utf-8-sig"))
        return cfg["expected_ipv4"], str(cfg["upstream_port"]), cfg["xray_config"]
    except (OSError, ValueError, KeyError, TypeError):
        return "", "10808", ""


def expected_ip():
    return registered_settings()[0] or "待登记"


def active_status():
    try:
        state = json.loads(STATUS.read_text(encoding="utf-8"))
        if state["state"] not in ("ready", "unconfirmed", "locked") or "tunnels" in state:
            return None
        pid = int(state["guard_pid"])
        handle = _winapi.OpenProcess(0x1000, False, pid)
        try:
            if _winapi.GetExitCodeProcess(handle) != 259:
                return None
            # A PID may have been reused since the last status write.
            times = (ctypes.c_ulonglong * 4)()
            if not ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(handle),
                                                          *(ctypes.byref(times, i * 8) for i in range(4))):
                return None
            if times[0] / 10_000_000 - 11_644_473_600 > state["time"] + 1:
                return None
        finally:
            _winapi.CloseHandle(handle)
        return state
    except (OSError, ValueError, KeyError, TypeError):
        return None


def run_command(args, *, env=None):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env=env, creationflags=FLAGS)


def elevated(script):
    code = """try {
      if (Get-Process -Name claude,claude-code -ErrorAction SilentlyContinue) { exit 20 }
      $effectivePolicy = Get-ExecutionPolicy
      if ($effectivePolicy -eq 'Restricted') { exit 21 }
      $argsText = '-NoProfile -NonInteractive'
      if ($effectivePolicy -eq 'RemoteSigned' -and (Get-ExecutionPolicy -Scope Process) -eq 'RemoteSigned') {
        $argsText += ' -ExecutionPolicy RemoteSigned'
      }
      $argsText += ' -File ' + [char]34 + $env:CLAUDE_GUARD_ADMIN_SCRIPT + [char]34
      $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsText -Verb RunAs -WindowStyle Hidden -PassThru -Wait -ErrorAction Stop
      exit $p.ExitCode
    } catch { Write-Output $_.Exception.Message; exit 1223 }"""
    env = dict(os.environ, CLAUDE_GUARD_ADMIN_SCRIPT=str(ASSETS / script))
    return run_command([*PS, "-Command", code], env=env)


class Inspection:
    def __init__(self, events, prefs):
        self.events = events
        self.commands = queue.Queue()
        env = dict(os.environ, CLAUDE_GUARD_SKIP=",".join(k for _, _, k in ROWS if k and not prefs[k]))
        threading.Thread(target=self.run, args=(env,), daemon=True).start()

    def send(self, command):
        self.commands.put(command)

    def run(self, env):
        diagnostics = []
        try:
            args = [*PS, "-File", str(ASSETS / "ClaudeGuard.ps1"), "-Mode", "StartSession"]
            with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, env=env, creationflags=FLAGS) as worker:
                for raw in worker.stdout:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line == "GUARD_AUTOSTART":
                        self.events.put(("自启", "发现 Claude 自启项，可在设置里打开 Windows 启动应用。"))
                    elif line.startswith("GUARD "):
                        stage, message = json.loads(line[6:])
                        self.events.put((stage, message))
                        if stage == "PREPARED":
                            request = self.commands.get()
                            worker.stdin.write((request + "\n").encode("ascii"))
                            worker.stdin.close()
                    elif line and len(diagnostics) < 10:
                        diagnostics.append(line)
                code = worker.wait()
            diagnostic = "\n".join(diagnostics)
            error = next((msg for key, msg in ERRORS.items() if key in diagnostic), diagnostic)
            self.events.put(("END", (error or f"检查进程退出，代码 {code}。") if code else ""))
        except (OSError, ValueError) as exc:
            self.events.put(("END", f"无法完成检查。{exc}"))


class Window:
    def __init__(self, root):
        self.root, self.events = root, queue.Queue()
        self.inspection = None
        self.phase = "idle"
        self.pending_check = False
        self.repair_needed = False
        self.allow_auto = True
        self.countdown_id = None
        self.existing_claude = False
        self.operation = False
        self.view = "launch"
        self.floater = None
        self.log_view = None
        self.live = active_status()
        self.live_text = tk.StringVar(root)
        self.session_ip = None
        self.autostart_warning = ""
        try:
            self.prefs = load_preferences()
            preference_problem = ""
        except (OSError, ValueError):
            self.prefs = DEFAULTS.copy()
            self.allow_auto = False
            preference_problem = "启动偏好无法读取。请在设置中重新保存。"

        root.title(TITLE)
        root.configure(background=BG)
        root.minsize(655, 660)
        root.geometry("720x745")
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10))
        style.configure("TButton", padding=(12, 7), foreground=TEXT, background="#e8eef9")
        style.map("TButton", background=[("active", "#dbe6fa"), ("disabled", "#ecf0f6")])
        style.configure("Primary.TButton", foreground="white", background=ACCENT, padding=(18, 8))
        style.map("Primary.TButton", foreground=[("disabled", "#63738b")],
                  background=[("active", "#214aa3"), ("disabled", "#e2e9f4")])
        style.configure("Card.TCheckbutton", background=CARD, foreground=TEXT)
        style.configure("Card.TRadiobutton", background=CARD, foreground=TEXT)
        style.configure("TSeparator", background="#e6ebf4")

        shell = tk.Frame(root, background=BG, padx=24, pady=20)
        shell.pack(fill="both", expand=True)
        header = tk.Frame(shell, background=BG)
        header.pack(fill="x", pady=(0, 14))
        self.title = self.label(header, "Claude 安全启动", bg=BG, size=21, bold=True)
        self.title.pack(anchor="w")
        self.subtitle = self.label(header, "", bg=BG, fg=MUTED)
        self.subtitle.pack(anchor="w", pady=(4, 0))

        self.content = tk.Frame(shell, background=BG)
        self.content.pack(fill="both", expand=True)
        self.launch_panel = tk.Frame(self.content, background=BG)
        self.settings_panel = tk.Frame(self.content, background=BG)
        self.build_launch()
        self.build_settings()
        self.show("launch")
        if preference_problem:
            self.detail.configure(text=preference_problem, foreground=WARN)
        self.refresh_controls()
        root.after(100, self.poll)
        root.after(900, self.refresh_live)

    def label(self, parent, text="", *, bg=CARD, fg=TEXT, size=10, bold=False, **kwargs):
        return tk.Label(parent, text=text, background=bg, foreground=fg,
                        font=("Microsoft YaHei UI", size, "bold" if bold else "normal"), anchor="w",
                        justify="left", **kwargs)

    def card(self, parent, *, pady=(0, 10)):
        block = tk.Frame(parent, background=CARD, padx=16, pady=10,
                         highlightbackground="#e3e9f4", highlightthickness=1)
        block.pack(fill="x", pady=pady)
        return block

    def build_launch(self):
        rows = self.card(self.launch_panel)
        rows.columnconfigure(1, weight=1)
        self.labels = {}
        for i, (stage, text, _) in enumerate(ROWS):
            self.label(rows, text, bold=True).grid(row=i * 2, column=0, sticky="nw", pady=8, padx=(0, 16))
            value = self.label(rows, "等待检查", fg=MUTED, wraplength=410)
            value.grid(row=i * 2, column=1, sticky="w", pady=8)
            self.labels[stage] = value
            if i < len(ROWS) - 1:
                ttk.Separator(rows).grid(row=i * 2 + 1, column=0, columnspan=2, sticky="ew")
        live = self.card(self.launch_panel)
        self.label(live, "当前会话", bold=True).pack(anchor="w")
        self.label(live, textvariable=self.live_text, fg=MUTED, wraplength=550).pack(fill="x", pady=(4, 0))
        self.detail = self.label(self.launch_panel, "", bg=BG, fg=MUTED, wraplength=600)
        self.detail.pack(fill="x", pady=(4, 12))
        tools = tk.Frame(self.launch_panel, background=BG)
        tools.pack(fill="x", pady=(4, 8))
        self.settings_btn = ttk.Button(tools, text="设置 / 暂不启动", command=self.open_settings)
        self.settings_btn.pack(side="left")
        ttk.Button(tools, text="查看日志", command=self.open_log).pack(side="left", padx=8)
        self.float_btn = ttk.Button(tools, text="悬浮监控", command=self.toggle_float)
        self.float_btn.pack(side="left")
        self.exit_btn = ttk.Button(tools, text="退出", command=self.close)
        self.exit_btn.pack(side="right")
        actions = tk.Frame(self.launch_panel, background=BG)
        actions.pack(fill="x")
        self.start_btn = ttk.Button(actions, text="启动 Claude", style="Primary.TButton", command=self.start_claude)
        self.start_btn.pack(side="right")
        self.check_btn = ttk.Button(actions, text="重新检查", command=self.recheck)
        self.check_btn.pack(side="right", padx=8)
        self.cancel_btn = ttk.Button(actions, text="取消倒计时", command=lambda: self.cancel_timer(user=True))
        self.cancel_btn.pack(side="left")

    def build_settings(self):
        root = self.root
        self.vars = {k: tk.BooleanVar(root, value=v) for k, v in self.prefs.items() if type(v) is bool}
        self.seconds = tk.StringVar(root, value=str(self.prefs["countdown"]))
        ip, port, profile = registered_settings()
        self.ip = tk.StringVar(root, value=ip)
        self.port = tk.StringVar(root, value=port)
        self.profile = tk.StringVar(root, value=profile)
        self.ip_label = tk.StringVar(root)
        account = self.card(self.settings_panel)
        self.label(account, textvariable=self.ip_label, bold=True).pack(anchor="w")
        line = tk.Frame(account, background=CARD)
        line.pack(fill="x", pady=(6, 0))
        self.ip_entry = ttk.Entry(line, textvariable=self.ip, width=18)
        self.ip_entry.pack(side="left", padx=(0, 8))
        self.label(line, "HTTP 端口").pack(side="left", padx=(0, 4))
        self.port_entry = ttk.Entry(line, textvariable=self.port, width=7)
        self.port_entry.pack(side="left", padx=(0, 8))
        self.ip_btn = ttk.Button(line, text="验证并登记", command=self.change_ip)
        self.ip_btn.pack(side="left")
        config = tk.Frame(account, background=CARD)
        config.pack(fill="x", pady=(7, 0))
        self.label(config, "Xray 配置").pack(side="left", padx=(0, 4))
        self.profile_entry = ttk.Entry(config, textvariable=self.profile)
        self.profile_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))
        self.browse_btn = ttk.Button(config, text="选择文件", command=self.choose_profile)
        self.browse_btn.pack(side="left")
        self.detect_btn = ttk.Button(config, text="自动查找", command=self.detect_profile)
        self.detect_btn.pack(side="left", padx=(6, 0))
        self.label(account, "请选择 v2rayN 的 binConfigs/config.json，并填入服务商分配的固定 IPv4。", fg=MUTED).pack(anchor="w", pady=(6, 0))

        network = self.card(self.settings_panel)
        self.label(network, "检查项目", bold=True).pack(anchor="w")
        checks = tk.Frame(network, background=CARD)
        checks.pack(fill="x", pady=(3, 3))
        for stage, caption, key in ROWS:
            if key:
                ttk.Checkbutton(checks, text=caption, variable=self.vars[key],
                                style="Card.TCheckbutton").pack(side="left", padx=(0, 12))
        self.label(network, "固定 IPv4 和防火墙隔离始终核对。", fg=MUTED).pack(anchor="w")

        startup = self.card(self.settings_panel)
        self.label(startup, "启动方式", bold=True).pack(anchor="w")
        row = tk.Frame(startup, background=CARD)
        row.pack(fill="x", pady=(3, 0))
        for label, auto in [("检查后手动启动", False), ("通过后自动倒计时", True)]:
            ttk.Radiobutton(row, text=label, value=auto, variable=self.vars["auto"],
                            style="Card.TRadiobutton").pack(side="left", padx=(0, 10))
        ttk.Spinbox(row, textvariable=self.seconds, from_=3, to=60, width=4).pack(side="left")
        self.label(row, "秒").pack(side="left", padx=4)
        ttk.Checkbutton(startup, text="启动后显示悬浮监控", variable=self.vars["floating"],
                        style="Card.TCheckbutton").pack(anchor="w", pady=(6, 0))

        firewall = self.card(self.settings_panel)
        self.firewall_title = self.label(firewall, "", bold=True)
        self.firewall_title.pack(anchor="w")
        row = tk.Frame(firewall, background=CARD)
        row.pack(fill="x", pady=(5, 0))
        self.admin_buttons = []
        for label, cb in [
            ("核对规则", self.inspect_firewall),
            ("安装 / 修复", lambda: self.manage_firewall(False)),
            ("撤销保护", lambda: self.manage_firewall(True)),
            ("Windows 启动项", self.open_autostart),
        ]:
            button = ttk.Button(row, text=label, command=cb)
            button.pack(side="left", padx=(0, 7))
            self.admin_buttons.append(button)
        self.setting_detail = self.label(self.settings_panel, "", bg=BG, fg=MUTED, wraplength=598)
        self.setting_detail.pack(fill="x", pady=(0, 5))
        bottom = tk.Frame(self.settings_panel, background=BG)
        bottom.pack(fill="x")
        self.save_btn = ttk.Button(bottom, text="保存设置", style="Primary.TButton", command=self.save_settings)
        self.save_btn.pack(side="right")
        ttk.Button(bottom, text="返回检查", command=self.leave_settings).pack(side="right", padx=8)
        ttk.Button(bottom, text="退出", command=self.close).pack(side="left")

    def show(self, view):
        self.view = view
        for panel in (self.launch_panel, self.settings_panel):
            panel.pack_forget()
        panel = self.launch_panel if view == "launch" else self.settings_panel
        panel.pack(fill="both", expand=True)
        self.title.configure(text=TITLE if view == "launch" else "设置")
        self.subtitle.configure(text=f"登记出口  {expected_ip()}" if view == "launch" else
                                "在这里调整启动方式、检查项目和防火墙。")
        if view == "settings":
            self.refresh_settings()

    def refresh_settings(self):
        self.ip_label.set("当前固定 IPv4  " + expected_ip())
        exists = (INSTALLED / "programs.txt").is_file()
        self.firewall_title.configure(text="防火墙保护 · " + ("有安装记录" if exists else "待安装"))
        blocked = self.operation or bool(self.live)
        for item in [self.ip_btn, self.ip_entry, self.port_entry, self.profile_entry, self.detect_btn, self.browse_btn]:
            item.state(["disabled" if blocked else "!disabled"])
        self.admin_buttons[1].state(["disabled" if blocked or not registered_settings()[0] else "!disabled"])
        self.admin_buttons[2].state(["disabled" if blocked or not exists else "!disabled"])
        self.admin_buttons[0].state(["disabled" if self.operation else "!disabled"])

    def refresh_controls(self):
        starting = self.phase == "committing"
        self.settings_btn.state(["disabled" if starting else "!disabled"])
        self.exit_btn.state(["disabled" if starting else "!disabled"])
        self.start_btn.state(["!disabled" if self.phase == "ready" and not self.live else "disabled"])
        self.check_btn.configure(text="更新保护并重检" if self.repair_needed else "重新检查")
        self.check_btn.state(["disabled" if self.inspection or self.operation or self.live else "!disabled"])
        self.cancel_btn.state(["!disabled" if self.countdown_id is not None else "disabled"])
        self.float_btn.configure(text="隐藏悬浮监控" if self.floater else "悬浮监控")

    def cancel_timer(self, user=False):
        if self.countdown_id is not None:
            self.root.after_cancel(self.countdown_id)
            self.countdown_id = None
        if user:
            self.allow_auto = False
            self.detail.configure(text="已暂停自动启动。检查通过后可以手动启动。")
        self.refresh_controls()

    def cancel_inspection(self):
        self.cancel_timer()
        if self.inspection and self.phase in ("checking", "ready"):
            self.phase = "cancelling"
            self.inspection.send("cancel")

    def open_settings(self):
        self.allow_auto = False
        self.pending_check = False
        self.cancel_inspection()
        for k, var in self.vars.items():
            var.set(self.prefs[k])
        self.seconds.set(str(self.prefs["countdown"]))
        for var, value in zip((self.ip, self.port, self.profile), registered_settings()):
            var.set(value)
        self.setting_detail.configure(text=self.autostart_warning or
                                      ("退出 Claude 后可更换 IP 或调整防火墙。" if self.live else ""), foreground=MUTED)
        self.show("settings")

    def save_settings(self):
        try:
            seconds = int(self.seconds.get())
            if not 3 <= seconds <= 60:
                raise ValueError("倒计时请输入 3 到 60 秒。")
            data = {key: variable.get() for key, variable in self.vars.items()}
            data["countdown"] = seconds
            save_preferences(data)
        except (OSError, ValueError) as exc:
            self.setting_detail.configure(text=f"保存未完成。{exc}", foreground=BAD)
            return
        self.prefs = data
        self.setting_detail.configure(text="已保存。返回检查后可手动启动。", foreground=GOOD)

    def leave_settings(self):
        self.show("launch")
        if self.live:
            self.detail.configure(text="Claude 正在运行。设置将在下次安全启动时应用。", foreground=MUTED)
        elif self.inspection:
            self.pending_check = True
            self.detail.configure(text="正在结束上一轮检查。", foreground=MUTED)
        elif self.operation:
            self.pending_check = True
            self.detail.configure(text="正在等待设置操作完成。", foreground=MUTED)
        else:
            self.begin_check()

    def recheck(self):
        self.allow_auto = False
        if self.repair_needed:
            self.manage_firewall(False, recheck_after=True)
        else:
            self.begin_check()

    def begin_check(self):
        if self.inspection or self.operation or self.live or self.view != "launch":
            return
        self.pending_check = False
        self.repair_needed = False
        self.phase = "checking"
        self.session_ip = None
        for stage, _, key in ROWS:
            selected = key is None or self.prefs[key]
            self.labels[stage].configure(text="检查中…" if selected else "已跳过", foreground=MUTED)
        self.detail.configure(text="正在检查。你可以先打开设置或退出。", foreground=MUTED)
        self.log("开始", "正在检查启动条件")
        self.inspection = Inspection(self.events, self.prefs)
        self.refresh_controls()

    def count_down(self, seconds):
        self.countdown_id = None
        if self.phase != "ready" or self.view != "launch" or not self.allow_auto:
            return
        if seconds == 0:
            self.start_claude(automatic=True)
            return
        self.detail.configure(text=f"检查通过，将在 {seconds} 秒后启动 Claude。", foreground=GOOD)
        self.countdown_id = self.root.after(1000, self.count_down, seconds - 1)
        self.refresh_controls()

    def start_claude(self, automatic=False):
        if self.phase != "ready" or not self.inspection or self.live:
            return
        self.cancel_timer()
        if self.existing_claude:
            if automatic:
                self.detail.configure(text="发现 Claude 正在运行，已暂停自动启动。", foreground=WARN)
                return
            confirmed = messagebox.askyesno("Claude 正在运行",
                                           "启动前将关闭当前 Windows 会话里的 Claude 及其子进程。\n"
                                           "请确认已保存工作。现在关闭旧进程并启动？", parent=self.root)
            if not confirmed:
                return
        self.phase = "committing"
        self.detail.configure(text="正在最后核对固定 IP 和防火墙，并准备打开 Claude。", foreground=MUTED)
        self.inspection.send("start-cleanup" if self.existing_claude else "start")
        self.refresh_controls()

    def run_operation(self, name, args=None, *, script=None):
        if self.operation:
            return
        self.cancel_inspection()
        self.operation = True
        detail = self.detail if self.view == "launch" else self.setting_detail
        detail.configure(text=name + "进行中…", foreground=MUTED)
        self.refresh_settings()
        self.refresh_controls()

        def worker():
            try:
                result = elevated(script) if script else run_command(args)
                output = result.stdout.decode("utf-8", errors="replace").strip()
                self.events.put(("OP", (name, result.returncode, output, script)))
            except (OSError, ValueError) as exc:
                self.events.put(("OP", (name, 1, str(exc), script)))

        threading.Thread(target=worker, daemon=True).start()

    def change_ip(self):
        if self.live:
            return
        self.run_operation("固定出口核验", tool("change_ip", "--ip", self.ip.get().strip(), "--port",
                                                self.port.get().strip(), "--xray-config", self.profile.get().strip()))

    def choose_profile(self):
        path = filedialog.askopenfilename(parent=self.root, title="选择运行中的 v2rayN Xray 配置",
                                          filetypes=[("JSON 配置", "*.json")])
        if path:
            self.profile.set(path)

    def detect_profile(self):
        self.run_operation("自动查找 Xray 配置",
                           [*PS, "-File", str(ASSETS / "ClaudeGuard.ps1"), "-Mode", "FindProxy"])

    def inspect_firewall(self):
        self.run_operation("核对防火墙规则", [*PS, "-File", str(ASSETS / "ClaudeGuard.ps1"), "-Mode", "Inspect"])

    def manage_firewall(self, remove, *, recheck_after=False):
        if self.live or self.operation:
            return
        title = "撤销 Claude 防火墙保护" if remove else "安装 / 修复 Claude 防火墙保护"
        detail = ("这将移除安全启动器安装的应用出站规则和相关任务。撤销后，安全启动需重新安装保护。"
                  if remove else "这将安装或重新登记 Claude 出站规则和配套任务。")
        if messagebox.askyesno(title, detail + "\n\n请先保存工作并从托盘完全退出 Claude。继续后会弹出 Windows 管理员确认。",
                               parent=self.root):
            script = "Remove-ClaudeFirewall.ps1" if remove else "Install-ClaudeFirewall.ps1"
            if recheck_after:
                self.pending_check = True
            self.run_operation(title, script=script)

    def open_autostart(self):
        try:
            os.startfile("ms-settings:startupapps")
        except OSError as exc:
            self.setting_detail.configure(text=f"无法打开 Windows 启动项。{exc}", foreground=BAD)

    def log(self, stage, message):
        try:
            preflight.write_log(LOG, stage, message)
        except OSError:
            pass

    def show_operation_result(self, name, code, output, script):
        self.operation = False
        if code == 0:
            message = "已完成。" if script else (output.splitlines() or ["已完成。"])[-1]
            if name == "核对防火墙规则":
                message = "已核对 Claude Desktop、Code 和探针的出站规则。"
            elif name == "自动查找 Xray 配置":
                self.profile.set(message)
                message = "已找到配置，请核对后点「验证并登记」。"
        elif script and code == 20:
            message = "检测到 Claude Desktop 或 Code 进程仍在运行。保存工作并从托盘退出 Claude 后重试。"
        elif script and code == 21:
            message = "Windows PowerShell 当前策略禁止脚本。请用按下载说明创建的启动器快捷方式重试。"
        elif code == 1223:
            message = "未取得 Windows 管理员批准。"
        elif script:
            message = f"防火墙操作未完成（退出码 {code}）。"
        else:
            message = (output.splitlines() or ["操作未完成。"])[-1]
        self.log("设置", name + " · " + message)
        detail = self.detail if self.view == "launch" else self.setting_detail
        detail.configure(text=message, foreground=GOOD if not code else WARN)
        self.refresh_settings()
        self.refresh_controls()
        if self.pending_check and not self.inspection and self.view == "launch":
            self.pending_check = False
            if code == 0:
                self.begin_check()

    def open_log(self):
        if self.log_view and self.log_view.winfo_exists():
            self.log_view.lift()
            return
        win = self.log_view = tk.Toplevel(self.root)
        win.title("Claude 安全启动 · 日志")
        win.geometry("860x500")
        row = ttk.Frame(win, padding=10)
        row.pack(side="bottom", fill="x")
        box = ttk.Frame(win, padding=(10, 10, 10, 0))
        box.pack(fill="both", expand=True)
        text = tk.Text(box, wrap="word", font=("Microsoft YaHei UI", 10), background=CARD, foreground=TEXT)
        scrollbar = ttk.Scrollbar(box, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)

        def refresh():
            try:
                with LOG.open("rb") as file:
                    length = file.seek(0, os.SEEK_END)
                    file.seek(max(0, length - 160_000))
                    content = file.read().decode("utf-8-sig", errors="replace")
            except OSError:
                content = "还没有可读取的日志。"
            text.configure(state="normal")
            text.delete("1.0", "end")
            text.insert("1.0", content)
            text.see("end")
            text.configure(state="disabled")

        ttk.Button(row, text="刷新", command=refresh).pack(side="left")
        ttk.Button(row, text="关闭", command=win.destroy).pack(side="right")
        refresh()

    def toggle_float(self):
        if self.floater:
            self.floater.destroy()
            self.floater = None
        else:
            win = self.floater = tk.Toplevel(self.root)
            win.title("Claude 悬浮监控")
            win.configure(background=CARD)
            win.attributes("-topmost", True)
            win.resizable(False, False)
            win.geometry(f"+{max(0, win.winfo_screenwidth() - 365)}+45")
            win.protocol("WM_DELETE_WINDOW", self.toggle_float)
            self.label(win, textvariable=self.live_text, fg=TEXT, wraplength=290,
                       padx=14, pady=12).pack(fill="both", expand=True)
        self.refresh_controls()

    def refresh_live(self, repeat=True):
        previous = self.live
        self.live = active_status()
        if self.live:
            state = self.live
            observed = state.get("observed_ipv4")
            at = state.get("ip_checked_at")
            time_text = datetime.datetime.fromtimestamp(at).strftime("%H:%M:%S") if at else "等待本轮结果"
            age = time.time() - at if at else None
            if state["state"] == "locked":
                headline = "Claude 网络已锁定"
            elif state["state"] == "unconfirmed":
                headline = "运行中 · 有检查待确认"
            elif age is None or age > 45:
                headline = "运行中 · 等待新的 IP 核验"
            else:
                headline = "运行中 · 固定 IP 匹配"
            text = f"{headline}\n{observed or '尚无 IP 读数'}  ·  最近核对 {time_text}"
            if state["state"] in ("unconfirmed", "locked"):
                text += "\n" + state["reason"]
        else:
            text = "暂无受监控的 Claude 会话"
            if self.session_ip:
                text += f"\n启动前实测 {self.session_ip}"
            if (INSTALLED / "incident.lock").exists():
                text += "\nClaude 网络已锁定，可在设置里修复保护。"
        self.live_text.set(text)
        if bool(previous) != bool(self.live):
            self.refresh_controls()
            if self.view == "settings":
                self.refresh_settings()
        if repeat:
            self.root.after(1000, self.refresh_live)

    def apply(self, stage, message):
        if stage == "OP":
            self.show_operation_result(*message)
            return
        if stage == "END":
            cancelling = self.phase == "cancelling"
            was_running = self.phase == "monitoring"
            showed_failure = self.phase == "failed"
            self.inspection = None
            self.phase = "idle"
            if not (cancelling or was_running or showed_failure) and message and self.view == "launch":
                self.detail.configure(text=message, foreground=BAD)
            if was_running and self.view == "launch":
                self.detail.configure(text="Claude 会话已结束。", foreground=MUTED)
            self.refresh_live(False)
            if self.pending_check:
                self.begin_check()
            self.refresh_controls()
            return
        if stage not in ("PREPARED",):
            self.log(stage, message)
        if self.phase == "cancelling" or self.view != "launch":
            return
        if stage == "自启":
            self.autostart_warning = message
        elif stage in self.labels:
            self.labels[stage].configure(text=message, foreground=GOOD)
            if stage == "IPv4":
                self.session_ip = message.split()[-1]
                self.refresh_live(False)
        elif stage == "PREPARED":
            self.phase = "ready"
            self.existing_claude = message == "residual"
            self.log("就绪", "启动条件已核验，等待手动确认或倒计时。")
            self.detail.configure(text=("发现 Claude 正在运行。请先保存工作，再手动启动。" if self.existing_claude else
                                        "检查通过。点击「启动 Claude」开始。"), foreground=GOOD)
            if self.autostart_warning:
                self.detail.configure(text=self.detail.cget("text") + "\n" + self.autostart_warning)
            if self.allow_auto and self.prefs["auto"] and not self.existing_claude:
                self.count_down(self.prefs["countdown"])
            self.refresh_controls()
        elif stage == "OPEN":
            self.phase = "monitoring"
            self.detail.configure(text="已打开 Claude。退出此窗口后，后台会继续监控。", foreground=GOOD)
            self.refresh_live(False)
            if self.prefs["floating"] and not self.floater:
                self.toggle_float()
            self.refresh_controls()
        elif stage.startswith("FAIL"):
            self.phase = "failed"
            self.repair_needed = stage == "FAIL:规则"
            self.detail.configure(text=message, foreground=BAD)
            label = self.labels.get(stage.partition(":")[2])
            if label:
                label.configure(text="未通过", foreground=BAD)
            for label in self.labels.values():
                if label.cget("text") == "检查中…":
                    label.configure(text="未完成", foreground=MUTED)
        elif stage == "TRAY":
            self.phase = "monitoring"
            self.detail.configure(text=message, foreground=MUTED)
            self.refresh_live(False)
        elif stage == "RECHECK":
            self.detail.configure(text=message, foreground=MUTED)

    def poll(self):
        while not self.events.empty():
            self.apply(*self.events.get_nowait())
        self.root.after(100, self.poll)

    def close(self):
        if self.phase == "committing":
            return
        if self.operation:
            messagebox.showinfo("设置操作进行中", "请等当前操作结束再退出。", parent=self.root)
            return
        self.cancel_inspection()
        self.root.destroy()


def main():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    mutex = kernel.CreateMutexW(None, False, r"Local\ClaudeSafeLauncherPublic")
    existing = ctypes.get_last_error() == 183
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if existing:
            user32 = ctypes.windll.user32
            user32.FindWindowW.restype = ctypes.c_void_p
            hwnd = user32.FindWindowW(None, TITLE)
            if hwnd:
                user32.ShowWindow(ctypes.c_void_p(hwnd), 9)
                user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
            return
        HERE.mkdir(parents=True, exist_ok=True)
        root = tk.Tk()
        window = Window(root)
        if not registered_settings()[0]:
            window.open_settings()
            window.setting_detail.configure(text="首次使用。先登记固定出口和代理，再安装防火墙保护。")
        elif not window.live:
            root.after(150, window.begin_check)
        else:
            window.detail.configure(text="已连接当前监控。", foreground=GOOD)
            if window.prefs["floating"]:
                window.toggle_float()
        root.mainloop()
    finally:
        _winapi.CloseHandle(mutex)


if __name__ == "__main__":
    main()
