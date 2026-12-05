# Claude Safe Launcher · Claude 安全启动

适用于 Windows 的第三方启动器。先核对固定出口和应用防火墙规则，再由你决定是否启动 Claude Desktop。支持桌面版内置的原生 Code 引擎。

## 下载与首次设置

1. 在 GitHub 的 [Releases](https://github.com/scu-mechanical/claude-safe-launcher/releases) 下载当前发布的 Windows x64 ZIP，完整解压到自己的文件夹。
2. 打开 **ClaudeSafeLauncher.exe**。首次打开进入设置。输入从服务商确认的固定公网 IPv4 和本地 HTTP 代理端口，默认端口为 `10808`。若 Windows 的脚本策略为 `Restricted`，按下方说明创建快捷方式。
3. 点 **自动查找**，或选中正在运行的 v2rayN 中的 `binConfigs/config.json`。点 **验证并登记**。验证通过才会保存。
4. 保存工作并从托盘退出 Claude。点 **安装 / 修复**，同意 Windows 管理员提示，以安装应用出站保护。
5. 点 **返回检查**。看到安检通过后，点 **启动 Claude**。

便携包自带运行时。只要保留解压后的完整目录，就可以从同一个入口使用，无需另行安装 Python 或 Git。

### Windows 的脚本策略为 Restricted 时

下载后，先用 `Get-FileHash -Algorithm SHA256` 对照同一 GitHub Release 的 `SHA256SUMS.txt` 核验 ZIP。对已核验并解压的包，用 `Unblock-File` 解除 `_internal` 内五个 `.ps1` 文件各自的下载标记。

创建桌面快捷方式，目标设为 `powershell.exe`，参数如下，把路径换成自己的解压位置。通过快捷方式启动后，PowerShell 策略只对这次启动进程和安装进程生效。

```powershell
-NoProfile -ExecutionPolicy RemoteSigned -WindowStyle Hidden -Command "Start-Process -FilePath 'C:\Tools\ClaudeSafeLauncher\ClaudeSafeLauncher.exe'"
```

## 需要先准备的环境

- 当前支持 Windows 10 / 11 x64。同一个 Windows 管理员账户使用日常权限打开启动器，并在安装出站保护时按需确认管理员授权。
- 已安装 Claude Desktop，且至少下载并初始化过一次桌面版内置的原生 Code 引擎。避免在移动目录或自动升级后沿用旧规则。[Claude Desktop 下载](https://claude.com/download)
- 当前支持 v2rayN 的 Xray 布局，使用 HTTP 或 SOCKS 上游配置，且本机入口须支持 HTTP CONNECT。使用固定公网 IPv4 和预期的 Cloudflare 递归解析器。首次核验可能需要约半分钟。

## 日常使用

安检通过后默认等待手动启动。也可以设置可取消的倒计时。DNS、IPv6 和 STUN 默认勾选。固定出口、代理文件摘要和应用隔离始终核对。悬浮窗显示最近实测的 IP、检查时间和告警状态，退出图形窗口后守护进程继续监控已启动的会话。

Claude Desktop 和内置 Code 引擎均已退出时，守护进程停止检查并关闭本次会话的后台辅助进程。托盘中的桌面版或仍在运行的 Code 引擎会继续受到监控。

如果 Claude Desktop 或 Code 更新后提示程序路径未登记，保存工作并从托盘退出 Claude，再在首页点 **更新保护并重检**。确认管理员提示后，工具会登记当前程序路径并自动重新安检。

更换代理链路的前置节点、其他代理节点或 Xray 配置后，请核对线路，在设置中确认当前 Xray 配置，再点 **验证并登记**。如果落地出口仍是同一个固定 IPv4，直接沿用已填的地址。验证通过后才会保存新配置基准。如果本地端口或 Claude 程序路径也变了，再点 **安装 / 修复** 更新出站规则。要撤销本工具的出站规则和任务，请先从托盘退出 Claude，再点 **撤销保护**。Claude Code 设置中已写入的代理字段仍保留。

## 行为与数据

- 应用隔离按实际登记的可执行文件路径生效，允许登记程序访问指定的本机代理 TCP 端口。其他可执行文件、外部浏览器和共享 Node.js 各自使用系统网络。防火墙过滤和配套任务在关闭启动器后仍存在。
- 守护进程检查成功约每 20 秒刷新最近出口。代理端变化经探测确认后，触发当前 Claude 进程树的应急处置。仅超时会走备用检测和告警。诸如第三方探测地址不可用、软件更新后路径变化等情况，可能导致无法通过安检。
- 代理侧 HTTPS 探测会访问 IPinfo、ipify、Cloudflare DNS 和 IP-API。IPv6 和 STUN 检查包含对公开地址的测试；若对应网络路径可用，测试服务器可看到请求源地址。
- 配置和日志保存在 `%LOCALAPPDATA%\ClaudeSafeLauncher`。核验任务文件位于 `%ProgramFiles%\ClaudeSafeLauncher`。本工具保存 Xray 配置路径和摘要，账号与代理凭据由你自己的客户端管理。
- 这是早期预览版，与 Anthropic 和 v2rayN 无官方关联。工具提供网络检查和应用出站限制，账号风控及可用范围由相应服务定义。

## 从源码构建

构建需要 Windows x64、Python 3.11 x64（含 Tcl/Tk）及 .NET Framework C# 编译工具。只下载便携包的用户可跳过。

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\scripts\build.ps1 -Python .\.venv\Scripts\python.exe
```

`dist/` 将包含 Windows ZIP 和 SHA-256 文件。Windows 首次启动可能提示下载的程序未签名，请先核对下载来源及 SHA-256。

项目源码按 [MIT 许可证](LICENSE) 发布。便携包中的第三方组件许可见 `third-party-notices/`。
