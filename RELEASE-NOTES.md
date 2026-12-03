# v0.1.1-preview

- Claude Desktop 和 Claude Code 均已退出后，守护进程自动收尾并清理本次会话遗留的辅助进程。
- 会话结束后返回的出口查询超时结果会被丢弃。

从 v0.1.0-preview 升级时，先完全退出 Claude Desktop 和 Code，再解压并打开新版。同一个 Windows 账户可以直接使用之前保存的设置和已安装的应用防火墙规则。如果旧版仍在后台反复弹窗，重启 Windows 后再打开新版。

# v0.1.0-preview

- Windows x64 便携发布方式。解压后从单一界面完成首次设置、安检、日志和防火墙操作。
- 使用者在本机登记自己的固定 IPv4 与 v2rayN 配置。压缩包提供 Python 运行时和后台核验组件。
- 初次使用仍需安装 Claude Desktop、初始化原生 Code 引擎，并准备自己的代理。默认先检查，再等待手动启动。
