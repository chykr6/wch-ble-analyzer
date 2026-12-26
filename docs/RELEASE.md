# Windows 安装与发布

[下载稳定版](https://github.com/chykr6/wch-ble-analyzer/releases/latest) · [中文使用说明](../README.zh-CN.md) · [代理指南](../.agents/skills/wch-ble-analyzer/SKILL.md)

本项目为独立互操作实现，与 WCH 无隶属或背书关系。自写代码采用 [MIT](../LICENSE)。驱动、SDK、固件和厂商应用均不随包提供。仅在获授权的环境中采集。实时能力限于 Windows x64、官方驱动和 1M 传统广播 37–39。分析仪不能主动发包，连接与 ATT/GATT 依赖已有抓包。三路观测无法给出精确空口接收率。

## 安装与调用

建议使用 Windows 10/11 x64 和 .NET Framework 4.8。从同一发布页下载 `WCH-BLE-Setup.exe` 和 `SHA256SUMS.txt`。用 PowerShell 核对后运行。安装包未签名，校验清单同样来自 GitHub，请核对来源和仓库所有者。

```powershell
$hash = (Get-FileHash .\WCH-BLE-Setup.exe -Algorithm SHA256).Hash
if ("$hash  WCH-BLE-Setup.exe" -notin (Get-Content .\SHA256SUMS.txt)) { throw 'Checksum mismatch' }
Start-Process .\WCH-BLE-Setup.exe -Wait
```

离线安装到当前用户目录，创建开始菜单快捷方式，不改 PATH。自动化安装可传 `--quiet` 并等待退出。0 表示安装成功，1 为失败，2 为参数或安装包错误，3 表示安装完成但快捷方式创建失败。便携用户可直接解压 ZIP，不会自动更新。

其他项目不需要检出代码或安装编译工具链。以下命令可从任意目录执行。MCP 客户端把解析后的绝对路径用作 command，args 为 `["mcp"]`，每行一条 JSON-RPC 消息。CLI 与 GUI 及 MCP 不可同时占用设备。请将日志和导出文件放在安装目录之外。

```powershell
$root = "$env:LOCALAPPDATA\Programs\WCH BLE Analyzer"
$cli = "$root\app\wch-ble.exe"
& $cli --help
& $cli mcp
```

## 自动更新与故障恢复

- 安装版在 GUI 或 CLI 启动时触发独立后台进程，每 24 小时至多检查一次。无需常驻服务或登录任务。只向 GitHub 请求最新稳定版元数据和固定命名的 ZIP，不上传采集、设置或设备信息。GitHub 可以看到网络请求与当前版本。
- 只接受数值更高的正式版，核对发布状态、下载域名、文件名、字节数和 GitHub API 的 SHA-256，再限量解压并校验产品和版本。信任边界为 HTTPS、GitHub 和仓库发布权限。摘要可发现损坏，无法防御发布账号失陷。没有独立签名密钥。
- 同名客户端仍在运行时最多等待六小时。不会终止应用、重启采集或修改驱动。超时、断网或校验失败时维持当前版，下一周期启动时再试。安装根目录的 `last-check` 记录最近状态。设置环境变量 `WCH_BLE_NO_UPDATE=1` 可阻止新进程检查。也可在根目录创建空文件 `updates.disabled`，删除该文件恢复。
- 同卷暂存后切换 `app`。替换失败会尝试恢复原目录。旧程序保留在 `previous-*`，可在确认新版本可用后自行归档或清理。突然掉电可能中断两次重命名之间的切换，此时重新运行最新安装包。卸载时关闭程序，确认个人文件已移出，再移除本产品安装目录和开始菜单快捷方式。用户数据和 `%APPDATA%\wch-ble-analyzer` 单独保留。

## 构建与打标签

使用 PowerShell 7.3+、Python 3.11+、Rust stable MSVC、Visual Studio C++ Build Tools 和带 x64 fxc.exe、rc.exe 的 Windows SDK。在干净源码根目录执行。输出目录需为新目录。

```powershell
./.github/scripts/Initialize-Windows.ps1
cargo fmt --all -- --check
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo clippy --workspace --all-targets --release --locked
cargo test --workspace --release --locked
cargo build --release --locked
$tag = 'v' + (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).packages[0].version
./scripts/release/Package.ps1 -Tag $tag -OutDir "$env:TEMP\wch-$tag"
```

发布者先同步三个清单版本和锁文件，审查源码、声明和测试。仅在公开仓库对应提交上创建并推送新的 `vX.Y.Z` 标签。普通分支推送和 PR 不会发布。[工作流](../.github/workflows/release.yml) 先核对版本，在只读 Windows 任务中构建并测试安装包。单独的发布任务核对附件散列和标签指向，上传草稿，复查 GitHub 返回的三个摘要后才公开。同一标签已有草稿或发布时拒绝覆盖。

如标签已创建而工作流自身需要修正，可在修复后的 main 上手动运行 Windows release，填入原标签。手动入口检出该标签的源码并核对完整 `refs/tags/...` 指向，保持原有版本和提交不变。

两个程序都静态链接 libusb 1.0.27（LGPL-2.1-or-later）。允许为自用而修改及为调试这些修改而逆向。安装目录下的 `app\notices` 或便携包的 `notices` 包含许可、清单、对应库源码和 [重链接步骤模板](../scripts/release/RELINK.md.in)。对应应用源码可从该标签发布页获取。第三方内容保留各自许可。

## 实现依据

- [GPUI 0.3.0](https://github.com/zed-industries/gpui/blob/531fd5df2f7fb9c6f8406f885c5254dfa5755ba9/crates/gpui_platform_windows/src/platform.rs#L1741-L1755)（Apache-2.0）使用图标资源 1。参照 [embed-resource 3.0.12](https://github.com/nabijaczleweli/rust-embed-resource/blob/0d183985c33096a658c3fd8ba19d7eec6cee1dba/src/windows_msvc.rs)（MIT）和 [Windows RC](https://learn.microsoft.com/en-us/windows/win32/menurc/using-rc-the-rc-command-line-)，复用 SDK 嵌入多尺寸图标和版本。
- 比较 [Velopack](https://github.com/velopack/velopack) 的桌面分发方案。当前只需 Windows x64 离线安装、稳定 CLI 路径和退出后更新，使用系统 .NET Framework 的 [ZIP 支持](https://learn.microsoft.com/en-us/dotnet/standard/io/how-to-compress-and-extract-files)及[系统 TLS 策略](https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls)，无需额外更新框架。
- [GitHub Releases API](https://docs.github.com/en/rest/releases/releases)、[附件元数据](https://docs.github.com/en/rest/releases/assets)、[GitHub CLI](https://cli.github.com/manual/gh_release_create) 和 [GITHUB_TOKEN 权限](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token)用于核对版本与附件。Actions 组件按提交固定版本，构建与发布分权。
