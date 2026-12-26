# Windows 安装与发布

[下载稳定版](https://github.com/chykr6/wch-ble-analyzer/releases/latest) · [中文使用说明](../README.zh-CN.md) · [代理指南](../.agents/skills/wch-ble-analyzer/SKILL.md)

本项目为独立互操作实现，与 WCH 无隶属或背书关系。自写代码采用 [MIT](../LICENSE)。驱动、SDK、固件和厂商应用均不随包提供。仅在获授权的环境中采集。实时能力限于 Windows x64、官方驱动和 1M 传统广播 37–39。分析仪不能主动发包，连接与 ATT/GATT 依赖已有抓包。三路观测无法给出精确空口接收率。

## 安装与调用

建议使用 Windows 10/11 x64。自 v0.1.1 起安装器和更新器均为 Rust 原生程序，无需 .NET Framework。从同一发布页下载 `WCH-BLE-Setup.exe` 和 `SHA256SUMS.txt`。用 PowerShell 核对后运行。安装包未签名，校验清单同样来自 GitHub，请核对来源和仓库所有者。

```powershell
$hash = (Get-FileHash .\WCH-BLE-Setup.exe -Algorithm SHA256).Hash
if ("$hash  WCH-BLE-Setup.exe" -notin (Get-Content .\SHA256SUMS.txt)) { throw 'Checksum mismatch' }
Start-Process .\WCH-BLE-Setup.exe -Wait
```

确认后离线安装到当前用户的 `%LOCALAPPDATA%\Programs\WCH BLE Analyzer`，为 GUI 建立开始菜单快捷方式，不改 PATH。静默安装可用 `(Start-Process .\WCH-BLE-Setup.exe -ArgumentList '--quiet' -PassThru -Wait).ExitCode`。0 表示成功（交互时取消也返回 0），1 为安装失败或客户端占用，2 为参数或安装包错误，3 表示安装完成但未建立快捷方式。此时直接启动 `app\wch-ble-gui.exe`。便携版可解压 ZIP 到新目录。

其他项目不需要检出代码或安装编译工具链。以下命令可从任意目录执行。MCP 客户端把解析后的绝对路径用作 command，args 为 `["mcp"]`，每行一条 JSON-RPC 消息。CLI 与 GUI 及 MCP 不可同时占用设备。请将日志和导出文件放在安装目录之外。

```powershell
$root = "$env:LOCALAPPDATA\Programs\WCH BLE Analyzer"
$cli = "$root\app\wch-ble.exe"
& $cli --help
& $cli mcp
```

## 自动更新与故障恢复

### 设置页

使用 **Ctrl+2** 查看版本、安装类型和上次检查。**Ctrl+R** 打开对应版本的 GitHub 发布说明，有候选版本时指向该版本。未公开的本地版本没有对应页面。**Ctrl+U** 立即检查，不受每日限制。**Ctrl+Shift+U** 切换自动更新。也可用 Tab、Enter 或空格操作对应控件。开关独立于语言和主题，恢复默认设置不会更改它。

- GUI、CLI（含 MCP）启动时，安装版每 24 小时至多自动检查一次。无需常驻服务。只向 GitHub 请求最新正式版元数据和固定命名的 ZIP，不上传采集、设置或设备信息。GitHub 可见请求及当前版本。便携版和开发构建仅在主动检查时查询版本，结果只在本次 GUI 运行期间保留，不会下载或切换。
- 在安装根目录创建空文件 `updates.disabled` 可关闭自动更新。重新开启会移除空文件，若其中有数据请先自行备份并移走。启动前设置 `WCH_BLE_NO_UPDATE=1` 优先于文件和开关，变量存在时界面会解释原因。要恢复请取消变量后重启客户端。自动更新关闭时手动检查仅查询版本，开启后手动检查会下载新版并等待退出。
- 设置页区分检查中、已是最新、有更新、下载、等待退出、安装完成、离线、限流、下载或验证失败、延期和其他错误。离线时恢复网络再试，限流时请稍后再试，校验失败请核对发布来源。安装版根目录的 `last-check` 记录结果并兼容 v0.1.0 文本格式。自动检查失败也受 24 小时限制。

### 升级和恢复

- 沿用 v0.1.0 的 `WCH-BLE-Analyzer-vX.Y.Z-windows-x64.zip`、包内 `Update.exe`、`app\installed.version` 和根目录 `Update-X.Y.Z.exe --background`。只接受更高的三段十进制正式版。核对来源、附件状态、文件名、字节数和 GitHub API 的 SHA-256，限制元数据 1 MiB、ZIP 128 MiB、最多 256 个文件和总解压量 512 MiB。拒绝目录穿越、重名、符号链接及异常可执行文件身份或版本。信任 HTTPS、GitHub 和发布账户，摘要无法防御账户失陷，没有独立签名密钥。
- 已验证的更新若遇本安装目录内 GUI、CLI 或 MCP 运行，最多等六小时。不会终止客户端、打断采集或修改驱动。等待时关闭自动更新可推迟切换。超时、断网或校验失败会保留本版，可稍后手动重试。
- 同卷暂存后重命名切换 `app`。失败时尝试恢复原目录，恢复重试约 5 秒。升级成功后原程序保留在 `previous-*`，请确认新版本可用后再归档。掉电或持续占用可能使恢复也失败。若缺少 `app`，先关闭客户端，保留备份和 `last-check`，核实 `previous-*\installed.version`，解除占用后将对应的完整旧目录改回 `app` 或重新运行可信的最新安装包。已有 `app` 时请勿用备份覆盖。设置、历史位于 `%APPDATA%\wch-ble-analyzer`，恢复目录及会话由用户指定，请始终放在应用目录之外。卸载前退出客户端、备份个人文件，再按需移除安装根目录和快捷方式。

## 构建与打标签

使用 PowerShell 7.3+、Python 3.11+、Rust stable MSVC（含 rust-docs、rustfmt、Clippy）、Visual Studio C++ Build Tools 和带 x64 fxc.exe、rc.exe 的 Windows SDK。在干净源码根目录执行。输出目录需为新目录。

```powershell
./.github/scripts/Initialize-Windows.ps1
cargo fmt --all -- --check
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo clippy --workspace --all-targets --release --locked
cargo test --workspace --release --locked
cargo build --workspace --release --locked
$tag = 'v' + (cargo metadata --no-deps --format-version 1 | ConvertFrom-Json).packages[0].version
./scripts/release/Package.ps1 -Tag $tag -OutDir "$env:TEMP\wch-$tag"
```

Cargo 生成的 `WCH-BLE-Setup.exe` 只有安装逻辑。必须使用 [Package.ps1](../scripts/release/Package.ps1) 将同一份 ZIP、SHA-256、长度和标记写入文件尾部。脚本会在临时目录验证静默安装、开始菜单、同版修复、占用和回滚。它不会创建 Git 标签或发布。可选联网测试用 `cargo test -p wch-ble-update --lib --release --locked github::tests::live_latest_download -- --ignored --exact --nocapture`，只读 GitHub，将当前公开 ZIP 下载至内存校验，不安装。

发布者先同步四个清单版本和锁文件，审查源码、声明和测试。仅在公开仓库对应提交上创建并推送新的 `vX.Y.Z` 标签。普通分支推送和 PR 不会发布。[工作流](../.github/workflows/release.yml) 先核对版本，在只读 Windows 任务中构建并测试安装包。单独的发布任务核对附件散列和标签指向，上传草稿，复查 GitHub 返回的三个摘要后才公开。同一标签已有草稿或发布时拒绝覆盖。

如标签已创建而工作流自身需要修正，可在修复后的 main 上手动运行 Windows release，填入原标签。手动入口检出该标签的源码并核对完整 `refs/tags/...` 指向，保持原有版本和提交不变。

GUI 与 CLI 均静态链接 libusb 1.0.27（LGPL-2.1-or-later）。允许为自用而修改及为调试这些修改而逆向。安装目录下的 `app\notices` 或便携包的 `notices` 包含许可、清单、对应库源码和 [重链接步骤模板](../scripts/release/RELINK.md.in)。对应应用源码可从该标签发布页获取。第三方内容保留各自许可。

## 实现依据

- [GPUI 0.3.0](https://github.com/zed-industries/gpui/blob/531fd5df2f7fb9c6f8406f885c5254dfa5755ba9/crates/gpui_platform_windows/src/platform.rs#L1741-L1755)（Apache-2.0）使用图标资源 1。参照 [embed-resource 3.0.12](https://github.com/nabijaczleweli/rust-embed-resource/blob/0d183985c33096a658c3fd8ba19d7eec6cee1dba/src/windows_msvc.rs)（MIT）和 [Windows RC](https://learn.microsoft.com/en-us/windows/win32/menurc/using-rc-the-rc-command-line-)，复用 SDK 嵌入多尺寸图标和版本。
- 对比 [Velopack 的安装切换](https://github.com/velopack/velopack/blob/661998d94feccc9e68fe3d742af59ac795c76f38/src/bins/src/commands/apply_windows_impl.rs) 与 [self_update 的 GitHub 后端](https://github.com/jaemk/self_update/blob/76a48833fa007914561a421f653b98b1860778d2/src/backends/github.rs)（均为 MIT）。本产品需沿用 v0.1.0 多程序 ZIP、启动协议和固定目录，复用 [WinHTTP](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags)、[Windows 快捷方式](https://learn.microsoft.com/en-us/windows/win32/shell/links)和 [zip 9.10.1](https://github.com/zip-rs/zip2/blob/2751e6df15df32d56d545951ce9a8333bbe2510c/src/read/zip_iterable.rs)（MIT），由工作区的 [wch-ble-update](../crates/wch-ble-update/src/lib.rs) 统一管理策略。
- [GitHub Releases API](https://docs.github.com/en/rest/releases/releases)、[附件元数据](https://docs.github.com/en/rest/releases/assets)、[GitHub CLI](https://cli.github.com/manual/gh_release_create) 和 [GITHUB_TOKEN 权限](https://docs.github.com/en/actions/tutorials/authenticate-with-github_token)用于核对版本与附件。Actions 组件按提交固定版本，构建与发布分权。
