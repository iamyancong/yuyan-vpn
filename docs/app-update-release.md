# 雨燕 SwiftVPN 应用内更新发布

## 架构

- `iamyancong/yuyan-vpn`：公开源码、GitHub Actions 与安装包统一存放在同一仓库。
- App 匿名读取当前仓库 Releases 中的 `latest.json` 和更新资产，不向客户端下发访问令牌。
- App 使用内置公钥经 `tauri-plugin-updater` 官方链路强校验 Ed25519 更新签名；签名不通过时绝不会安装。
- 正式更新同步覆盖 **macOS Apple Silicon (`darwin-aarch64`)**、**macOS Intel (`darwin-x86_64`)** 与 **Windows x64 (`windows-x86_64`)** 三平台。
- 客户端默认启用「国内加速镜像优先（默认 `https://gh-proxy.org/`）+ 官方 GitHub 直链兜底」的双阶段回退策略（同时覆盖 `latest.json` 清单与安装包本体下载）；任一镜像超时、异常或验签失败均自动切回官方直链。

## 首次启用与可选加速配置

1. 确认仓库 `iamyancong/yuyan-vpn` 保持 Public，并在 Actions workflow 中授予 `contents: write`。
2. 在当前仓库的 Actions secrets 中配置：
   - `TAURI_SIGNING_PRIVATE_KEY`：本机 `~/.tauri/yuyan-vpn-updater.key` 的完整内容。
   - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`：当前密钥为空密码，可不创建或保持为空。
   - `VITE_DEFAULT_FORTINET_HOST`、`VITE_DEFAULT_FORTINET_PORT`、`VITE_DEFAULT_FORTINET_USERNAME`：正式 Fortinet 网关、端口和共享账号。
   - `VITE_DEFAULT_FORTINET_ROUTES`：逗号分隔的北京内网 CIDR 列表。
   - `VITE_DEFAULT_ATRUST_HOST`、`VITE_DEFAULT_ATRUST_PORT`、`VITE_DEFAULT_ATRUST_USERNAME`：正式 aTrust 网关、端口和共享账号。
   - `VITE_CONTACT_*`：技术支持名片与联系人信息（姓名、工号、公司、角色、邮箱、名片链接）。
   - `VITE_UPDATER_MIRROR_URLS`（可选）：逗号分隔的自定义 HTTPS 加速前缀（如自建 Cloudflare Worker 或公司内网反代）；留空时默认使用 `https://gh-proxy.org/`，设置为 `direct` 或 `none` 时仅走 GitHub 官方直链。
3. 将 `~/.tauri/yuyan-vpn-updater.key` 离线备份到受控密码库。该私钥丢失后，已安装旧版本将无法验证新密钥签出的更新。

本地 `.env.local` 已被 `*.local` 忽略规则排除，不应提交。本机 Tauri 构建会读取其中同名的 `VITE_DEFAULT_*` 与可选 `VITE_UPDATER_MIRROR_URLS` 参数；GitHub Actions 无法读取开发机文件，正式 CI 必须配置上述 Actions secrets。缺失 VPN 必填参数或网关仍为 `example.com` 时，workflow 会在打包前终止，避免发布无效安装包。

## CI 检查与发布触发

- **Pull Request 检查**：所有针对任意分支的 PR 会运行轻量级工作流 `.github/workflows/pr-checks.yml`（仅授予 `contents: read` 权限、不使用任何 secret、不构建安装包也不发布），执行 `pnpm install --frozen-lockfile`、`pnpm typecheck`、发布脚本单元测试、`cargo test --manifest-path src-tauri/Cargo.toml --lib` 与 `cargo clippy --manifest-path src-tauri/Cargo.toml --lib --all-targets`；Rust 测试与 clippy 同时在 Linux 和 macOS（macos-15）上运行，以覆盖 macOS 专用代码。
- **分支推送构建**：推送到 `main` 及已配置的功能分支会触发 `.github/workflows/build-tauri.yml` 完成三平台安装包与更新产物构建和校验，但**不会创建 GitHub Release**。
- **正式发布触发**：仅当推送 `v*` 标签（例如 `v1.0.30`）时，`build-tauri.yml` 的 `release` job 才会使用当前仓库自动提供的 `GITHUB_TOKEN` 创建正式 GitHub Release 并对外发布更新。

## 发布产物

推送 `v*` tag 并完成三平台构建校验后，workflow 使用当前仓库自动提供的 `GITHUB_TOKEN` 创建正式 Release，并发布：

- `*.dmg` / `*-setup.exe`：用户首次安装或手工恢复使用。
- `yuyan-vpn_<version>_darwin-aarch64.app.tar.gz` 与 `.sig`。
- `yuyan-vpn_<version>_darwin-x86_64.app.tar.gz` 与 `.sig`。
- `yuyan-vpn_<version>_windows-x86_64-setup.exe` 与 `.sig`。
- `latest.json`：包含版本号、自动汇总自上一 tag 的真实更新日志 `notes`、发布时间、三平台下载地址和内嵌签名。

只有通过 `v*` tag 创建的正式 Release 会被 `releases/latest/download/latest.json` 返回；`push main` 与功能分支仅产出构建校验 Artifact，不对外发布 Release。

## 客户端流程

1. **多时机低扰动检测**：启动 2 秒后检测，窗口切回前台/聚焦时按 30 分钟冷却期节流检测，断网恢复在线后按 60 秒冷却期补检，并保留每 6 小时兜底轮询。
2. **自动静默 vs 手动可见进度**：
   - 自动检测发现新版本后在后台通过多源回退静默下载并验签，完成后展示顶部就绪胶囊；
   - 用户主动点击「检查更新」时，胶囊实时展示下载百分比与传输速度，失败时提供点击重试入口。
3. **智能安装确认**：点击「立即安装」时，30 分钟内已验签资源直接进入安装；超过 30 分钟仅做 3.5 秒短超时软复核，仅在远端明确撤回或存在更新版本时拦下，纯网络抖动不阻断本地已验签安装包。
4. **VPN 安全清理与重启**：安装前先安全断开双 VPN 并清理网络/Wintun 资源，清理成功才执行覆盖安装与重启（macOS 原地重启，Windows 由 NSIS `passive` 接管）；清理或安装失败时保留当前版本并恢复 VPN 连接门禁。

Tauri 2 官方 updater 当前不提供跨进程断点续传；若镜像或直连下载中途失败，自动模式按 1/5/15 分钟阶梯静默重试，手动模式可点击胶囊立即重试。
