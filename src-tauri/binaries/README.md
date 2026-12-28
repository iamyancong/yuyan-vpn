# VPN Sidecar 二进制来源说明

本目录用于存放 Tauri `externalBin` 所需的 VPN 引擎二进制文件。引擎锁定元信息统一维护在仓库根目录的 [`scripts/vpn-engines.lock.json`](../../scripts/vpn-engines.lock.json)。

## 1. macOS `openfortivpn`（仓库内为旧版占位）

仓库中提交的以下两个文件为历史 **openfortivpn 1.18.0** 旧版占位二进制，**不会**直接进入正式构建产物：

| 文件 | 仓库内版本 | SHA-256 |
| --- | --- | --- |
| `openfortivpn-aarch64-apple-darwin` | 1.18.0（旧版占位） | `34b86b94cba093fbbfa829109ade986c072117f55d45d6d742695e7d0d89b019` |
| `openfortivpn-x86_64-apple-darwin` | 1.18.0（旧版占位） | `1f7128c669d62407fb4b60571767970823f11c61162def0b1a63f88e08c1c307` |

在正式发布和本机 macOS 构建时，这两个文件都会被覆盖为从固定源码构建的 **openfortivpn 1.24.1**：

- **CI 构建**：`.github/workflows/build-tauri.yml` 在打包前执行 `scripts/build-openfortivpn-intel.sh` 从 `adrienverge/openfortivpn` 提交 `a40a2d588733d48534eb78cd17b90142e5ba039b` 配合 `scripts/patches/openfortivpn-1.24.1-*.patch` 及静态 OpenSSL 3.6.2 构建，并覆盖到对应目标路径，同时校验版本、架构、`minos 12.0` 与所有补丁标记。
- **本机构建**：`scripts/prepare-macos-openfortivpn.js` 在 `pnpm dev` / `pnpm build` 前自动检测版本与补丁标记；若仍是旧版占位文件，会自动调用 `scripts/build-openfortivpn-intel.sh` 重建并覆盖为 1.24.1。

## 2. macOS `zju-connect`（尚未重建验证来源）

| 文件 | 锁文件标记 | SHA-256 |
| --- | --- | --- |
| `zju-connect-aarch64-apple-darwin` | `unknown-custom-build` / `source-recovery-required` | `a8c9825a33d96e77537783dbd80151b8795202b3e1bb2d4b5b3078d8f958b1c0` |
| `zju-connect-x86_64-apple-darwin` | `unknown-custom-build` / `source-recovery-required` | `431c90d0638c7198602345f7ff1b68ef11f1a9acda4d3ce513e6e23e47794b47` |

- 在 `scripts/vpn-engines.lock.json` 的 `macos.zjuConnectExisting` 条目中，这两份二进制显式标记为 `version: "unknown-custom-build"` 与 `policy: "source-recovery-required"`。
- **已知线索**：推测基于 `Cuistiano/zju-connect` 提交 `fcbb843`（`fcbb843250cafb12a99f0cb8cc3978aff4b5aaca`）叠加 macOS Quick SOCKS5 兼容补丁构建（可执行文件字符串包含 `Quick SOCKS5 negotiation completed`）。
- **重要边界**：目前尚未从源码重建 macOS 版本并与上述 SHA-256 哈希完成一致性比对，因此**不能声称这两份 macOS 二进制可复现构建**，仍需后续完成源码恢复与独立重建验证。

## 3. Windows 引擎资产

Windows 侧的 `openfortivpn`、`zju-connect` 与官方签名 `wintun.dll` 均未提交到本目录；CI 工作流在 `windows-engine-feasibility` 任务中按 `scripts/vpn-engines.lock.json` 指定的固定提交、补丁和压缩包 SHA-256 现场构建/下载校验后注入打包目录。
