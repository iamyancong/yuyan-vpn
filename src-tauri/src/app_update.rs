use crate::vpn::{self, VpnManager};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;
use tauri::{ipc::Channel, AppHandle, Manager, Resource, ResourceId, Runtime, State, Url, Webview};
use tauri_plugin_updater::{Update, UpdaterExt};

/** 更新安装前清理 VPN 的最长等待时间（为极少数需弹原生管理员授权清理残留进程的场景预留输入窗口）。 */
const UPDATE_PREPARE_TIMEOUT: Duration = Duration::from_secs(60);
/** 官方仓库的稳定更新清单直链（最终兜底源）。 */
const CANONICAL_MANIFEST_URL: &str =
    "https://github.com/iamyancong/yuyan-vpn/releases/latest/download/latest.json";
/** 未通过构建变量覆盖时默认启用的 GitHub 加速镜像前缀（方案 A）。 */
const DEFAULT_UPDATER_MIRRORS: &[&str] = &["https://gh-proxy.org/"];
/** 默认清单检查超时（毫秒）。 */
const DEFAULT_CHECK_TIMEOUT_MS: u64 = 15_000;
/** 默认更新包下载超时（毫秒）。 */
const DEFAULT_DOWNLOAD_TIMEOUT_MS: u64 = 10 * 60 * 1000;
/** 镜像清单检查超时上限（毫秒），避免镜像异常时长时间阻塞回退到官方直链。 */
const MIRROR_CHECK_TIMEOUT_CAP_MS: u64 = 5_000;
/** 镜像大包下载超时上限（毫秒），超时后自动回退到 GitHub 直链。 */
const MIRROR_DOWNLOAD_TIMEOUT_CAP_MS: u64 = 3 * 60 * 1000;

/** 仅允许对官方 GitHub 域名拼装镜像加速前缀。 */
const GITHUB_ORIGIN_PREFIX: &str = "https://github.com/";

/** 前端展示与状态机使用的受管更新元数据。 */
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateMetadata {
    pub rid: ResourceId,
    pub current_version: String,
    pub version: String,
    pub date: Option<String>,
    pub body: Option<String>,
    pub raw_json: Value,
    pub source: String,
}

/** 推送给前端的下载进度事件。 */
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum AppUpdateDownloadEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        content_length: Option<u64>,
        source: String,
    },
    #[serde(rename_all = "camelCase")]
    Progress { chunk_length: usize },
    Finished,
}

/** 已通过官方 Ed25519 签名校验的安装包内存字节。 */
struct DownloadedUpdateBytes(Vec<u8>);
impl Resource for DownloadedUpdateBytes {}

/** 单个候选更新源及其标签（镜像或官方直链）。 */
#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateEndpoint {
    url: Url,
    is_mirror: bool,
    label: String,
}

/**
 * 解析构建期配置的更新镜像前缀列表。
 *
 * - 显式配置为 `none` / `off` / `direct` 时关闭所有镜像，仅走官方直链；
 * - 仅接受 `https://` 前缀并自动归一化尾斜杠与去重。
 */
fn parse_mirror_prefixes(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_UPDATER_MIRRORS
            .iter()
            .map(|value| (*value).to_string())
            .collect();
    };

    if matches!(raw.to_ascii_lowercase().as_str(), "none" | "off" | "direct") {
        return Vec::new();
    }

    let mut result = Vec::new();
    for entry in raw.split([',', ';', '\n']) {
        let trimmed = entry.trim();
        if trimmed.is_empty() || !trimmed.starts_with("https://") {
            continue;
        }
        let normalized = if trimmed.ends_with('/') {
            trimmed.to_string()
        } else {
            format!("{trimmed}/")
        };
        if Url::parse(&normalized).is_err() {
            continue;
        }
        if !result.contains(&normalized) {
            result.push(normalized);
        }
    }
    result
}

/** 读取当前构建启用的更新镜像前缀列表。 */
fn configured_updater_mirrors() -> Vec<String> {
    parse_mirror_prefixes(option_env!("VITE_UPDATER_MIRROR_URLS"))
}

/** 提取 URL 域名用于日志与来源标识，避免暴露完整查询参数。 */
fn endpoint_label(url: &Url, is_mirror: bool) -> String {
    let host = url.host_str().unwrap_or("unknown");
    if is_mirror {
        format!("mirror:{host}")
    } else {
        format!("direct:{host}")
    }
}

/**
 * 为指定官方 URL 构造「加速镜像优先 + 官方直链兜底」候选列表。
 *
 * 仅对 `https://github.com/` 链接拼装镜像前缀，非 GitHub 源保持原样直连。
 */
fn build_candidate_endpoints(origin_url: &str, mirrors: &[String]) -> Result<Vec<CandidateEndpoint>, String> {
    let parsed_origin =
        Url::parse(origin_url).map_err(|error| format!("无效的更新地址 {origin_url}: {error}"))?;
    let mut candidates = Vec::new();

    if origin_url.starts_with(GITHUB_ORIGIN_PREFIX) {
        for mirror in mirrors {
            let candidate_str = format!("{mirror}{origin_url}");
            if let Ok(candidate_url) = Url::parse(&candidate_str) {
                if !candidates
                    .iter()
                    .any(|item: &CandidateEndpoint| item.url == candidate_url)
                {
                    let label = endpoint_label(&candidate_url, true);
                    candidates.push(CandidateEndpoint {
                        url: candidate_url,
                        is_mirror: true,
                        label,
                    });
                }
            }
        }
    }

    if !candidates
        .iter()
        .any(|item: &CandidateEndpoint| item.url == parsed_origin)
    {
        let label = endpoint_label(&parsed_origin, false);
        candidates.push(CandidateEndpoint {
            url: parsed_origin,
            is_mirror: false,
            label,
        });
    }

    Ok(candidates)
}

/** 计算单次清单检查超时：镜像快速失败以便及时回退到官方直链。 */
fn manifest_attempt_timeout(is_mirror: bool, requested_ms: u64) -> Duration {
    let clamped = requested_ms.max(1_000);
    if !is_mirror {
        return Duration::from_millis(clamped);
    }
    if clamped <= MIRROR_CHECK_TIMEOUT_CAP_MS {
        let split = (clamped.saturating_mul(2) / 3).max(1_500);
        return Duration::from_millis(split.min(clamped));
    }
    Duration::from_millis(MIRROR_CHECK_TIMEOUT_CAP_MS)
}

/** 计算单次安装包下载超时：镜像设置上限，避免慢速挂死而不切换直链。 */
fn download_attempt_timeout(is_mirror: bool, requested_ms: u64) -> Duration {
    let clamped = requested_ms.max(15_000);
    if is_mirror {
        Duration::from_millis(clamped.min(MIRROR_DOWNLOAD_TIMEOUT_CAP_MS))
    } else {
        Duration::from_millis(clamped)
    }
}

/**
 * 使用多源回退策略检查更新清单，并把官方 `Update` 资源托管到 Webview 资源表。
 */
#[tauri::command]
pub async fn check_app_update<R: Runtime>(
    webview: Webview<R>,
    timeout_ms: Option<u64>,
) -> Result<Option<AppUpdateMetadata>, String> {
    let requested_timeout = timeout_ms.unwrap_or(DEFAULT_CHECK_TIMEOUT_MS);
    let mirrors = configured_updater_mirrors();
    let candidates = build_candidate_endpoints(CANONICAL_MANIFEST_URL, &mirrors)?;
    let mut errors = Vec::new();

    for candidate in candidates {
        let timeout = manifest_attempt_timeout(candidate.is_mirror, requested_timeout);
        let builder = webview
            .updater_builder()
            .timeout(timeout)
            .endpoints(vec![candidate.url.clone()])
            .map_err(|error| format!("初始化更新检查源失败: {error}"))?;
        let updater = builder
            .build()
            .map_err(|error| format!("创建更新检查器失败: {error}"))?;

        match updater.check().await {
            Ok(Some(update)) => {
                let date = update
                    .raw_json
                    .get("pub_date")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let metadata = AppUpdateMetadata {
                    current_version: update.current_version.clone(),
                    version: update.version.clone(),
                    date,
                    body: update.body.clone(),
                    raw_json: update.raw_json.clone(),
                    source: candidate.label,
                    rid: webview.resources_table().add(update),
                };
                return Ok(Some(metadata));
            }
            Ok(None) => return Ok(None),
            Err(error) => {
                errors.push(format!("{} -> {error}", candidate.label));
            }
        }
    }

    Err(format!("所有更新检查源均不可用：{}", errors.join("；")))
}

/**
 * 使用多源回退策略下载并验证签名更新包。
 *
 * 每次候选源尝试均直接调用 `tauri_plugin_updater::Update::download`，
 * 强制经过内置 Ed25519 公钥签名校验；镜像断流、非 2xx 或验签失败自动切回官方 GitHub 直链。
 */
#[tauri::command]
pub async fn download_app_update<R: Runtime>(
    webview: Webview<R>,
    update_rid: ResourceId,
    on_event: Channel<AppUpdateDownloadEvent>,
    timeout_ms: Option<u64>,
) -> Result<ResourceId, String> {
    let update = webview
        .resources_table()
        .get::<Update>(update_rid)
        .map_err(|error| format!("待下载的更新资源不存在或已释放: {error}"))?;
    let base_update = (*update).clone();
    drop(update);

    let requested_timeout = timeout_ms.unwrap_or(DEFAULT_DOWNLOAD_TIMEOUT_MS);
    let mirrors = configured_updater_mirrors();
    let candidates = build_candidate_endpoints(base_update.download_url.as_str(), &mirrors)?;
    let mut errors = Vec::new();

    for candidate in candidates {
        let mut attempt_update = base_update.clone();
        attempt_update.download_url = candidate.url.clone();
        attempt_update.timeout = Some(download_attempt_timeout(
            candidate.is_mirror,
            requested_timeout,
        ));

        let mut first_chunk = true;
        let source_label = candidate.label.clone();
        let download_result = attempt_update
            .download(
                |chunk_length, content_length| {
                    if first_chunk {
                        first_chunk = false;
                        let _ = on_event.send(AppUpdateDownloadEvent::Started {
                            content_length,
                            source: source_label.clone(),
                        });
                    }
                    let _ = on_event.send(AppUpdateDownloadEvent::Progress { chunk_length });
                },
                || {},
            )
            .await;

        match download_result {
            Ok(bytes) => {
                let _ = on_event.send(AppUpdateDownloadEvent::Finished);
                return Ok(webview.resources_table().add(DownloadedUpdateBytes(bytes)));
            }
            Err(error) => {
                errors.push(format!("{} -> {error}", candidate.label));
            }
        }
    }

    Err(format!("所有更新下载源均失败：{}", errors.join("；")))
}

/** 安装已通过 Ed25519 验签的更新包，并在成功后释放字节缓存。 */
#[tauri::command]
pub async fn install_app_update<R: Runtime>(
    webview: Webview<R>,
    update_rid: ResourceId,
    bytes_rid: ResourceId,
) -> Result<(), String> {
    let update = webview
        .resources_table()
        .get::<Update>(update_rid)
        .map_err(|error| format!("更新元数据资源已失效，请重新检查更新: {error}"))?;
    let bytes = webview
        .resources_table()
        .get::<DownloadedUpdateBytes>(bytes_rid)
        .map_err(|error| format!("已下载更新包已失效，请重新下载: {error}"))?;

    update
        .install(&bytes.0)
        .map_err(|error| format!("执行官方更新安装失败: {error}"))?;
    let _ = webview.resources_table().close(bytes_rid);
    Ok(())
}

/** 释放前端不再需要的更新元数据与安装包字节句柄。 */
#[tauri::command]
pub fn dispose_app_update<R: Runtime>(
    webview: Webview<R>,
    update_rid: Option<ResourceId>,
    bytes_rid: Option<ResourceId>,
) {
    if let Some(rid) = bytes_rid {
        let _ = webview.resources_table().close(rid);
    }
    if let Some(rid) = update_rid {
        let _ = webview.resources_table().close(rid);
    }
}

/**
 * 在安装更新前安全停止全部 VPN 与网络守护任务。
 *
 * 清理成功后保持 `shutting_down` 门禁，防止更新安装和重启之间又建立新隧道；
 * 清理失败或超时时恢复门禁，由前端阻止本次安装并展示错误。
 */
#[tauri::command]
pub async fn prepare_app_update_install(
    app: AppHandle,
    manager: State<'_, VpnManager>,
) -> Result<(), String> {
    let result = tokio::time::timeout(
        UPDATE_PREPARE_TIMEOUT,
        vpn::shutdown::shutdown_all_vpns(&app, manager.inner()),
    )
    .await;

    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            manager.cancel_shutdown();
            Err(format!("更新安装前的 VPN 清理失败：{error}"))
        }
        Err(_) => {
            manager.cancel_shutdown();
            Err(format!(
                "更新安装前的 VPN 清理超过 {} 秒，已取消安装",
                UPDATE_PREPARE_TIMEOUT.as_secs()
            ))
        }
    }
}

/** 更新安装失败后恢复 VPN 连接门禁，允许用户继续使用当前版本。 */
#[tauri::command]
pub fn cancel_app_update_install_preparation(manager: State<'_, VpnManager>) {
    manager.cancel_shutdown();
}

#[cfg(test)]
mod tests {
    use super::{
        build_candidate_endpoints, download_attempt_timeout, manifest_attempt_timeout,
        parse_mirror_prefixes, CANONICAL_MANIFEST_URL,
    };
    use std::time::Duration;

    /** 验证未配置镜像时启用方案 A 默认源，显式关闭时仅走直连，且过滤非法协议。 */
    #[test]
    fn parses_mirror_prefixes_safely() {
        assert_eq!(parse_mirror_prefixes(None), vec!["https://gh-proxy.org/"]);
        assert_eq!(
            parse_mirror_prefixes(Some("   ")),
            vec!["https://gh-proxy.org/"]
        );
        assert!(parse_mirror_prefixes(Some("none")).is_empty());
        assert!(parse_mirror_prefixes(Some("DIRECT")).is_empty());
        assert_eq!(
            parse_mirror_prefixes(Some(
                "https://mirror-a.example.com, http://insecure.example.com, https://mirror-a.example.com/, https://mirror-b.example.com/proxy"
            )),
            vec![
                "https://mirror-a.example.com/".to_string(),
                "https://mirror-b.example.com/proxy/".to_string(),
            ]
        );
    }

    /** 验证 GitHub 更新链接按「镜像优先 + 官方直链兜底」排序，非 GitHub 源保持直连。 */
    #[test]
    fn builds_mirror_first_then_direct_candidates() {
        let mirrors = vec!["https://gh-proxy.org/".to_string()];
        let candidates = build_candidate_endpoints(CANONICAL_MANIFEST_URL, &mirrors)
            .expect("应成功构造 GitHub 候选更新源");
        assert_eq!(candidates.len(), 2);
        assert!(candidates[0].is_mirror);
        assert_eq!(
            candidates[0].url.as_str(),
            "https://gh-proxy.org/https://github.com/iamyancong/yuyan-vpn/releases/latest/download/latest.json"
        );
        assert!(!candidates[1].is_mirror);
        assert_eq!(candidates[1].url.as_str(), CANONICAL_MANIFEST_URL);

        let custom = build_candidate_endpoints("https://cdn.example.com/latest.json", &mirrors)
            .expect("非 GitHub 地址应保持原样直连");
        assert_eq!(custom.len(), 1);
        assert!(!custom[0].is_mirror);
        assert_eq!(custom[0].url.as_str(), "https://cdn.example.com/latest.json");
    }

    /** 验证镜像源在检查与下载阶段均有上限超时，避免死源拖慢回退。 */
    #[test]
    fn caps_mirror_timeouts_conservatively() {
        assert_eq!(manifest_attempt_timeout(true, 15_000), Duration::from_secs(5));
        assert_eq!(manifest_attempt_timeout(false, 15_000), Duration::from_secs(15));
        assert_eq!(manifest_attempt_timeout(true, 3_500), Duration::from_millis(2_333));
        assert_eq!(
            download_attempt_timeout(true, 10 * 60 * 1000),
            Duration::from_secs(180)
        );
        assert_eq!(
            download_attempt_timeout(false, 10 * 60 * 1000),
            Duration::from_secs(600)
        );
    }
}
