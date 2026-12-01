use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/** 常见 macOS Mihomo/Clash 代理客户端的控制套接字定义。 */
struct ProxyControllerSpec {
    label: &'static str,
    socket_path: &'static str,
    process_names: &'static [&'static str],
}

/**
 * 已知兼容 Mihomo REST 控制接口的 macOS 客户端清单。
 *
 * Clash Verge Rev 保持首位优先匹配；同步覆盖常配合 OKZTWO 等订阅使用的
 * Clash Nyanpasu、Mihomo Party / Clash Party 等主流 Mihomo 客户端。
 */
const KNOWN_PROXY_CONTROLLERS: &[ProxyControllerSpec] = &[
    ProxyControllerSpec {
        label: "Clash Verge Rev",
        socket_path: "/tmp/verge/verge-mihomo.sock",
        process_names: &["verge-mihomo"],
    },
    ProxyControllerSpec {
        label: "Clash Nyanpasu",
        socket_path: "/tmp/nyanpasu/nyanpasu-mihomo.sock",
        process_names: &["mihomo", "mihomo-alpha"],
    },
    ProxyControllerSpec {
        label: "Mihomo Party",
        socket_path: "/tmp/mihomo-party.sock",
        process_names: &["mihomo", "mihomo-alpha"],
    },
    ProxyControllerSpec {
        label: "Clash Party",
        socket_path: "/tmp/clash-party.sock",
        process_names: &["mihomo", "mihomo-alpha"],
    },
];

/** curl 无法连接目标控制端时使用的退出码。 */
const CURL_FAILED_TO_CONNECT_EXIT_CODE: i32 = 7;
/** 初始读取 Mihomo 配置时允许的总尝试次数。 */
const MIHOMO_READ_ATTEMPTS: usize = 3;
/** Mihomo 启动或重载期间的配置读取重试间隔。 */
const MIHOMO_READ_RETRY_DELAY: Duration = Duration::from_millis(200);

/** Fortinet 连接前保存的代理控制器出口状态。 */
#[derive(Clone)]
pub struct MihomoRouteState {
    label: String,
    socket_path: PathBuf,
    tun: Value,
}

impl MihomoRouteState {
    /** 返回本次被锁定出口的代理客户端名称，供诊断日志输出。 */
    pub fn label(&self) -> &str {
        &self.label
    }
}

/** Mihomo 控制接口请求失败类型。 */
#[derive(Debug, PartialEq, Eq)]
enum MihomoRequestError {
    /** Unix Socket 当前无法建立连接。 */
    Unavailable(String),
    /** 控制接口已响应异常、数据无效或本机调用失败。 */
    Failed(String),
}

impl MihomoRequestError {
    /** 返回可展示给用户的完整错误信息。 */
    fn into_message(self) -> String {
        match self {
            Self::Unavailable(message) | Self::Failed(message) => message,
        }
    }

    /** 借用可展示给用户的完整错误信息。 */
    fn message(&self) -> &str {
        match self {
            Self::Unavailable(message) | Self::Failed(message) => message,
        }
    }

    /** 判断错误是否仅表示控制端当前不可连接。 */
    fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

/** 按优先级查找当前系统存在的首个 Mihomo 控制套接字定义。 */
fn find_existing_controller() -> Option<&'static ProxyControllerSpec> {
    KNOWN_PROXY_CONTROLLERS
        .iter()
        .find(|spec| Path::new(spec.socket_path).exists())
}

/** 修改 Mihomo TUN 的自动接口探测开关。 */
fn set_auto_detect_interface(tun: &mut Value, enabled: bool) -> Result<(), String> {
    let tun_object = tun.as_object_mut().ok_or("Mihomo TUN 配置格式无效")?;
    tun_object.insert("auto-detect-interface".to_string(), Value::Bool(enabled));
    Ok(())
}

/** 根据 curl 退出码区分控制端不可连接与其它请求失败。 */
fn classify_mihomo_request_failure(exit_code: Option<i32>, stderr: &str) -> MihomoRequestError {
    let detail = if stderr.trim().is_empty() {
        "curl 未返回错误详情"
    } else {
        stderr.trim()
    };
    let message = format!("Mihomo 控制接口返回失败: {detail}");
    if exit_code == Some(CURL_FAILED_TO_CONNECT_EXIT_CODE) {
        MihomoRequestError::Unavailable(message)
    } else {
        MihomoRequestError::Failed(message)
    }
}

/** 通过指定 Unix Socket 调用 Mihomo 控制接口。 */
async fn request_mihomo_at(
    socket_path: &Path,
    method: &str,
    body: Option<&Value>,
) -> Result<String, MihomoRequestError> {
    let mut command = tokio::process::Command::new("/usr/bin/curl");
    command
        .arg("--silent")
        .arg("--show-error")
        .arg("--fail-with-body")
        .arg("--connect-timeout")
        .arg("1")
        .arg("--max-time")
        .arg("2")
        .arg("--unix-socket")
        .arg(socket_path)
        .arg("--request")
        .arg(method)
        .arg("http://localhost/configs")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(body) = body {
        command
            .arg("--header")
            .arg("Content-Type: application/json")
            .arg("--data")
            .arg(body.to_string());
    }

    let output = command.output().await.map_err(|error| {
        MihomoRequestError::Failed(format!("无法调用 Mihomo 控制接口: {error}"))
    })?;
    if !output.status.success() {
        return Err(classify_mihomo_request_failure(
            output.status.code(),
            &String::from_utf8_lossy(&output.stderr),
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/** 读取指定控制端点的 Mihomo 当前运行配置。 */
async fn read_mihomo_config_at(socket_path: &Path) -> Result<Value, MihomoRequestError> {
    let response = request_mihomo_at(socket_path, "GET", None).await?;
    serde_json::from_str(&response)
        .map_err(|error| MihomoRequestError::Failed(format!("解析 Mihomo 配置失败: {error}")))
}

/** 判断指定读取失败在当前轮次之后是否需要重试。 */
fn should_retry_mihomo_read(attempt: usize, error: &MihomoRequestError) -> bool {
    error.is_unavailable() && attempt + 1 < MIHOMO_READ_ATTEMPTS
}

/** 有限重试读取 Mihomo 配置，吸收核心启动或重载的短暂竞态。 */
async fn read_mihomo_config_with_retry(socket_path: &Path) -> Result<Value, MihomoRequestError> {
    for attempt in 0..MIHOMO_READ_ATTEMPTS {
        match read_mihomo_config_at(socket_path).await {
            Ok(current) => return Ok(current),
            Err(error) if should_retry_mihomo_read(attempt, &error) => {
                tokio::time::sleep(MIHOMO_READ_RETRY_DELAY).await;
            }
            Err(error) => return Err(error),
        }
    }

    Err(MihomoRequestError::Failed(
        "读取 Mihomo 配置重试状态异常".to_string(),
    ))
}

/** 写入指定控制端点的 Mihomo 出口与 TUN 配置，并校验运行态是否生效。 */
async fn patch_mihomo_at(
    socket_path: &Path,
    interface_name: &str,
    tun: Value,
) -> Result<(), MihomoRequestError> {
    let payload = json!({
        "interface-name": interface_name,
        "tun": tun,
    });
    request_mihomo_at(socket_path, "PATCH", Some(&payload)).await?;

    let current = read_mihomo_config_at(socket_path).await?;
    let current_interface = current
        .get("interface-name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if current_interface != interface_name {
        return Err(MihomoRequestError::Failed(format!(
            "Mihomo 公网出口校验失败，期望 {interface_name}，实际 {current_interface}"
        )));
    }

    Ok(())
}

/** 检测指定代理核心进程列表中是否有任意进程仍在运行。 */
async fn is_any_process_running(process_names: &[&str]) -> Result<bool, String> {
    for name in process_names {
        let status = tokio::process::Command::new("/usr/bin/pgrep")
            .args(["-x", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map_err(|error| format!("无法检测 {name} 核心进程: {error}"))?;
        if parse_pgrep_status(status.code())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/** 将 pgrep 退出状态转换为明确的进程存活结果。 */
fn parse_pgrep_status(exit_code: Option<i32>) -> Result<bool, String> {
    match exit_code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        Some(code) => Err(format!("检测 Mihomo 核心进程失败，pgrep 退出码 {code}")),
        None => Err("检测 Mihomo 核心进程失败，pgrep 被信号终止".to_string()),
    }
}

/** 根据 Mihomo 核心状态决定连接失败能否安全降级。 */
fn handle_unavailable_mihomo(
    controller_label: &str,
    core_running: bool,
    error: MihomoRequestError,
) -> Result<Option<MihomoRouteState>, String> {
    let detail = match error {
        MihomoRequestError::Unavailable(message) => message,
        MihomoRequestError::Failed(message) => return Err(message),
    };
    if core_running {
        return Err(format!(
            "检测到 {controller_label} 核心仍在运行，但控制接口不可用，请重启 {controller_label} 后重试: {detail}"
        ));
    }

    eprintln!(
        "[VPN][Fortinet] {controller_label} 核心未运行，已跳过代理出口固定: {detail}"
    );
    Ok(None)
}

/**
 * Fortinet 建立隧道前锁定已知 Mihomo/Clash 代理客户端的公网物理出口。
 *
 * 未检测到受管控制器（例如使用 OKZTWO 第三方客户端、Sing-box、Surge 或无代理）时
 * 返回 `Ok(None)`，由原生 utun + 网关主机路由实现透明共存。
 */
pub async fn pin_mihomo_interface(
    physical_interface: &str,
) -> Result<Option<MihomoRouteState>, String> {
    let Some(spec) = find_existing_controller() else {
        return Ok(None);
    };
    let socket_path = Path::new(spec.socket_path);

    let current = match read_mihomo_config_with_retry(socket_path).await {
        Ok(current) => current,
        Err(error @ MihomoRequestError::Unavailable(_)) => {
            let core_running = is_any_process_running(spec.process_names)
                .await
                .map_err(|process_error| format!("{}；同时{process_error}", error.message()))?;
            return handle_unavailable_mihomo(spec.label, core_running, error);
        }
        Err(error) => return Err(error.into_message()),
    };
    let previous_tun = current.get("tun").cloned().unwrap_or_else(|| json!({}));
    let mut pinned_tun = previous_tun.clone();
    set_auto_detect_interface(&mut pinned_tun, false)?;

    let mut restored_tun = previous_tun;
    set_auto_detect_interface(&mut restored_tun, true)?;

    patch_mihomo_at(socket_path, physical_interface, pinned_tun)
        .await
        .map_err(MihomoRequestError::into_message)?;
    Ok(Some(MihomoRouteState {
        label: spec.label.to_string(),
        socket_path: socket_path.to_path_buf(),
        tun: restored_tun,
    }))
}

/** Fortinet 连接期间将已检测到的 Mihomo 出口更新到最新物理主接口。 */
pub async fn follow_mihomo_interface(physical_interface: &str) -> Result<(), String> {
    let Some(spec) = find_existing_controller() else {
        return Ok(());
    };
    let socket_path = Path::new(spec.socket_path);

    let current = match read_mihomo_config_at(socket_path).await {
        Ok(current) => current,
        Err(MihomoRequestError::Unavailable(_)) => return Ok(()),
        Err(error) => return Err(error.into_message()),
    };
    let current_interface = current
        .get("interface-name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut tun = current.get("tun").cloned().unwrap_or_else(|| json!({}));
    let auto_detect_enabled = tun
        .get("auto-detect-interface")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if current_interface == physical_interface && !auto_detect_enabled {
        return Ok(());
    }

    set_auto_detect_interface(&mut tun, false)?;
    patch_mihomo_at(socket_path, physical_interface, tun)
        .await
        .map_err(MihomoRequestError::into_message)
}

/** 恢复 Mihomo 自动接口探测，避免断开后继续绑定已离线的流量或网线接口。 */
pub async fn restore_mihomo_interface(state: Option<MihomoRouteState>) {
    let target_paths: Vec<(PathBuf, Option<Value>)> = match state {
        Some(state) => vec![(state.socket_path, Some(state.tun))],
        None => KNOWN_PROXY_CONTROLLERS
            .iter()
            .filter(|spec| Path::new(spec.socket_path).exists())
            .map(|spec| (PathBuf::from(spec.socket_path), None))
            .collect(),
    };

    for (socket_path, saved_tun) in target_paths {
        if !socket_path.exists() {
            continue;
        }
        let current = match read_mihomo_config_at(&socket_path).await {
            Ok(current) => current,
            Err(_) => continue,
        };
        let current_interface = current
            .get("interface-name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let current_tun = current.get("tun").cloned().unwrap_or_else(|| json!({}));
        let auto_detect_enabled = current_tun
            .get("auto-detect-interface")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if saved_tun.is_none() && current_interface.is_empty() && auto_detect_enabled {
            continue;
        }

        let mut tun = saved_tun.unwrap_or(current_tun);
        if set_auto_detect_interface(&mut tun, true).is_ok() {
            let _ = patch_mihomo_at(&socket_path, "", tun).await;
        }
    }
}

/** 应用启动或空闲时修复无 Fortinet 进程却残留的 Mihomo 静态出口。 */
pub async fn recover_stale_mihomo_interface() {
    if find_existing_controller().is_none() {
        return;
    }

    let fortinet_active = tokio::process::Command::new("pgrep")
        .args(["-x", "openfortivpn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false);
    if !fortinet_active {
        restore_mihomo_interface(None).await;
    }
}

/** 从 `route -n get` 输出识别是否命中第三方 TUN 代理网卡（如 OKZTWO/Sing-box/Clash TUN）。 */
pub fn extract_proxy_tun_interface(route_information: &str) -> Option<String> {
    route_information.lines().find_map(|line| {
        let iface = line.trim().strip_prefix("interface:")?.trim();
        iface.starts_with("utun").then(|| iface.to_string())
    })
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "macos")]
    use super::request_mihomo_at;
    use super::{
        classify_mihomo_request_failure, extract_proxy_tun_interface, handle_unavailable_mihomo,
        parse_pgrep_status, set_auto_detect_interface, should_retry_mihomo_read,
        MihomoRequestError, KNOWN_PROXY_CONTROLLERS, MIHOMO_READ_ATTEMPTS,
    };
    use serde_json::json;

    /** 确保 Mihomo TUN 配置可覆盖自动接口探测开关。 */
    #[test]
    fn updates_auto_detect_interface() {
        let mut tun = json!({ "enable": true, "auto-detect-interface": true });
        set_auto_detect_interface(&mut tun, false).expect("TUN 配置应可更新");

        assert_eq!(tun["auto-detect-interface"], false);
        assert_eq!(tun["enable"], true);
    }

    /** 确保断开 VPN 后可恢复自动接口探测。 */
    #[test]
    fn restores_auto_detect_interface() {
        let mut tun = json!({ "enable": true, "auto-detect-interface": false });
        set_auto_detect_interface(&mut tun, true).expect("TUN 配置应可恢复");

        assert_eq!(tun["auto-detect-interface"], true);
    }

    /** 确保 curl 连接失败与其它控制接口错误采用不同策略。 */
    #[test]
    fn classifies_mihomo_request_failures() {
        let unavailable = classify_mihomo_request_failure(
            Some(7),
            "curl: (7) Failed to connect to localhost port 80",
        );
        let rejected = classify_mihomo_request_failure(
            Some(22),
            "curl: (22) The requested URL returned error: 401",
        );

        assert!(matches!(unavailable, MihomoRequestError::Unavailable(_)));
        assert!(matches!(rejected, MihomoRequestError::Failed(_)));
    }

    /** 确保只有尚未耗尽次数的连接失败才会重试。 */
    #[test]
    fn retries_only_transient_connection_failures() {
        let unavailable = MihomoRequestError::Unavailable("暂时不可连接".to_string());
        let failed = MihomoRequestError::Failed("接口拒绝请求".to_string());

        assert!(should_retry_mihomo_read(0, &unavailable));
        assert!(should_retry_mihomo_read(1, &unavailable));
        assert!(!should_retry_mihomo_read(
            MIHOMO_READ_ATTEMPTS - 1,
            &unavailable
        ));
        assert!(!should_retry_mihomo_read(0, &failed));
    }

    /** 确保仅在 Mihomo 核心明确未运行时降级。 */
    #[test]
    fn degrades_only_when_mihomo_core_is_not_running() {
        let skipped = handle_unavailable_mihomo(
            "Clash Verge Rev",
            false,
            MihomoRequestError::Unavailable("残留套接字".to_string()),
        );
        let blocked = handle_unavailable_mihomo(
            "Clash Verge Rev",
            true,
            MihomoRequestError::Unavailable("控制接口异常".to_string()),
        );
        let rejected = handle_unavailable_mihomo(
            "Clash Verge Rev",
            false,
            MihomoRequestError::Failed("控制接口返回 401".to_string()),
        );

        assert!(matches!(skipped, Ok(None)));
        let blocked_error = match blocked {
            Err(error) => error,
            Ok(_) => panic!("活动核心的控制接口异常应阻止连接"),
        };
        let rejected_error = match rejected {
            Err(error) => error,
            Ok(_) => panic!("非连接错误不得降级"),
        };
        assert!(blocked_error.contains("请重启 Clash Verge Rev"));
        assert_eq!(rejected_error, "控制接口返回 401");
    }

    /** 确保进程检测只有退出码 1 被视为核心未运行。 */
    #[test]
    fn parses_pgrep_status_conservatively() {
        assert_eq!(parse_pgrep_status(Some(0)), Ok(true));
        assert_eq!(parse_pgrep_status(Some(1)), Ok(false));
        assert!(parse_pgrep_status(Some(2)).is_err());
        assert!(parse_pgrep_status(None).is_err());
    }

    /** 确保多代理控制器注册表保留 Clash Verge Rev 优先并覆盖主流 Mihomo 客户端。 */
    #[test]
    fn registers_multiple_proxy_controllers_and_detects_tun() {
        assert_eq!(
            KNOWN_PROXY_CONTROLLERS[0].socket_path,
            "/tmp/verge/verge-mihomo.sock"
        );
        assert!(KNOWN_PROXY_CONTROLLERS.len() >= 3);
        assert_eq!(
            extract_proxy_tun_interface("   route to: 219.141.235.68\n  interface: utun4\n"),
            Some("utun4".to_string())
        );
        assert_eq!(
            extract_proxy_tun_interface("   route to: 219.141.235.68\n  interface: en0\n"),
            None
        );
    }

    /** 确保 macOS 上无监听的残留 Unix Socket 被识别为不可连接。 */
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn classifies_stale_unix_socket_as_unavailable() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("系统时间应晚于 Unix 纪元")
            .as_nanos();
        let socket_path = std::env::temp_dir().join(format!(
            "yuyan-vpn-stale-mihomo-{}-{unique}.sock",
            std::process::id()
        ));
        let listener =
            tokio::net::UnixListener::bind(&socket_path).expect("应能创建临时 Mihomo Unix Socket");
        drop(listener);

        let result = request_mihomo_at(&socket_path, "GET", None).await;
        let _ = std::fs::remove_file(&socket_path);

        assert!(matches!(result, Err(MihomoRequestError::Unavailable(_))));
    }
}
