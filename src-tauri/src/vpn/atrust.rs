#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use super::atrust_readiness;
#[cfg(target_os = "macos")]
use super::macos_process;
#[cfg(target_os = "macos")]
use super::resolve_macos_sidecar;
use super::{
    atrust_client_data_path, emit_atrust_auth_feedback, emit_vpn_log, extract_atrust_server_error,
    is_atrust_captcha_error, is_atrust_credential_error, load_vpn_config,
    should_report_atrust_server_error, validate_vpn_connection_config, VpnCaptchaPayload,
    VpnManager, VpnManagerInner, VpnStatePayload, VpnStatus, VpnType,
};
#[cfg(target_os = "macos")]
use super::{classify_atrust_client_data, AtrustClientDataState, MAX_ATRUST_CLIENT_DATA_BYTES};
use std::process::Stdio;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::AsyncWriteExt;
#[cfg(target_os = "macos")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::Mutex;

/// 将用户输入编码为 TOML 基本字符串内容，防止引号或换行破坏运行时配置。
fn toml_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/** macOS 启动前得到的 aTrust 客户端登录态检查结果。 */
#[cfg(target_os = "macos")]
struct PreparedAtrustClientData {
    state: AtrustClientDataState,
    reset_invalid: bool,
}

/**
 * 创建或校验 macOS aTrust 客户端数据文件，并在交给 root 子进程前收紧权限。
 */
#[cfg(target_os = "macos")]
fn prepare_atrust_client_data(path: &std::path::Path) -> Result<PreparedAtrustClientData, String> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let directory = path
        .parent()
        .ok_or_else(|| "aTrust 登录状态路径缺少父目录".to_string())?;
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err("aTrust 登录状态目录不是安全的普通目录".to_string());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(directory)
                .map_err(|error| format!("创建 aTrust 登录状态目录失败: {error}"))?;
        }
        Err(error) => return Err(format!("检查 aTrust 登录状态目录失败: {error}")),
    }
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("收紧 aTrust 登录状态目录权限失败: {error}"))?;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(format!("检查 aTrust 登录状态文件失败: {error}")),
    };
    let Some(metadata) = metadata else {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| format!("创建 aTrust 登录状态文件失败: {error}"))?;
        file.write_all(b"{}")
            .map_err(|error| format!("初始化 aTrust 登录状态文件失败: {error}"))?;
        return Ok(PreparedAtrustClientData {
            state: AtrustClientDataState::Empty,
            reset_invalid: false,
        });
    };

    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.nlink() > 1 {
        return Err("aTrust 登录状态文件不是安全的独立普通文件".to_string());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("收紧 aTrust 登录状态文件权限失败: {error}"))?;
    if metadata.len() <= MAX_ATRUST_CLIENT_DATA_BYTES {
        let content = std::fs::read(path)
            .map_err(|error| format!("读取 aTrust 登录状态文件失败: {error}"))?;
        if let Some(state) = classify_atrust_client_data(&content) {
            return Ok(PreparedAtrustClientData {
                state,
                reset_invalid: false,
            });
        }
    }

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|error| format!("重置损坏的 aTrust 登录状态文件失败: {error}"))?;
    file.write_all(b"{}")
        .map_err(|error| format!("初始化 aTrust 登录状态文件失败: {error}"))?;
    Ok(PreparedAtrustClientData {
        state: AtrustClientDataState::Empty,
        reset_invalid: true,
    })
}

/**
 * 把旧版本由 root 创建的固定客户端数据文件迁回应用用户，随后再由普通进程收紧权限。
 *
 * 仅允许处理 Tauri 应用数据目录内、属主为 root 的独立普通文件；`chown -h` 不跟随符号链接。
 */
#[cfg(target_os = "macos")]
async fn repair_legacy_atrust_client_data_owner(
    path: &std::path::Path,
    sudo_password: &str,
) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("检查旧版 aTrust 登录状态属主失败: {error}")),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.nlink() > 1 {
        return Err("旧版 aTrust 登录状态不是安全的独立普通文件".to_string());
    }

    let app_data_directory = path
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or_else(|| "aTrust 登录状态路径缺少应用数据目录".to_string())?;
    let app_metadata = std::fs::symlink_metadata(app_data_directory)
        .map_err(|error| format!("检查 aTrust 应用数据目录失败: {error}"))?;
    if app_metadata.file_type().is_symlink() || !app_metadata.is_dir() {
        return Err("aTrust 应用数据目录不是安全的普通目录".to_string());
    }

    let target_uid = app_metadata.uid();
    let target_gid = app_metadata.gid();
    if metadata.uid() == target_uid {
        return Ok(false);
    }
    if metadata.uid() != 0 {
        return Err(format!(
            "aTrust 登录状态属于未知用户 UID {}，已拒绝自动接管",
            metadata.uid()
        ));
    }

    let owner = format!("{target_uid}:{target_gid}");
    let mut child = tokio::process::Command::new("sudo")
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg("/usr/sbin/chown")
        .arg("-h")
        .arg(owner)
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("启动旧版 aTrust 登录状态迁移失败: {error}"))?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err("无法打开 aTrust 登录状态迁移授权管道".to_string());
    };
    if let Err(error) = stdin
        .write_all(format!("{sudo_password}\n").as_bytes())
        .await
    {
        drop(stdin);
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(format!("提交 aTrust 登录状态迁移授权失败: {error}"));
    }
    drop(stdin);
    let status = child
        .wait()
        .await
        .map_err(|error| format!("等待 aTrust 登录状态迁移失败: {error}"))?;
    if !status.success() {
        return Err("修复旧版 aTrust 登录状态文件属主失败".to_string());
    }

    let repaired_metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("复核 aTrust 登录状态迁移结果失败: {error}"))?;
    if repaired_metadata.file_type().is_symlink()
        || !repaired_metadata.is_file()
        || repaired_metadata.nlink() > 1
        || repaired_metadata.uid() != target_uid
    {
        return Err("aTrust 登录状态迁移结果不安全，已停止连接".to_string());
    }
    Ok(true)
}

/** 生成不包含 Cookie、设备 ID 或本地路径的登录态复用日志。 */
#[cfg(target_os = "macos")]
fn atrust_client_data_log(prepared: &PreparedAtrustClientData) -> &'static str {
    if prepared.reset_invalid {
        return "检测到损坏的 aTrust 登录状态，已安全重置并重新认证";
    }
    match prepared.state {
        AtrustClientDataState::Reusable => "检测到可复用的 aTrust 登录状态，优先免验证码登录",
        AtrustClientDataState::DeviceOnly => "已复用 aTrust 设备标识，将重新执行身份认证",
        AtrustClientDataState::Empty => "未检测到 aTrust 登录状态，将执行首次身份认证",
    }
}

/// 将 aTrust 启动阶段恢复为可重试的错误状态（仅作用于所属会话）。
async fn mark_start_error(manager: &VpnManager, session_id: u64) {
    let route_probe = {
        let mut inner = manager.inner.lock().await;
        if inner.atrust_session_id != session_id {
            return;
        }
        inner.atrust_status = VpnStatus::Error;
        inner.atrust_status_message = None;
        inner.atrust_captcha_submitted = false;
        inner.atrust_start_time = None;
        inner.atrust_ip = None;
        inner.atrust_stdin = None;
        inner.atrust_interface = None;
        inner.atrust_route_ready = false;
        inner.atrust_stack_ready = false;
        inner.atrust_pending_routes.clear();
        inner.atrust_route_probe_active = false;
        inner.atrust_dns_bind_conflict = false;
        inner.atrust_route_probe.take()
    };
    if let Some(probe) = route_probe {
        probe.abort();
    }
}

/** 清理当前 App 旧版本或异常退出遗留的 zju-connect 进程（优雅停止 + 强杀兜底）。 */
#[cfg(target_os = "macos")]
async fn terminate_stale_client(sudo_password: &str) -> Result<(), String> {
    macos_process::terminate_app_sidecar(sudo_password, "zju-connect").await
}

/** 沿进程树优雅终止并兜底强杀本次受管 zju-connect 及其 sudo 包装进程。 */
#[cfg(target_os = "macos")]
async fn terminate_managed_client(sudo_password: &str, process_id: u32) -> Result<(), String> {
    macos_process::terminate_managed_sidecar(
        sudo_password,
        Some(process_id),
        "zju-connect",
        false,
    )
    .await
}

/** 查询目标地址在系统路由表中的 `route -n get` 原始输出或失败原因。 */
async fn route_get_output(destination: &str) -> Result<String, String> {
    let route_bin = if std::path::Path::new("/sbin/route").exists() {
        "/sbin/route"
    } else {
        "route"
    };
    let output = tokio::process::Command::new(route_bin)
        .args(["-n", "get", destination])
        .output()
        .await
        .map_err(|error| format!("执行 {route_bin} 失败: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("exit {:?}", output.status.code())
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/** 验证指定目标是否确实由 aTrust 创建的虚拟接口承载。 */
async fn route_uses_interface(route: &str, interface_name: &str) -> bool {
    let destination = atrust_readiness::route_destination(route);
    let Ok(output) = route_get_output(destination).await else {
        return false;
    };
    atrust_readiness::parse_route_get_interface(&output).as_deref() == Some(interface_name)
}

/** 启动唯一的内网路由探活任务，并返回可取消句柄避免每条 `Add route to` 重复派生协程。 */
fn spawn_route_probe(
    manager: Arc<Mutex<VpnManagerInner>>,
    app_handle: AppHandle,
    session_id: u64,
    interface_name: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let start = std::time::Instant::now();
        loop {
            let pending_routes = {
                let inner = manager.lock().await;
                if inner.atrust_session_id != session_id
                    || inner.atrust_route_ready
                    || !matches!(
                        inner.atrust_status,
                        VpnStatus::Connecting | VpnStatus::Authenticating
                    )
                {
                    break;
                }
                inner.atrust_pending_routes.clone()
            };

            let mut matched = false;
            for route in &pending_routes {
                if route_uses_interface(route, &interface_name).await {
                    matched = true;
                    break;
                }
            }

            if matched {
                let should_emit = {
                    let mut inner = manager.lock().await;
                    if inner.atrust_session_id == session_id
                        && matches!(
                            inner.atrust_status,
                            VpnStatus::Connecting | VpnStatus::Authenticating
                        )
                    {
                        inner.atrust_route_ready = true;
                        true
                    } else {
                        false
                    }
                };
                if should_emit {
                    emit_connected_if_ready(&manager, &app_handle, session_id).await;
                }
                break;
            }

            tokio::time::sleep(atrust_readiness::route_probe_interval(start.elapsed())).await;
        }

        let mut inner = manager.lock().await;
        if inner.atrust_session_id == session_id {
            inner.atrust_route_probe_active = false;
        }
    })
}

/** 仅当虚拟 IP、虚拟接口和至少一条服务端路由均就绪且会话匹配时标记长沙 VPN 可用。 */
async fn emit_connected_if_ready(
    manager: &Arc<Mutex<VpnManagerInner>>,
    app_handle: &AppHandle,
    session_id: u64,
) {
    let (virtual_ip, readiness_watcher) = {
        let mut inner = manager.lock().await;
        if inner.atrust_session_id != session_id
            || !matches!(
                inner.atrust_status,
                VpnStatus::Connecting | VpnStatus::Authenticating
            )
            || inner.atrust_ip.is_none()
            || inner.atrust_interface.is_none()
            || !inner.atrust_route_ready
            || !inner.atrust_stack_ready
        {
            return;
        }
        inner.atrust_status = VpnStatus::Connected;
        inner.atrust_status_message = None;
        inner.atrust_captcha_submitted = false;
        inner.atrust_start_time = Some(std::time::Instant::now());
        inner.atrust_route_probe_active = false;
        inner.atrust_route_probe = None;
        (inner.atrust_ip.clone(), inner.atrust_readiness_watcher.take())
    };

    if let Some(watcher) = readiness_watcher {
        watcher.abort();
    }

    let _ = app_handle.emit(
        "vpn-status-changed",
        VpnStatePayload {
            vpn_type: VpnType::Atrust,
            status: VpnStatus::Connected,
            message: "长沙服务器 VPN 已连接，内网路由已就绪".to_string(),
            virtual_ip,
            uptime: 0,
        },
    );
}

/**
 * 致命认证/初始化错误后兜底回收滞留进程，避免 `zju-connect` 报错未自退时残留在后台。
 */
#[cfg(target_os = "macos")]
fn schedule_fatal_error_cleanup(
    manager: Arc<Mutex<VpnManagerInner>>,
    lifecycle_lock: Arc<Mutex<()>>,
    app_handle: AppHandle,
    sudo_pass: String,
    session_id: u64,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let _lifecycle_guard = lifecycle_lock.lock().await;
        let handles = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id != session_id
                || inner.atrust_status != VpnStatus::Error
                || inner.atrust_child.is_none()
            {
                None
            } else {
                inner.atrust_stdin = None;
                inner.atrust_pending_routes.clear();
                inner.atrust_route_probe_active = false;
                Some((
                    inner.atrust_child.take(),
                    inner.atrust_readiness_watcher.take(),
                    inner.atrust_route_probe.take(),
                    inner.atrust_fifo_path.take(),
                ))
            }
        };
        let Some((child, readiness_watcher, route_probe, fifo_path)) = handles else {
            return;
        };
        if let Some(watcher) = readiness_watcher {
            watcher.abort();
        }
        if let Some(probe) = route_probe {
            probe.abort();
        }
        if let Some(mut child) = child {
            if let Some(pid) = child.id() {
                if let Err(error) = terminate_managed_client(&sudo_pass, pid).await {
                    emit_vpn_log(
                        &app_handle,
                        VpnType::Atrust,
                        format!("清理失败会话残留进程异常：{error}"),
                    );
                }
            }
            let _ = child.kill().await;
        }
        if let Some(fifo_path) = fifo_path {
            let _ = tokio::fs::remove_file(fifo_path).await;
        }
    });
}

/** 以非阻塞轮询方式写入配置 FIFO，避免 `sudo` 失败时阻塞线程永久泄漏明文配置。 */
#[cfg(target_os = "macos")]
fn write_atrust_fifo_nonblocking(
    pipe_path: &str,
    toml_config: &str,
    cancel: &AtomicBool,
    timeout: std::time::Duration,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let deadline = std::time::Instant::now() + timeout;
    let mut file = loop {
        if cancel.load(Ordering::Acquire) {
            return Err("已取消写入 aTrust 配置管道".to_string());
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(pipe_path)
        {
            Ok(file) => break file,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                if std::time::Instant::now() >= deadline {
                    return Err("等待 zju-connect 打开配置管道超时".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => return Err(format!("打开 aTrust 配置管道失败: {error}")),
        }
    };

    // 读端已连接，切回阻塞写保证完整写入配置内容。
    let fd = file.as_raw_fd();
    // SAFETY: `fd` 来自当前存活的 `file`，`F_GETFL` 仅读取文件状态标志且无额外指针参数。
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags >= 0 {
        // SAFETY: `fd` 有效且标志值来自 `F_GETFL`，清除 `O_NONBLOCK` 恢复阻塞写模式。
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
    }
    file.write_all(toml_config.as_bytes())
        .map_err(|error| format!("写入 aTrust 配置管道失败: {error}"))?;
    file.flush()
        .map_err(|error| format!("刷新 aTrust 配置管道失败: {error}"))
}

/** `handle_client_log` 的会话上下文，避免参数膨胀并保证日志处理与会话绑定。 */
#[cfg(target_os = "macos")]
struct AtrustLogContext {
    manager: Arc<Mutex<VpnManagerInner>>,
    lifecycle_lock: Arc<Mutex<()>>,
    app_handle: AppHandle,
    sudo_pass: String,
    session_id: u64,
}

/** 仅识别 zju-connect 真正会阻塞等待 stdin 的短信码或 TOTP 提示。 */
fn is_mfa_prompt(text: &str) -> bool {
    let lower_text = text.to_lowercase();
    [
        "please enter the sms verification code",
        "please enter your sms code",
        "please enter your totp code",
        "请输入短信验证码",
        "请输入二次验证码",
        "请输入 totp 验证码",
    ]
    .iter()
    .any(|prompt| lower_text.contains(prompt))
}

/// 统一处理 zju-connect 的 stdout/stderr，Go 标准日志默认写入 stderr。
#[cfg(target_os = "macos")]
async fn handle_client_log(text: String, ctx: &AtrustLogContext) {
    let manager = &ctx.manager;
    let app_handle = &ctx.app_handle;
    let session_id = ctx.session_id;
    let lower_text = text.to_lowercase();
    emit_vpn_log(app_handle, VpnType::Atrust, text.clone());

    if lower_text.contains("received client resource")
        || lower_text.contains("given auth data")
        || lower_text.contains("sid:")
        || lower_text.contains("signkey:")
    {
        return;
    }

    if lower_text.contains("dns server listen failed")
        && lower_text.contains("address already in use")
    {
        let mut inner = manager.lock().await;
        if inner.atrust_session_id == session_id {
            inner.atrust_dns_bind_conflict = true;
        }
    }

    if lower_text.contains("captcha code received from browser") {
        let resumed_connecting = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_captcha_submitted = true;
                if inner.atrust_status == VpnStatus::Authenticating {
                    inner.atrust_status = VpnStatus::Connecting;
                    inner.atrust_status_message = None;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if resumed_connecting {
            let _ = app_handle.emit(
                "vpn-status-changed",
                VpnStatePayload {
                    vpn_type: VpnType::Atrust,
                    status: VpnStatus::Connecting,
                    message: "图形验证码已提交，正在建立安全通道...".to_string(),
                    virtual_ip: None,
                    uptime: 0,
                },
            );
        }
        return;
    }

    if let Some(server_message) = extract_atrust_server_error(&text) {
        let is_captcha_error = is_atrust_captcha_error(&server_message);
        let is_credential_error = is_atrust_credential_error(&server_message);
        let status = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id != session_id
                || matches!(
                    inner.atrust_status,
                    VpnStatus::Disconnected | VpnStatus::Disconnecting
                )
            {
                return;
            }
            let should_report =
                should_report_atrust_server_error(&server_message, inner.atrust_captcha_submitted);
            if !should_report {
                return;
            }
            inner.atrust_status_message = Some(server_message.clone());
            if is_captcha_error {
                inner.atrust_status = VpnStatus::Authenticating;
                inner.atrust_captcha_submitted = false;
            } else if is_credential_error {
                inner.atrust_status = VpnStatus::Error;
                inner.atrust_start_time = None;
                inner.atrust_captcha_submitted = false;
            }
            inner.atrust_status
        };

        emit_atrust_auth_feedback(app_handle, server_message.clone());
        if is_captcha_error || is_credential_error {
            let _ = app_handle.emit(
                "vpn-status-changed",
                VpnStatePayload {
                    vpn_type: VpnType::Atrust,
                    status,
                    message: server_message,
                    virtual_ip: None,
                    uptime: 0,
                },
            );
        }
        if is_credential_error {
            schedule_fatal_error_cleanup(
                manager.clone(),
                ctx.lifecycle_lock.clone(),
                app_handle.clone(),
                ctx.sudo_pass.clone(),
                session_id,
            );
        }
        return;
    }

    let received_ip = text
        .split_once("Received IP:")
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if let Some(ip) = received_ip {
        let should_emit = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id == session_id {
                if inner.atrust_status == VpnStatus::Authenticating {
                    inner.atrust_status = VpnStatus::Connecting;
                    inner.atrust_status_message = None;
                }
                inner.atrust_ip = Some(ip);
                true
            } else {
                false
            }
        };
        if should_emit {
            emit_connected_if_ready(manager, app_handle, session_id).await;
        }
    }

    if let Some((_, value)) = text.split_once("Interface Name:") {
        let interface_name = value
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        if !interface_name.is_empty() {
            let same_session = {
                let mut inner = manager.lock().await;
                if inner.atrust_session_id != session_id {
                    false
                } else {
                    if inner.atrust_status == VpnStatus::Authenticating {
                        inner.atrust_status = VpnStatus::Connecting;
                        inner.atrust_status_message = None;
                    }
                    inner.atrust_interface = Some(interface_name.clone());
                    let start_probe = atrust_readiness::should_start_route_probe(
                        inner.atrust_route_ready,
                        inner.atrust_route_probe_active,
                        true,
                        !inner.atrust_pending_routes.is_empty(),
                    );
                    if start_probe {
                        inner.atrust_route_probe_active = true;
                        let probe = spawn_route_probe(
                            manager.clone(),
                            app_handle.clone(),
                            session_id,
                            interface_name,
                        );
                        if let Some(previous_probe) = inner.atrust_route_probe.replace(probe) {
                            previous_probe.abort();
                        }
                    }
                    true
                }
            };
            if same_session {
                emit_connected_if_ready(manager, app_handle, session_id).await;
            }
        }
    }

    if let Some(route) = text
        .split_once("Add route to ")
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        let mut inner = manager.lock().await;
        if inner.atrust_session_id == session_id {
            atrust_readiness::push_pending_route(&mut inner.atrust_pending_routes, &route);
            let start_probe = atrust_readiness::should_start_route_probe(
                inner.atrust_route_ready,
                inner.atrust_route_probe_active,
                inner.atrust_interface.is_some(),
                !inner.atrust_pending_routes.is_empty(),
            );
            if start_probe {
                if let Some(interface_name) = inner.atrust_interface.clone() {
                    inner.atrust_route_probe_active = true;
                    let probe = spawn_route_probe(
                        manager.clone(),
                        app_handle.clone(),
                        session_id,
                        interface_name,
                    );
                    if let Some(previous_probe) = inner.atrust_route_probe.replace(probe) {
                        previous_probe.abort();
                    }
                }
            }
        }
    }

    if text.contains("Use DNS server ") || text.contains("No DNS server provided by server") {
        let should_emit = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_stack_ready = true;
                true
            } else {
                false
            }
        };
        if should_emit {
            emit_connected_if_ready(manager, app_handle, session_id).await;
        }
    }

    if text.contains("SOCKS5 server listening on") || text.contains("HTTP server listening on") {
        let emit_ip = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id == session_id
                && matches!(
                    inner.atrust_status,
                    VpnStatus::Connecting | VpnStatus::Authenticating
                )
            {
                if inner.atrust_status == VpnStatus::Authenticating {
                    inner.atrust_status = VpnStatus::Connecting;
                    inner.atrust_status_message = None;
                }
                Some(inner.atrust_ip.clone())
            } else {
                None
            }
        };
        if let Some(virtual_ip) = emit_ip {
            let _ = app_handle.emit(
                "vpn-status-changed",
                VpnStatePayload {
                    vpn_type: VpnType::Atrust,
                    status: VpnStatus::Connecting,
                    message: "长沙服务器认证成功，正在配置内网路由...".to_string(),
                    virtual_ip,
                    uptime: 0,
                },
            );
        }
    }

    if let Some(pos) = text.find("http://127.0.0.1:") {
        let url = text[pos..]
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        if !url.is_empty() {
            let updated = {
                let mut inner = manager.lock().await;
                if inner.atrust_session_id == session_id
                    && matches!(
                        inner.atrust_status,
                        VpnStatus::Connecting | VpnStatus::Authenticating
                    )
                {
                    inner.atrust_status = VpnStatus::Authenticating;
                    inner.atrust_captcha_submitted = false;
                    true
                } else {
                    false
                }
            };
            if updated {
                let _ = app_handle.emit(
                    "vpn-captcha-required",
                    VpnCaptchaPayload {
                        vpn_type: VpnType::Atrust,
                        url,
                    },
                );
            }
        }
        return;
    }

    if is_mfa_prompt(&text) {
        let updated = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id == session_id
                && matches!(
                    inner.atrust_status,
                    VpnStatus::Connecting | VpnStatus::Authenticating
                )
            {
                inner.atrust_status = VpnStatus::Authenticating;
                true
            } else {
                false
            }
        };
        if updated {
            let _ = app_handle.emit(
                "vpn-status-changed",
                VpnStatePayload {
                    vpn_type: VpnType::Atrust,
                    status: VpnStatus::Authenticating,
                    message: "等待二次验证...".to_string(),
                    virtual_ip: None,
                    uptime: 0,
                },
            );
            let _ = app_handle.emit(
                "vpn-auth-required",
                super::VpnAuthPayload {
                    vpn_type: VpnType::Atrust,
                    prompt: text,
                },
            );
        }
    } else if lower_text.contains("incorrect password")
        || lower_text.contains("vpn client setup error")
        || lower_text.contains("login error:")
        || lower_text.contains("tun stack setup error")
    {
        let message = {
            let mut inner = manager.lock().await;
            if inner.atrust_session_id != session_id
                || matches!(
                    inner.atrust_status,
                    VpnStatus::Disconnected | VpnStatus::Disconnecting
                )
            {
                return;
            }
            let message = inner
                .atrust_status_message
                .clone()
                .unwrap_or_else(|| "长沙服务器 VPN 初始化失败，请检查日志".to_string());
            inner.atrust_status = VpnStatus::Error;
            inner.atrust_status_message = Some(message.clone());
            inner.atrust_captcha_submitted = false;
            inner.atrust_start_time = None;
            message
        };
        let _ = app_handle.emit(
            "vpn-status-changed",
            VpnStatePayload {
                vpn_type: VpnType::Atrust,
                status: VpnStatus::Error,
                message,
                virtual_ip: None,
                uptime: 0,
            },
        );
        schedule_fatal_error_cleanup(
            manager.clone(),
            ctx.lifecycle_lock.clone(),
            app_handle.clone(),
            ctx.sudo_pass.clone(),
            session_id,
        );
    }
}

/** macOS 受保护系统父目录（`root:wheel 0755`，避免使用对 `admin` 组可写的 `/Library/Application Support`）。 */
const SYSTEM_DUMMY_BIN_PARENT_DIR: &str = "/private/var/db";
/** macOS root 拥有的应用专用受保护父目录。 */
const SYSTEM_DUMMY_BIN_BASE_DIR: &str = "/private/var/db/cn.yuyan.swiftvpn";
/** macOS root 拥有的 dummy opener 固定安装目录。 */
const SYSTEM_DUMMY_BIN_DIR: &str = "/private/var/db/cn.yuyan.swiftvpn/dummy-bin";
/** 静默屏蔽外部浏览器打开的固定脚本内容。 */
const DUMMY_OPENER_SCRIPT_CONTENT: &str = "#!/bin/sh\nexit 0\n";
/** 需要拦截的外部浏览器启动命令列表。 */
const DUMMY_OPENER_NAMES: &[&str] = &[
    "open",
    "xdg-open",
    "sensible-browser",
    "x-www-browser",
    "gnome-open",
    "kde-open",
];
/** root 引擎允许查找的标准只读系统 PATH（不包含任何用户可写目录）。 */
const ROOT_ENGINE_SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/**
 * 通过 `sudo -S /bin/sh -c` 安装 macOS dummy opener 的固定脚本（不拼接任何用户输入）。
 *
 * 安装前后均校验目标目录和脚本非符号链接，强制 `root:wheel`、目录 `0755`、脚本 `0555` 与固定脚本内容。
 */
const INSTALL_DUMMY_OPENERS_SCRIPT: &str = r#"set -eu
export PATH='/usr/bin:/bin:/usr/sbin:/sbin'
PARENT='/private/var/db'
BASE='/private/var/db/cn.yuyan.swiftvpn'
DIR='/private/var/db/cn.yuyan.swiftvpn/dummy-bin'
tmp=''
cleanup() {
  if [ -n "$tmp" ]; then
    /bin/rm -f "$tmp"
  fi
}
trap cleanup EXIT

if [ -L "$PARENT" ] || [ ! -d "$PARENT" ]; then
  echo "父目录不安全或不存在: $PARENT" >&2
  exit 1
fi
parent_owner=$(/usr/bin/stat -f '%u:%g' "$PARENT")
parent_mode=$(/usr/bin/stat -f '%Lp' "$PARENT")
if [ "$parent_owner" != '0:0' ]; then
  echo "父目录属主异常: $PARENT ($parent_owner)" >&2
  exit 1
fi
case "$parent_mode" in
  755|751|750|711|700) ;;
  *)
    echo "父目录权限不安全: $PARENT ($parent_mode)" >&2
    exit 1
    ;;
esac

for dir_path in "$BASE" "$DIR"; do
  if [ -L "$dir_path" ]; then
    echo "拒绝符号链接目录: $dir_path" >&2
    exit 1
  fi
  if [ -e "$dir_path" ] && [ ! -d "$dir_path" ]; then
    echo "拒绝非目录路径: $dir_path" >&2
    exit 1
  fi
done

if [ ! -d "$BASE" ]; then
  /bin/mkdir -m 0755 "$BASE"
fi
/usr/sbin/chown -h root:wheel "$BASE"
/bin/chmod 0755 "$BASE"

if [ ! -d "$DIR" ]; then
  /bin/mkdir -m 0755 "$DIR"
fi
/usr/sbin/chown -h root:wheel "$DIR"
/bin/chmod 0755 "$DIR"

for dir_path in "$BASE" "$DIR"; do
  if [ -L "$dir_path" ] || [ ! -d "$dir_path" ]; then
    echo "目录安装后校验失败: $dir_path" >&2
    exit 1
  fi
  dir_meta=$(/usr/bin/stat -f '%u:%g:%Lp' "$dir_path")
  if [ "$dir_meta" != '0:0:755' ]; then
    echo "目录属主或权限校验失败: $dir_path ($dir_meta)" >&2
    exit 1
  fi
done

for name in open xdg-open sensible-browser x-www-browser gnome-open kde-open; do
  target="$DIR/$name"
  if [ -L "$target" ]; then
    echo "拒绝符号链接脚本: $target" >&2
    exit 1
  fi
  if [ -e "$target" ] && [ ! -f "$target" ]; then
    echo "拒绝非普通文件脚本: $target" >&2
    exit 1
  fi
  tmp=$(/usr/bin/mktemp "$DIR/.${name}.tmp.XXXXXX")
  printf '#!/bin/sh\nexit 0\n' > "$tmp"
  /usr/sbin/chown -h root:wheel "$tmp"
  /bin/chmod 0555 "$tmp"
  /bin/mv -f "$tmp" "$target"
  tmp=''
  if [ -L "$target" ] || [ ! -f "$target" ]; then
    echo "脚本安装后类型校验失败: $target" >&2
    exit 1
  fi
  file_meta=$(/usr/bin/stat -f '%u:%g:%Lp:%l' "$target")
  if [ "$file_meta" != '0:0:555:1' ]; then
    echo "脚本属主、权限或链接数校验失败: $target ($file_meta)" >&2
    exit 1
  fi
done
"#;

/** 构建以 root 权限运行的 VPN 引擎使用的受限 PATH（前缀指向 root 拥有的 dummy-bin）。 */
fn build_root_engine_path() -> String {
    format!("{SYSTEM_DUMMY_BIN_DIR}:{ROOT_ENGINE_SYSTEM_PATH}")
}

/** 安装前拒绝目标路径及父链上的任何符号链接，防止提权安装跟随链接。 */
#[cfg(target_os = "macos")]
fn reject_dummy_opener_symlinks() -> Result<(), String> {
    let dir_paths = [
        std::path::Path::new(SYSTEM_DUMMY_BIN_PARENT_DIR),
        std::path::Path::new(SYSTEM_DUMMY_BIN_BASE_DIR),
        std::path::Path::new(SYSTEM_DUMMY_BIN_DIR),
    ];
    for path in dir_paths {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!("安全校验失败：检测到符号链接目录 {}", path.display()));
                }
                if !metadata.is_dir() {
                    return Err(format!("安全校验失败：目标路径不是目录 {}", path.display()));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "检查 dummy opener 目录 {} 失败: {error}",
                    path.display()
                ));
            }
        }
    }

    let dummy_dir = std::path::Path::new(SYSTEM_DUMMY_BIN_DIR);
    for opener in DUMMY_OPENER_NAMES {
        let file_path = dummy_dir.join(opener);
        match std::fs::symlink_metadata(&file_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!(
                        "安全校验失败：检测到符号链接脚本 {}",
                        file_path.display()
                    ));
                }
                if !metadata.is_file() {
                    return Err(format!(
                        "安全校验失败：目标路径不是普通文件 {}",
                        file_path.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "检查 dummy opener 脚本 {} 失败: {error}",
                    file_path.display()
                ));
            }
        }
    }
    Ok(())
}

/** 校验系统级 dummy opener 目录与脚本是否已满足 root:wheel、只读权限、无符号链接及固定内容要求。 */
#[cfg(target_os = "macos")]
fn verify_system_dummy_openers() -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let parent_path = std::path::Path::new(SYSTEM_DUMMY_BIN_PARENT_DIR);
    let parent_meta = std::fs::symlink_metadata(parent_path).map_err(|error| {
        format!(
            "校验 dummy opener 父目录 {} 失败: {error}",
            parent_path.display()
        )
    })?;
    let parent_mode = parent_meta.permissions().mode() & 0o777;
    if parent_meta.file_type().is_symlink()
        || !parent_meta.is_dir()
        || parent_meta.uid() != 0
        || parent_meta.gid() != 0
        || (parent_mode & 0o022) != 0
    {
        return Err(format!(
            "安全校验失败：{} 不是安全的 root:wheel 非组/全局可写目录",
            parent_path.display()
        ));
    }

    for dir_str in [SYSTEM_DUMMY_BIN_BASE_DIR, SYSTEM_DUMMY_BIN_DIR] {
        let dir_path = std::path::Path::new(dir_str);
        let meta = std::fs::symlink_metadata(dir_path)
            .map_err(|error| format!("校验 dummy opener 目录 {dir_str} 失败: {error}"))?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink()
            || !meta.is_dir()
            || meta.uid() != 0
            || meta.gid() != 0
            || mode != 0o755
        {
            return Err(format!(
                "安全校验失败：目录 {dir_str} 须为非符号链接且归属 root:wheel (0755)，当前为 {}:{} ({mode:04o})",
                meta.uid(),
                meta.gid()
            ));
        }
    }

    let dummy_dir = std::path::Path::new(SYSTEM_DUMMY_BIN_DIR);
    for opener in DUMMY_OPENER_NAMES {
        let file_path = dummy_dir.join(opener);
        let meta = std::fs::symlink_metadata(&file_path).map_err(|error| {
            format!(
                "校验 dummy opener 脚本 {} 失败: {error}",
                file_path.display()
            )
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != 0
            || meta.gid() != 0
            || mode != 0o555
        {
            return Err(format!(
                "安全校验失败：脚本 {} 须为独立普通文件且归属 root:wheel (0555)，当前为 {}:{} ({mode:04o}, nlink={})",
                file_path.display(),
                meta.uid(),
                meta.gid(),
                meta.nlink()
            ));
        }
        let content = std::fs::read(&file_path).map_err(|error| {
            format!(
                "读取 dummy opener 脚本 {} 失败: {error}",
                file_path.display()
            )
        })?;
        if content != DUMMY_OPENER_SCRIPT_CONTENT.as_bytes() {
            return Err(format!(
                "安全校验失败：脚本 {} 内容与预期不一致",
                file_path.display()
            ));
        }
    }

    Ok(())
}

/// 通过 `sudo -S` 在 root 拥有的受保护目录安装并校验虚拟浏览器启动脚本，禁止回退到用户可写目录。
#[cfg(target_os = "macos")]
async fn setup_dummy_openers(sudo_password: &str) -> Result<(), String> {
    reject_dummy_opener_symlinks()?;
    if verify_system_dummy_openers().is_ok() {
        return Ok(());
    }

    let mut child = tokio::process::Command::new("/usr/bin/sudo")
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg("/bin/sh")
        .arg("-c")
        .arg(INSTALL_DUMMY_OPENERS_SCRIPT)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("启动受保护 dummy opener 安装失败: {error}"))?;

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err("无法打开受保护 dummy opener 安装授权管道".to_string());
    };
    if let Err(error) = stdin
        .write_all(format!("{sudo_password}\n").as_bytes())
        .await
    {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            drop(stdin);
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(format!("向 sudo 提交受保护 dummy opener 安装授权失败: {error}"));
        }
    }
    drop(stdin);

    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("等待受保护 dummy opener 安装完成失败: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("退出码 {:?}", output.status.code())
        } else {
            stderr
        };
        return Err(format!(
            "安装受保护的 dummy opener ({SYSTEM_DUMMY_BIN_DIR}) 失败，已终止连接：{detail}"
        ));
    }

    verify_system_dummy_openers().map_err(|error| {
        format!("安装后校验受保护的 dummy opener ({SYSTEM_DUMMY_BIN_DIR}) 失败，已终止连接：{error}")
    })
}

#[tauri::command]
pub async fn connect_atrust(
    app_handle: AppHandle,
    state: tauri::State<'_, VpnManager>,
    password: String,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _config_guard = state.inner().config_operation_lock.lock().await;
        let atrust_config = load_vpn_config(app_handle.clone()).await?.atrust;
        validate_vpn_connection_config("aTrust", &atrust_config)?;
        let client_data_path = atrust_client_data_path(&app_handle)?;
        super::windows::connect_atrust(
            &app_handle,
            state.inner(),
            atrust_config,
            password,
            client_data_path,
        )
        .await
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前操作系统暂不支持 aTrust VPN 连接".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        // 串行化 aTrust 连接、断开与超时回收，彻底消除并发状态覆写与误杀新进程竞态。
        let _lifecycle_guard = state.inner().atrust_lifecycle_lock.lock().await;
        state.inner().ensure_connections_allowed()?;
        let config_guard = state.inner().config_operation_lock.lock().await;
        let zju_connect_bin = resolve_macos_sidecar("zju-connect")?;
        let atrust_config = load_vpn_config(app_handle.clone()).await?.atrust;
        validate_vpn_connection_config("aTrust", &atrust_config)?;
        let host = atrust_config.host;
        let port = atrust_config.port;
        let username = atrust_config.username;
        let (
            sudo_pass,
            session_id,
            old_child,
            old_watcher,
            old_readiness_watcher,
            old_route_probe,
            old_fifo_path,
            old_stdin,
        ) = {
            let mut inner = state.inner.lock().await;
            if matches!(
                inner.atrust_status,
                VpnStatus::Connecting
                    | VpnStatus::Authenticating
                    | VpnStatus::Connected
                    | VpnStatus::Disconnecting
            ) {
                return Err("aTrust VPN 已经连接、正在连接或正在断开中".to_string());
            }

            let sudo_pass = inner
                .sudo_password
                .clone()
                .ok_or("请先配置并验证系统 Sudo 提权密码")?;

            inner.atrust_session_id = inner.atrust_session_id.wrapping_add(1);
            let session_id = inner.atrust_session_id;
            inner.atrust_status = VpnStatus::Connecting;
            inner.atrust_status_message = None;
            inner.atrust_captcha_submitted = false;
            inner.atrust_start_time = Some(std::time::Instant::now());
            inner.atrust_ip = None;
            inner.atrust_interface = None;
            inner.atrust_route_ready = false;
            inner.atrust_stack_ready = false;
            inner.atrust_pending_routes.clear();
            inner.atrust_route_probe_active = false;
            inner.atrust_dns_bind_conflict = false;
            (
                sudo_pass,
                session_id,
                inner.atrust_child.take(),
                inner.atrust_watcher.take(),
                inner.atrust_readiness_watcher.take(),
                inner.atrust_route_probe.take(),
                inner.atrust_fifo_path.take(),
                inner.atrust_stdin.take(),
            )
        };
        drop(config_guard);
        drop(old_stdin);

        let had_stale_handles = old_child.is_some()
            || old_watcher.is_some()
            || old_readiness_watcher.is_some()
            || old_route_probe.is_some()
            || old_fifo_path.is_some();

        if let Some(watcher) = old_watcher {
            watcher.abort();
        }
        if let Some(readiness_watcher) = old_readiness_watcher {
            readiness_watcher.abort();
        }
        if let Some(route_probe) = old_route_probe {
            route_probe.abort();
        }
        let stale_cleanup_result = if let Some(mut old_child) = old_child {
            let result = macos_process::terminate_managed_sidecar(
                &sudo_pass,
                old_child.id(),
                "zju-connect",
                true,
            )
            .await;
            let _ = old_child.kill().await;
            result
        } else {
            terminate_stale_client(&sudo_pass).await
        };
        if let Some(old_fifo_path) = old_fifo_path {
            let _ = tokio::fs::remove_file(old_fifo_path).await;
        }
        if let Err(error) = stale_cleanup_result {
            emit_vpn_log(
                &app_handle,
                VpnType::Atrust,
                format!("连接前清理残留进程失败：{error}"),
            );
            mark_start_error(&state, session_id).await;
            return Err(format!("连接前清理残留 aTrust 进程失败：{error}"));
        }
        if had_stale_handles {
            emit_vpn_log(
                &app_handle,
                VpnType::Atrust,
                "检测到上一次 aTrust 会话的残留进程，已回收后重新连接",
            );
        }

        if let Err(error) = state.inner().ensure_connections_allowed() {
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let client_data_path = match atrust_client_data_path(&app_handle) {
            Ok(path) => path,
            Err(error) => {
                mark_start_error(&state, session_id).await;
                return Err(error);
            }
        };
        let repaired_legacy_owner =
            match repair_legacy_atrust_client_data_owner(&client_data_path, &sudo_pass).await {
                Ok(repaired) => repaired,
                Err(error) => {
                    mark_start_error(&state, session_id).await;
                    return Err(error);
                }
            };
        let prepared_client_data = match prepare_atrust_client_data(&client_data_path) {
            Ok(prepared) => prepared,
            Err(error) => {
                mark_start_error(&state, session_id).await;
                return Err(error);
            }
        };
        if repaired_legacy_owner {
            emit_vpn_log(
                &app_handle,
                VpnType::Atrust,
                "已迁移旧版 aTrust 登录状态文件并收紧访问权限",
            );
        }
        emit_vpn_log(
            &app_handle,
            VpnType::Atrust,
            atrust_client_data_log(&prepared_client_data),
        );

        // 在 root 拥有的受保护目录安装并校验 dummy opener，失败直接中止连接，绝不回退用户可写目录。
        if let Err(error) = setup_dummy_openers(&sudo_pass).await {
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        // 2. 创建内存中的 FIFO 管道
        let rand_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pipe_path = format!("/tmp/atrust-config-{rand_id}");

        let status = match tokio::process::Command::new("mkfifo")
            .arg(&pipe_path)
            .status()
            .await
        {
            Ok(status) => status,
            Err(error) => {
                mark_start_error(&state, session_id).await;
                return Err(format!("创建 FIFO 管道失败: {error}"));
            }
        };

        if !status.success() {
            mark_start_error(&state, session_id).await;
            return Err("创建 FIFO 管道退出异常".to_string());
        }
        {
            let mut inner = state.inner.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_fifo_path = Some(std::path::PathBuf::from(&pipe_path));
            }
        }

        // 设置管道权限
        let _ = tokio::process::Command::new("chmod")
            .arg("600")
            .arg(&pipe_path)
            .status()
            .await;

        // 3. 构建 TOML 配置文本
        // 只复用 zju-connect 的 client_data（Cookie + 设备 ID）。
        // 不配置 SID/resourceData，确保服务端资源和隧道信息每次都重新获取；
        // Cookie 过期时 zju-connect 会在同一次启动中自动回退到 auth/psw。
        let toml_config = format!(
            r#"protocol = "atrust"
server_address = "{}"
server_port = {}
username = "{}"
password = "{}"
disable_zju_config = true
socks_bind = ""
http_bind = ""
tcp_tunnel_mode = false
tun_mode = true
add_route = true
dns_hijack = false
fake_ip = false
debug_dump = {}
auth_type = "auth/psw"
login_domain = "local"
client_data_file = "{}"
"#,
            toml_escape(&host),
            port,
            toml_escape(&username),
            toml_escape(&password),
            cfg!(debug_assertions),
            toml_escape(&client_data_path.to_string_lossy())
        );

        // 4. 先启动客户端，再启动非阻塞轮询 FIFO 写入端，防止客户端启动失败时阻塞线程永久泄漏。
        // root 引擎 PATH 仅包含 root 拥有的 dummy-bin 与标准系统只读目录，不引入用户可写目录。
        let root_engine_path = build_root_engine_path();
        let path_env = format!("PATH={root_engine_path}");

        if let Err(error) = state.inner().ensure_connections_allowed() {
            let _ = tokio::fs::remove_file(&pipe_path).await;
            let mut inner = state.inner.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_fifo_path = None;
            }
            drop(inner);
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let mut command = tokio::process::Command::new("/usr/bin/sudo");
        command
            .arg("-S")
            .arg("-p")
            .arg("")
            .arg(path_env)
            .arg(&zju_connect_bin)
            .arg("-config")
            .arg(&pipe_path)
            .env("PATH", &root_engine_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        let child_result = command.spawn();

        let mut child = match child_result {
            Ok(child) => child,
            Err(error) => {
                let _ = tokio::fs::remove_file(&pipe_path).await;
                let mut inner = state.inner.lock().await;
                if inner.atrust_session_id == session_id {
                    inner.atrust_fifo_path = None;
                }
                drop(inner);
                mark_start_error(&state, session_id).await;
                return Err(format!("启动 zju-connect 失败: {error}"));
            }
        };

        if let Err(error) = state.inner().ensure_connections_allowed() {
            if let Some(process_id) = child.id() {
                let _ = terminate_managed_client(&sudo_pass, process_id).await;
            }
            let _ = child.kill().await;
            let _ = tokio::fs::remove_file(&pipe_path).await;
            let mut inner = state.inner.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_fifo_path = None;
            }
            drop(inner);
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let pipe_path_writer = pipe_path.clone();
        let fifo_cancel = Arc::new(AtomicBool::new(false));
        let fifo_cancel_writer = fifo_cancel.clone();
        let writer = tokio::task::spawn_blocking(move || -> Result<(), String> {
            write_atrust_fifo_nonblocking(
                &pipe_path_writer,
                &toml_config,
                &fifo_cancel_writer,
                std::time::Duration::from_secs(15),
            )
        });

        // 5. 往 stdin 喂入 sudo 密码，并保留同一 stdin 供后续 MFA 交互。
        let mut stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => {
                fifo_cancel.store(true, Ordering::Release);
                let _ = macos_process::terminate_managed_sidecar(
                    &sudo_pass,
                    child.id(),
                    "zju-connect",
                    true,
                )
                .await;
                let _ = child.kill().await;
                let _ = tokio::fs::remove_file(&pipe_path).await;
                let mut inner = state.inner.lock().await;
                if inner.atrust_session_id == session_id {
                    inner.atrust_fifo_path = None;
                }
                drop(inner);
                mark_start_error(&state, session_id).await;
                return Err("无法获取 zju-connect stdin".to_string());
            }
        };
        if let Err(error) = stdin.write_all(format!("{sudo_pass}\n").as_bytes()).await {
            fifo_cancel.store(true, Ordering::Release);
            let _ = macos_process::terminate_managed_sidecar(
                &sudo_pass,
                child.id(),
                "zju-connect",
                true,
            )
            .await;
            let _ = child.kill().await;
            let _ = tokio::fs::remove_file(&pipe_path).await;
            let mut inner = state.inner.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_fifo_path = None;
            }
            drop(inner);
            mark_start_error(&state, session_id).await;
            return Err(format!("向 sudo 写入提权凭据失败: {error}"));
        }

        let (stdout, stderr) = match (child.stdout.take(), child.stderr.take()) {
            (Some(stdout), Some(stderr)) => (stdout, stderr),
            _ => {
                fifo_cancel.store(true, Ordering::Release);
                let _ = macos_process::terminate_managed_sidecar(
                    &sudo_pass,
                    child.id(),
                    "zju-connect",
                    true,
                )
                .await;
                let _ = child.kill().await;
                let _ = tokio::fs::remove_file(&pipe_path).await;
                let mut inner = state.inner.lock().await;
                if inner.atrust_session_id == session_id {
                    inner.atrust_fifo_path = None;
                }
                drop(inner);
                mark_start_error(&state, session_id).await;
                return Err("无法读取 zju-connect 日志".to_string());
            }
        };

        let manager_clone = state.inner.clone();
        let lifecycle_lock_clone = state.inner().atrust_lifecycle_lock.clone();
        let app_handle_clone = app_handle.clone();
        let watcher_sudo_pass = sudo_pass.clone();
        let pipe_path_cleanup = pipe_path.clone();
        let pipe_manager = state.inner.clone();

        // FIFO 只能在 zju-connect 完成读取后删除，不能在 watcher 启动时抢先删除。
        tokio::spawn(async move {
            let _ = writer.await;
            let _ = tokio::fs::remove_file(&pipe_path_cleanup).await;
            let mut inner = pipe_manager.lock().await;
            if inner.atrust_fifo_path.as_deref() == Some(std::path::Path::new(&pipe_path_cleanup)) {
                inner.atrust_fifo_path = None;
            }
        });

        // 监控日志和进程状态的协程：双流独立消费，避免单流先 EOF 截断另一路的致命错误日志。
        let watcher = tokio::spawn(async move {
            let log_ctx = Arc::new(AtrustLogContext {
                manager: manager_clone.clone(),
                lifecycle_lock: lifecycle_lock_clone,
                app_handle: app_handle_clone.clone(),
                sudo_pass: watcher_sudo_pass,
                session_id,
            });
            let out_ctx = log_ctx.clone();
            let stdout_task = async move {
                let mut reader_out = BufReader::new(stdout).lines();
                while let Ok(Some(text)) = reader_out.next_line().await {
                    handle_client_log(text, &out_ctx).await;
                }
            };
            let err_ctx = log_ctx;
            let stderr_task = async move {
                let mut reader_err = BufReader::new(stderr).lines();
                while let Ok(Some(text)) = reader_err.next_line().await {
                    handle_client_log(text, &err_ctx).await;
                }
            };
            tokio::join!(stdout_task, stderr_task);

            // 进程退出处理
            let exit_info = {
                let mut inner_lock = manager_clone.lock().await;
                if inner_lock.atrust_session_id != session_id {
                    None
                } else {
                    let exit_status = if inner_lock.atrust_status == VpnStatus::Disconnecting {
                        VpnStatus::Disconnected
                    } else {
                        VpnStatus::Error
                    };
                    let exit_message = if exit_status == VpnStatus::Error {
                        inner_lock
                            .atrust_status_message
                            .clone()
                            .unwrap_or_else(|| "aTrust 进程意外退出，请检查日志".to_string())
                    } else {
                        inner_lock.atrust_status_message = None;
                        "已断开".to_string()
                    };
                    inner_lock.atrust_status = exit_status;
                    inner_lock.atrust_captcha_submitted = false;
                    inner_lock.atrust_ip = None;
                    inner_lock.atrust_start_time = None;
                    inner_lock.atrust_stdin = None;
                    inner_lock.atrust_child = None;
                    inner_lock.atrust_interface = None;
                    inner_lock.atrust_route_ready = false;
                    inner_lock.atrust_stack_ready = false;
                    inner_lock.atrust_pending_routes.clear();
                    inner_lock.atrust_route_probe_active = false;
                    inner_lock.atrust_dns_bind_conflict = false;
                    if let Some(readiness_watcher) = inner_lock.atrust_readiness_watcher.take() {
                        readiness_watcher.abort();
                    }
                    if let Some(route_probe) = inner_lock.atrust_route_probe.take() {
                        route_probe.abort();
                    }
                    Some((exit_status, exit_message))
                }
            };

            if let Some((exit_status, exit_message)) = exit_info {
                let _ = app_handle_clone.emit(
                    "vpn-status-changed",
                    VpnStatePayload {
                        vpn_type: VpnType::Atrust,
                        status: exit_status,
                        message: exit_message,
                        virtual_ip: None,
                        uptime: 0,
                    },
                );
            }
        });

        let readiness_manager = state.inner.clone();
        let readiness_lifecycle_lock = state.inner().atrust_lifecycle_lock.clone();
        let readiness_app = app_handle.clone();
        let readiness_sudo_pass = sudo_pass.clone();
        let readiness_watcher = tokio::spawn(async move {
            let poll_interval = std::time::Duration::from_millis(500);
            let mut connecting_elapsed = std::time::Duration::ZERO;
            let mut since_ip_elapsed: Option<std::time::Duration> = None;
            let mut last_tick = std::time::Instant::now();

            loop {
                tokio::time::sleep(poll_interval).await;
                let now = std::time::Instant::now();
                let delta = now.saturating_duration_since(last_tick);
                last_tick = now;

                let poll_state = {
                    let inner = readiness_manager.lock().await;
                    if inner.atrust_session_id != session_id
                        || matches!(
                            inner.atrust_status,
                            VpnStatus::Connected
                                | VpnStatus::Disconnected
                                | VpnStatus::Disconnecting
                                | VpnStatus::Error
                        )
                    {
                        return;
                    }
                    (inner.atrust_status, inner.atrust_ip.is_some())
                };

                let (status, has_ip) = poll_state;
                if status == VpnStatus::Authenticating {
                    continue;
                }

                connecting_elapsed += delta;
                if has_ip {
                    since_ip_elapsed = Some(
                        since_ip_elapsed
                            .unwrap_or(std::time::Duration::ZERO)
                            .saturating_add(delta),
                    );
                }

                if !atrust_readiness::readiness_timed_out(connecting_elapsed, since_ip_elapsed) {
                    continue;
                }

                // 持有生命周期锁后再执行超时回收，避免与用户重连/断开并发互杀。
                let _lifecycle_guard = readiness_lifecycle_lock.lock().await;
                let cleanup_context = {
                    let mut inner = readiness_manager.lock().await;
                    if inner.atrust_session_id != session_id
                        || inner.atrust_status != VpnStatus::Connecting
                    {
                        None
                    } else {
                        let latest_snapshot = atrust_readiness::ReadinessSnapshot {
                            has_ip: inner.atrust_ip.is_some(),
                            has_interface: inner.atrust_interface.is_some(),
                            route_ready: inner.atrust_route_ready,
                            stack_ready: inner.atrust_stack_ready,
                            dns_bind_conflict: inner.atrust_dns_bind_conflict,
                        };
                        let expected_interface = inner.atrust_interface.clone();
                        let first_pending_route = inner.atrust_pending_routes.first().cloned();
                        let user_message = atrust_readiness::timeout_user_message(latest_snapshot);
                        // 递增 session_id 并先切到 Disconnecting：阻止旧 watcher 抢先发 Disconnected，且避免清理期间被新连接抢占。
                        inner.atrust_session_id = inner.atrust_session_id.wrapping_add(1);
                        inner.atrust_status = VpnStatus::Disconnecting;
                        inner.atrust_stdin = None;
                        let self_handle = inner.atrust_readiness_watcher.take();
                        drop(self_handle);
                        Some((
                            latest_snapshot,
                            expected_interface,
                            first_pending_route,
                            user_message,
                            inner.atrust_child.take(),
                            inner.atrust_watcher.take(),
                            inner.atrust_route_probe.take(),
                            inner.atrust_fifo_path.take(),
                        ))
                    }
                };

                let Some((
                    latest_snapshot,
                    expected_interface,
                    first_pending_route,
                    user_message,
                    child,
                    watcher,
                    route_probe,
                    fifo_path,
                )) = cleanup_context
                else {
                    return;
                };

                if let Some(probe) = route_probe {
                    probe.abort();
                }

                let (route_stdout, route_stderr) = match first_pending_route.as_deref() {
                    Some(route) => match route_get_output(atrust_readiness::route_destination(route))
                        .await
                    {
                        Ok(output) => (Some(output), None),
                        Err(error) => (None, Some(error)),
                    },
                    None => (None, None),
                };
                let diagnostic = atrust_readiness::build_timeout_diagnostic(
                    latest_snapshot,
                    expected_interface.as_deref(),
                    first_pending_route.as_deref(),
                    route_stdout.as_deref(),
                    route_stderr.as_deref(),
                );
                emit_vpn_log(&readiness_app, VpnType::Atrust, diagnostic);

                let child_pid = child.as_ref().and_then(|child| child.id());
                if let Err(error) = macos_process::terminate_managed_sidecar(
                    &readiness_sudo_pass,
                    child_pid,
                    "zju-connect",
                    true,
                )
                .await
                {
                    emit_vpn_log(
                        &readiness_app,
                        VpnType::Atrust,
                        format!("aTrust 超时后清理残留进程失败：{error}"),
                    );
                }
                if let Some(mut child) = child {
                    let _ = child.kill().await;
                }
                if let Some(watcher) = watcher {
                    watcher.abort();
                }
                if let Some(fifo_path) = fifo_path {
                    let _ = tokio::fs::remove_file(fifo_path).await;
                }

                {
                    let mut inner = readiness_manager.lock().await;
                    inner.atrust_status = VpnStatus::Error;
                    inner.atrust_status_message = Some(user_message.clone());
                    inner.atrust_captcha_submitted = false;
                    inner.atrust_start_time = None;
                    inner.atrust_ip = None;
                    inner.atrust_interface = None;
                    inner.atrust_route_ready = false;
                    inner.atrust_stack_ready = false;
                    inner.atrust_pending_routes.clear();
                    inner.atrust_route_probe_active = false;
                    inner.atrust_dns_bind_conflict = false;
                }
                let _ = readiness_app.emit(
                    "vpn-status-changed",
                    VpnStatePayload {
                        vpn_type: VpnType::Atrust,
                        status: VpnStatus::Error,
                        message: user_message,
                        virtual_ip: None,
                        uptime: 0,
                    },
                );
                return;
            }
        });

        let mut stdin = Some(stdin);
        let mut child = Some(child);
        let mut watcher = Some(watcher);
        let mut readiness_watcher = Some(readiness_watcher);
        let abort_reason = {
            let mut inner = state.inner.lock().await;
            if state.inner().is_shutting_down() {
                Some("应用正在安全退出，已回收 aTrust 连接进程")
            } else if inner.atrust_session_id != session_id {
                Some("当前 aTrust 连接已被新的断开或重连操作取代，已回收旧连接进程")
            } else {
                inner.atrust_stdin = stdin.take();
                inner.atrust_child = child.take();
                inner.atrust_watcher = watcher.take();
                inner.atrust_readiness_watcher = readiness_watcher.take();
                None
            }
        };

        if let Some(reason) = abort_reason {
            fifo_cancel.store(true, Ordering::Release);
            if let Some(watcher) = watcher {
                watcher.abort();
            }
            if let Some(readiness_watcher) = readiness_watcher {
                readiness_watcher.abort();
            }
            if let Some(mut child) = child {
                if let Some(process_id) = child.id() {
                    let _ = terminate_managed_client(&sudo_pass, process_id).await;
                }
                let _ = child.kill().await;
            }
            let _ = tokio::fs::remove_file(&pipe_path).await;
            let mut inner = state.inner.lock().await;
            if inner.atrust_session_id == session_id {
                inner.atrust_fifo_path = None;
                inner.atrust_status = VpnStatus::Disconnected;
                inner.atrust_status_message = None;
                inner.atrust_captcha_submitted = false;
                inner.atrust_start_time = None;
                inner.atrust_ip = None;
                inner.atrust_interface = None;
                inner.atrust_route_ready = false;
                inner.atrust_stack_ready = false;
                inner.atrust_pending_routes.clear();
                inner.atrust_route_probe_active = false;
                inner.atrust_dns_bind_conflict = false;
                if let Some(route_probe) = inner.atrust_route_probe.take() {
                    route_probe.abort();
                }
            }
            return Err(reason.to_string());
        }

        Ok(())
    }
}

/** 断开 aTrust，并回收守护任务和 FIFO 临时资源。 */
pub async fn disconnect_atrust_managed(
    app_handle: &AppHandle,
    manager: &VpnManager,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        super::windows::disconnect(app_handle, manager, VpnType::Atrust).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (app_handle, manager);
        Err("当前操作系统暂不支持 aTrust VPN 断开".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let _lifecycle_guard = manager.atrust_lifecycle_lock.lock().await;
        let (child, watcher, readiness_watcher, route_probe, fifo_path, sudo_pass) = {
            let mut inner = manager.inner.lock().await;
            let sudo_pass = inner
                .sudo_password
                .clone()
                .ok_or("断开 aTrust 前需要重新验证 macOS 提权密码")?;
            // 立即递增 session_id：防止旧 watcher 在进程 EOF 时抢先发送 Disconnected 解锁界面。
            inner.atrust_session_id = inner.atrust_session_id.wrapping_add(1);
            inner.atrust_status = VpnStatus::Disconnecting;
            inner.atrust_stdin = None;
            (
                inner.atrust_child.take(),
                inner.atrust_watcher.take(),
                inner.atrust_readiness_watcher.take(),
                inner.atrust_route_probe.take(),
                inner.atrust_fifo_path.take(),
                sudo_pass,
            )
        };

        if let Some(readiness_watcher) = readiness_watcher {
            readiness_watcher.abort();
        }
        if let Some(route_probe) = route_probe {
            route_probe.abort();
        }

        // 不持有全局状态锁执行进程操作，保证状态查询和其他 VPN 仍可响应；
        // 无论是否持有 child 句柄，都同时清理进程树与同 App 残留引擎，避免 sudo use_pty 遗留孤儿。
        let child_pid = child.as_ref().and_then(|child| child.id());
        let cleanup_result =
            macos_process::terminate_managed_sidecar(&sudo_pass, child_pid, "zju-connect", true)
                .await;
        if let Some(mut child) = child {
            let _ = child.kill().await;
        }
        if let Some(watcher) = watcher {
            watcher.abort();
        }
        if let Some(fifo_path) = fifo_path {
            let _ = tokio::fs::remove_file(fifo_path).await;
        }

        match cleanup_result {
            Ok(()) => {
                {
                    let mut inner = manager.inner.lock().await;
                    inner.atrust_status = VpnStatus::Disconnected;
                    inner.atrust_status_message = None;
                    inner.atrust_captcha_submitted = false;
                    inner.atrust_ip = None;
                    inner.atrust_start_time = None;
                    inner.atrust_interface = None;
                    inner.atrust_route_ready = false;
                    inner.atrust_stack_ready = false;
                    inner.atrust_pending_routes.clear();
                    inner.atrust_route_probe_active = false;
                    inner.atrust_dns_bind_conflict = false;
                }

                let _ = app_handle.emit(
                    "vpn-status-changed",
                    VpnStatePayload {
                        vpn_type: VpnType::Atrust,
                        status: VpnStatus::Disconnected,
                        message: "已断开".to_string(),
                        virtual_ip: None,
                        uptime: 0,
                    },
                );

                Ok(())
            }
            Err(error) => {
                let message = format!("断开 aTrust 时未能完全清理后台进程：{error}");
                emit_vpn_log(app_handle, VpnType::Atrust, message.clone());
                {
                    let mut inner = manager.inner.lock().await;
                    inner.atrust_status = VpnStatus::Error;
                    inner.atrust_status_message = Some(message.clone());
                    inner.atrust_captcha_submitted = false;
                    inner.atrust_ip = None;
                    inner.atrust_start_time = None;
                    inner.atrust_interface = None;
                    inner.atrust_route_ready = false;
                    inner.atrust_stack_ready = false;
                    inner.atrust_pending_routes.clear();
                    inner.atrust_route_probe_active = false;
                    inner.atrust_dns_bind_conflict = false;
                }
                let _ = app_handle.emit(
                    "vpn-status-changed",
                    VpnStatePayload {
                        vpn_type: VpnType::Atrust,
                        status: VpnStatus::Error,
                        message: message.clone(),
                        virtual_ip: None,
                        uptime: 0,
                    },
                );
                Err(message)
            }
        }
    }
}

/** 提供给前端的 aTrust 断开命令。 */
#[tauri::command]
pub async fn disconnect_atrust(
    app_handle: AppHandle,
    state: tauri::State<'_, VpnManager>,
) -> Result<(), String> {
    disconnect_atrust_managed(&app_handle, state.inner()).await
}

#[cfg(test)]
mod tests {
    use super::{
        build_root_engine_path, is_mfa_prompt, toml_escape, DUMMY_OPENER_NAMES,
        DUMMY_OPENER_SCRIPT_CONTENT, INSTALL_DUMMY_OPENERS_SCRIPT, ROOT_ENGINE_SYSTEM_PATH,
        SYSTEM_DUMMY_BIN_BASE_DIR, SYSTEM_DUMMY_BIN_DIR, SYSTEM_DUMMY_BIN_PARENT_DIR,
    };
    #[cfg(target_os = "macos")]
    use super::{
        prepare_atrust_client_data, write_atrust_fifo_nonblocking, AtrustClientDataState,
        AtomicBool,
    };

    /// 验证密码中的 TOML 特殊字符不会逃逸出字符串值。
    #[test]
    fn escapes_toml_basic_string_content() {
        assert_eq!(toml_escape("a\\b\"c\nd\r"), "a\\\\b\\\"c\\nd\\r");
    }

    /** 确保资源 JSON 中的 OTP 字段不会被误判为二次认证提示。 */
    #[test]
    fn ignores_otp_fields_in_resource_diagnostics() {
        assert!(!is_mfa_prompt(
            r#"Received client resource: {"enableOtp":1,"mfa":true}"#
        ));
        assert!(is_mfa_prompt("Please enter the SMS verification code: "));
    }

    /** 验证 macOS dummy opener 固定路径、只读权限脚本内容与受限 root 引擎 PATH。 */
    #[test]
    fn defines_hardened_system_dummy_opener_constants_and_path() {
        assert_eq!(SYSTEM_DUMMY_BIN_PARENT_DIR, "/private/var/db");
        assert_eq!(SYSTEM_DUMMY_BIN_BASE_DIR, "/private/var/db/cn.yuyan.swiftvpn");
        assert_eq!(
            SYSTEM_DUMMY_BIN_DIR,
            "/private/var/db/cn.yuyan.swiftvpn/dummy-bin"
        );
        assert!(SYSTEM_DUMMY_BIN_DIR.starts_with("/private/var/db/"));
        assert!(!SYSTEM_DUMMY_BIN_DIR.contains(".."));
        assert_eq!(DUMMY_OPENER_SCRIPT_CONTENT, "#!/bin/sh\nexit 0\n");
        assert!(DUMMY_OPENER_NAMES.contains(&"open"));

        // 校验安装脚本使用固定路径、root:wheel、0755/0555、符号链接防护与固定脚本内容
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains(SYSTEM_DUMMY_BIN_BASE_DIR));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains(SYSTEM_DUMMY_BIN_DIR));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains("chown -h root:wheel"));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains("0755"));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains("0555"));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains("[ -L "));
        assert!(INSTALL_DUMMY_OPENERS_SCRIPT.contains("#!/bin/sh\\nexit 0\\n"));

        // 校验 root 引擎 PATH 仅以前置受保护目录和系统只读目录组成
        let engine_path = build_root_engine_path();
        assert_eq!(
            engine_path,
            format!("{SYSTEM_DUMMY_BIN_DIR}:{ROOT_ENGINE_SYSTEM_PATH}")
        );
        assert!(engine_path.starts_with("/private/var/db/cn.yuyan.swiftvpn/dummy-bin:"));
    }

    /** 验证客户端数据文件权限会收紧，损坏内容会在启动前重置。 */
    #[cfg(target_os = "macos")]
    #[test]
    fn protects_and_repairs_atrust_client_data_file() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let test_directory = std::env::temp_dir().join(format!(
            "yuyan-atrust-client-data-test-{}-{nonce}",
            std::process::id()
        ));
        let client_data_path = test_directory
            .join(".runtime")
            .join("atrust-client-data.json");

        let initial = prepare_atrust_client_data(&client_data_path).expect("应创建客户端数据");
        assert_eq!(initial.state, AtrustClientDataState::Empty);
        assert_eq!(
            std::fs::metadata(&client_data_path)
                .expect("应读取客户端数据权限")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(client_data_path.parent().expect("应有父目录"))
                .expect("应读取运行目录权限")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        std::fs::write(&client_data_path, b"not-json").expect("应写入损坏样本");
        let repaired = prepare_atrust_client_data(&client_data_path).expect("应修复客户端数据");
        assert!(repaired.reset_invalid);
        assert_eq!(
            std::fs::read(&client_data_path).expect("应读取修复结果"),
            b"{}"
        );

        std::fs::remove_dir_all(&test_directory).expect("应清理测试目录");
    }

    /** 验证非阻塞 FIFO 写入端在无读端取消时能快速退出，在读端打开后能完整传递配置内容。 */
    #[cfg(target_os = "macos")]
    #[test]
    fn writes_fifo_nonblocking_and_unblocks_on_cancel() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let fifo_path = std::env::temp_dir().join(format!(
            "yuyan-atrust-fifo-test-{}-{nonce}",
            std::process::id()
        ));
        let fifo_str = fifo_path.to_string_lossy().into_owned();
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_str)
            .status()
            .expect("应能创建测试 FIFO");
        assert!(mkfifo_status.success());

        // 1. 取消标志为 true 时无读端也立即返回，不阻塞线程
        let canceled = AtomicBool::new(true);
        let started = std::time::Instant::now();
        let cancel_result = write_atrust_fifo_nonblocking(
            &fifo_str,
            "secret = \"1\"",
            &canceled,
            std::time::Duration::from_secs(5),
        );
        assert!(cancel_result.is_err());
        assert!(started.elapsed() < std::time::Duration::from_millis(200));

        // 2. 存在读端时完整写入并刷新
        let active = AtomicBool::new(false);
        let reader_path = fifo_str.clone();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            std::fs::read_to_string(&reader_path).expect("读端应读取到完整 FIFO 内容")
        });
        write_atrust_fifo_nonblocking(
            &fifo_str,
            "protocol = \"atrust\"\n",
            &active,
            std::time::Duration::from_secs(2),
        )
        .expect("应成功写入 FIFO");
        assert_eq!(reader.join().expect("读端线程应正常结束"), "protocol = \"atrust\"\n");

        let _ = std::fs::remove_file(&fifo_path);
    }
}
