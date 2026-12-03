#[cfg(target_os = "macos")]
use super::macos_events::{spawn_network_event_watcher, SystemNetworkEvent};
#[cfg(target_os = "macos")]
use super::macos_process;
#[cfg(target_os = "macos")]
use super::network_guard::pin_mihomo_interface;
use super::network_guard::{
    extract_proxy_tun_interface, follow_mihomo_interface, restore_mihomo_interface,
};
#[cfg(target_os = "macos")]
use super::resolve_macos_sidecar;
use super::{
    emit_vpn_log, load_vpn_config, validate_vpn_connection_config, VpnManager, VpnManagerInner,
    VpnStatePayload, VpnStatus, VpnType,
};
use std::collections::HashSet;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};

#[cfg(target_os = "macos")]
const EXPECTED_MACOS_OPENFORTIVPN_VERSION: &str = "1.24.1";

/**
 * FortiGate 偶发在认证成功后立即重置首个会话（网关侧旧会话清理竞态），
 * 引擎会在隧道建立前退出。凭据已验证通过，自动重试不会触发账号锁定。
 */
const FORTINET_MAX_AUTO_RETRIES: u32 = 2;
/** 自动重试前等待网关清理上一个半开会话的时间。 */
const FORTINET_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/** 创建仅限当前用户读取的 Fortinet 临时配置文件。 */
fn write_secure_config(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options.open(path)?;
    std::io::Write::write_all(&mut file, content)
}

/** 校验安装包内实际运行的 macOS Fortinet 引擎，拒绝静默回退到旧 sidecar。 */
#[cfg(target_os = "macos")]
async fn verify_macos_openfortivpn_version(
    binary_path: &std::path::Path,
) -> Result<String, String> {
    let output = tokio::process::Command::new(binary_path)
        .arg("--version")
        .output()
        .await
        .map_err(|error| format!("无法读取内置 openfortivpn 版本: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "内置 openfortivpn 版本检查失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if version != EXPECTED_MACOS_OPENFORTIVPN_VERSION {
        return Err(format!(
            "内置 openfortivpn 版本不安全：期望 {}，实际 {}。请重新构建安装包",
            EXPECTED_MACOS_OPENFORTIVPN_VERSION,
            if version.is_empty() { "空" } else { &version }
        ));
    }

    Ok(version)
}

/** macOS 连接 VPN 前的主网络出口。 */
#[derive(Clone, PartialEq, Eq)]
struct PrimaryNetworkState {
    interface: String,
    service: String,
    router: String,
}

/** 公网网关路由的处理结果。 */
#[derive(Debug, PartialEq, Eq)]
enum GatewayRouteOutcome {
    /** 现有路由已经使用正确物理出口，无需由 App 管理。 */
    Unchanged,
    /** 目标是 Mihomo Fake-IP，必须保留 TUN 接管完成域名映射。 */
    ProxyManaged,
    /** App 新增了主机路由，断开时只删除该数值地址；若原路由经过第三方 TUN 代理一并记录。 */
    Added {
        target: String,
        bypassed_tun: Option<String>,
    },
}

/** 判断接口是否可作为公网物理出口，排除 PPP 与各类 TUN 虚拟接口。 */
fn is_physical_interface(interface_name: &str) -> bool {
    interface_name.starts_with("en") || interface_name.starts_with("bridge")
}

/** 将 Fortinet 启动阶段恢复为可重试的错误状态（仅作用于所属会话）。 */
async fn mark_start_error(manager: &VpnManager, session_id: u64) {
    let mut inner = manager.inner.lock().await;
    if inner.fortinet_session_id != session_id {
        return;
    }
    inner.fortinet_status = VpnStatus::Error;
    inner.fortinet_start_time = None;
    inner.fortinet_ip = None;
    inner.fortinet_gateway_host = None;
}

/** 在修改 Mihomo 出口前验证 Fortinet 网关可建立 TCP，避免无效配置拖垮公网。 */
async fn verify_gateway_reachable(host: &str, port: u16) -> Result<(), String> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(())
        }
        Ok(Err(error)) => Err(format!("北京 VPN 网关连接预检失败: {error}")),
        Err(_) => Err("北京 VPN 网关连接预检超时，请检查当前公网、代理或服务器配置".to_string()),
    }
}

/** 读取 macOS 当前主网络接口与默认网关。 */
async fn get_primary_network_state() -> Result<PrimaryNetworkState, String> {
    let mut child = tokio::process::Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("无法启动 scutil: {error}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(b"show State:/Network/Global/IPv4\nquit\n")
            .await
            .map_err(|error| format!("无法查询系统主网络: {error}"))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("查询系统主网络失败: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut interface = None;
    let mut service = None;
    let mut router = None;

    for line in text.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("PrimaryInterface :") {
            interface = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("PrimaryService :") {
            service = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Router :") {
            router = Some(value.trim().to_string());
        }
    }

    match (interface, service, router) {
        (Some(interface), Some(service), Some(router))
            if !interface.is_empty() && !service.is_empty() && !router.is_empty() =>
        {
            Ok(PrimaryNetworkState {
                interface,
                service,
                router,
            })
        }
        _ => Err("无法取得连接前的系统主网关状态，已停止连接".to_string()),
    }
}

/** 通过 sudo 执行单个系统命令并完整收集退出结果。 */
async fn run_sudo_command(
    sudo_password: &str,
    program: &str,
    args: &[&str],
) -> Result<Output, String> {
    let mut child = tokio::process::Command::new("sudo")
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("无法执行 {program}: {error}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{sudo_password}\n").as_bytes())
            .await
            .map_err(|error| format!("无法向 sudo 写入凭据: {error}"))?;
    }

    child
        .wait_with_output()
        .await
        .map_err(|error| format!("等待 {program} 执行失败: {error}"))
}

/** 优先沿进程树优雅终止并兜底强杀本次受管 sidecar（兼容 macOS `sudo use_pty` 独立会话）。 */
async fn terminate_managed_process_group(sudo_password: &str, process_id: u32) {
    #[cfg(target_os = "macos")]
    {
        let _ = macos_process::terminate_managed_sidecar(
            sudo_password,
            Some(process_id),
            "openfortivpn",
            false,
        )
        .await;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let process_group = format!("-{process_id}");
        let _ = run_sudo_command(sudo_password, "kill", &["-TERM", &process_group]).await;
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let _ = run_sudo_command(sudo_password, "kill", &["-KILL", &process_group]).await;
    }
}

/** 仅向本次受管进程树内的当前 App `openfortivpn` 发送 `SIGUSR1`，触发毫秒级快速重连。 */
#[cfg(target_os = "macos")]
async fn request_fast_reconnect(sudo_password: &str, process_id: Option<u32>) {
    let _ =
        macos_process::signal_app_sidecar(sudo_password, process_id, "openfortivpn", "-USR1").await;
}

/** 使用 sudo 执行需要额外标准输入的系统命令。 */
async fn run_sudo_command_with_input(
    sudo_password: &str,
    program: &str,
    args: &[&str],
    input: &str,
) -> Result<Output, String> {
    let mut child = tokio::process::Command::new("sudo")
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("无法执行 {program}: {error}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{sudo_password}\n{input}").as_bytes())
            .await
            .map_err(|error| format!("无法向 {program} 写入输入: {error}"))?;
    }

    child
        .wait_with_output()
        .await
        .map_err(|error| format!("等待 {program} 执行失败: {error}"))
}

/** 返回当前存在的 PPP 接口集合，避免把其它 VPN 的接口误判为本次连接。 */
async fn list_ppp_interfaces() -> HashSet<String> {
    tokio::process::Command::new("ifconfig")
        .arg("-l")
        .output()
        .await
        .ok()
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .filter(|name| name.starts_with("ppp"))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/** 判断指定网络接口当前是否存在。 */
async fn interface_exists(interface_name: &str) -> bool {
    tokio::process::Command::new("ifconfig")
        .arg(interface_name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

/** 读取 PPP 接口分配的 IPv4 地址。 */
async fn interface_ipv4(interface_name: &str) -> Option<String> {
    let output = tokio::process::Command::new("ifconfig")
        .arg(interface_name)
        .output()
        .await
        .ok()?;

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("inet ")
                .and_then(|value| value.split_whitespace().next())
                .map(str::to_string)
        })
}

/** 查找 configd 为指定 PPP 接口创建的临时网络服务 ID。 */
async fn find_ppp_network_service(interface_name: &str) -> Option<String> {
    let mut child = tokio::process::Command::new("scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(b"list State:/Network/Service/.*/IPv4\nquit\n")
            .await
            .ok()?;
    }
    let output = child.wait_with_output().await.ok()?;
    let services = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let marker = "State:/Network/Service/";
            let start = line.find(marker)? + marker.len();
            let remainder = &line[start..];
            let end = remainder.find("/IPv4")?;
            Some(remainder[..end].to_string())
        })
        .collect::<HashSet<_>>();

    for service in services {
        let mut query = tokio::process::Command::new("scutil")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = query.stdin.take() {
            stdin
                .write_all(format!("show State:/Network/Service/{service}/IPv4\nquit\n").as_bytes())
                .await
                .ok()?;
        }
        let state = query.wait_with_output().await.ok()?;
        if String::from_utf8_lossy(&state.stdout)
            .lines()
            .any(|line| line.trim() == format!("InterfaceName : {interface_name}"))
        {
            return Some(service);
        }
    }

    None
}

/** 判断系统当前选中的默认路由是否指向指定接口。 */
async fn default_route_uses_interface(interface_name: &str) -> bool {
    tokio::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .await
        .map(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line.trim() == format!("interface: {interface_name}"))
        })
        .unwrap_or(false)
}

/**
 * 摘除 configd 注册的 PPP 主网络状态，只保留 PPP 接口供内网路由使用。
 */
async fn detach_ppp_network_service(
    sudo_password: &str,
    service: &str,
    primary_network: &PrimaryNetworkState,
) -> Result<(), String> {
    let script = format!(
        "remove State:/Network/Service/{service}/DNS\n\
         remove State:/Network/Service/{service}/IPv4\n\
         d.init\n\
         d.add PrimaryInterface {}\n\
         d.add PrimaryService {}\n\
         d.add Router {}\n\
         set State:/Network/Global/IPv4\n\
         quit\n",
        primary_network.interface, primary_network.service, primary_network.router
    );
    let output = run_sudo_command_with_input(sudo_password, "scutil", &[], &script).await?;
    if !output.status.success() {
        return Err(format!(
            "摘除 PPP 临时网络服务失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/** 删除 PPP 默认路由并恢复连接前主网络，避免公网和 DNS 被企业隧道接管。 */
async fn repair_primary_network(
    sudo_password: &str,
    interface_name: &str,
    primary_network: &PrimaryNetworkState,
) -> Result<(), String> {
    if default_route_uses_interface(interface_name).await {
        let output = run_sudo_command(
            sudo_password,
            "route",
            &[
                "-n",
                "delete",
                "-net",
                "default",
                "-interface",
                interface_name,
            ],
        )
        .await?;
        if !output.status.success() {
            return Err(format!(
                "删除 {interface_name} 默认路由失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }

    if let Some(service) = find_ppp_network_service(interface_name).await {
        detach_ppp_network_service(sudo_password, &service, primary_network).await?;
        let _ = run_sudo_command(sudo_password, "dscacheutil", &["-flushcache"]).await;
        let _ = run_sudo_command(sudo_password, "killall", &["-HUP", "mDNSResponder"]).await;
    }

    Ok(())
}

/** 将 CIDR 转为 route 查询所需的目标地址。 */
fn route_destination(route: &str) -> &str {
    route.split('/').next().unwrap_or(route)
}

/** 验证目标网段是否确实由指定接口承载。 */
async fn route_uses_interface(route: &str, interface_name: &str) -> bool {
    tokio::process::Command::new("route")
        .args(["-n", "get", route_destination(route)])
        .output()
        .await
        .map(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line.trim() == format!("interface: {interface_name}"))
        })
        .unwrap_or(false)
}

/** 为北京内网安装并验证 Fortinet 分流路由。 */
async fn install_split_routes(
    sudo_password: &str,
    routes: &[String],
    interface_name: &str,
) -> Result<(), String> {
    if routes.is_empty() {
        return Err("北京服务器 VPN 未配置任何内网路由".to_string());
    }

    for route in routes {
        if route_destination(route)
            .parse::<std::net::Ipv4Addr>()
            .is_err()
        {
            return Err(format!("无效的北京内网路由: {route}"));
        }

        let _ = run_sudo_command(sudo_password, "route", &["-n", "delete", "-net", route]).await;
        let output = run_sudo_command(
            sudo_password,
            "route",
            &["-n", "add", "-net", route, "-interface", interface_name],
        )
        .await?;

        if !output.status.success() {
            return Err(format!(
                "安装北京内网路由 {route} 失败: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if !route_uses_interface(route, interface_name).await {
            return Err(format!("北京内网路由 {route} 未指向 {interface_name}"));
        }
    }

    Ok(())
}

/** 确保公网 VPN 网关始终从连接前的物理网络出口访问，避免被其它 TUN 捕获。 */
async fn ensure_gateway_route(
    sudo_password: &str,
    host: &str,
    primary_network: &PrimaryNetworkState,
) -> Result<GatewayRouteOutcome, String> {
    let current = tokio::process::Command::new("route")
        .args(["-n", "get", host])
        .output()
        .await
        .map_err(|error| format!("查询北京 VPN 网关路由失败: {error}"))?;
    if !current.status.success() {
        return Err(format!(
            "无法解析北京 VPN 网关或查询其路由: {}",
            String::from_utf8_lossy(&current.stderr).trim()
        ));
    }
    let current_text = String::from_utf8_lossy(&current.stdout);
    let destination = routed_ipv4_destination(&current_text)
        .or_else(|| host.parse::<std::net::Ipv4Addr>().ok())
        .ok_or("北京 VPN 网关没有可用的 IPv4 路由")?;

    if is_mihomo_fake_ip(destination) {
        let destination = destination.to_string();
        if route_matches_primary_network(&current_text, primary_network)
            && is_host_route_for(&current_text, &destination)
        {
            let removed = run_sudo_command(
                sudo_password,
                "route",
                &["-n", "delete", "-host", &destination],
            )
            .await?;
            if !removed.status.success() {
                return Err(format!(
                    "清理遗留 Fake-IP 主机路由失败: {}",
                    String::from_utf8_lossy(&removed.stderr).trim()
                ));
            }
        }
        return Ok(GatewayRouteOutcome::ProxyManaged);
    }

    if route_matches_primary_network(&current_text, primary_network) {
        return Ok(GatewayRouteOutcome::Unchanged);
    }

    let destination = destination.to_string();
    let bypassed_tun = extract_proxy_tun_interface(&current_text);

    // 只替换已存在的同地址主机路由；命中的是网段路由（如 Mihomo TUN 分片）时不得删除。
    if is_host_route_for(&current_text, &destination) {
        let _ = run_sudo_command(
            sudo_password,
            "route",
            &["-n", "delete", "-host", &destination],
        )
        .await;
    }

    let output = run_sudo_command(
        sudo_password,
        "route",
        &["-n", "add", "-host", &destination, &primary_network.router],
    )
    .await?;
    if !output.status.success() {
        return Err(format!(
            "固定北京 VPN 网关出口失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let verified = tokio::process::Command::new("route")
        .args(["-n", "get", &destination])
        .output()
        .await
        .map_err(|error| format!("复核北京 VPN 网关路由失败: {error}"))?;
    if !verified.status.success()
        || !route_matches_primary_network(
            &String::from_utf8_lossy(&verified.stdout),
            primary_network,
        )
    {
        return Err("北京 VPN 网关主机路由未指向当前物理出口".to_string());
    }

    Ok(GatewayRouteOutcome::Added {
        target: destination,
        bypassed_tun,
    })
}

/**
 * 从 `route -n get` 输出提取被查询主机的数值 IPv4（`route to:` 行）。
 *
 * 不能读取 `destination:` 行：它是命中路由表项的网络地址（例如 Mihomo TUN 分片路由的
 * `128.0.0.0`），把它当作主机地址删除会移除整条分片路由。
 */
fn routed_ipv4_destination(route_information: &str) -> Option<std::net::Ipv4Addr> {
    route_information.lines().find_map(|line| {
        line.trim()
            .strip_prefix("route to:")
            .and_then(|value| value.trim().parse().ok())
    })
}

/**
 * 判断 `route -n get` 命中的是否正是该地址自身的主机路由。
 *
 * `route delete -host` 只按地址匹配，地址与某条网段路由的网络地址相同时会误删网段路由，
 * 因此删除前必须确认命中项带 `HOST` 标志且目标就是该地址。
 */
fn is_host_route_for(route_information: &str, destination: &str) -> bool {
    let mut destination_matches = false;
    let mut has_host_flag = false;
    for line in route_information.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("destination:") {
            destination_matches = value.trim() == destination;
        } else if let Some(value) = line.strip_prefix("flags:") {
            has_host_flag = value
                .trim()
                .trim_start_matches('<')
                .trim_end_matches('>')
                .split(',')
                .any(|flag| flag == "HOST");
        }
    }
    destination_matches && has_host_flag
}

/** 判断地址是否位于 Mihomo/Clash 常用的 `198.18.0.0/15` Fake-IP 网段。 */
fn is_mihomo_fake_ip(address: std::net::Ipv4Addr) -> bool {
    let octets = address.octets();
    octets[0] == 198 && matches!(octets[1], 18 | 19)
}

/** 判断公网网关主机路由是否同时匹配当前物理接口与网关。 */
fn route_matches_primary_network(
    route_information: &str,
    primary_network: &PrimaryNetworkState,
) -> bool {
    let expected_interface = format!("interface: {}", primary_network.interface);
    let expected_gateway = format!("gateway: {}", primary_network.router);
    let mut interface_matches = false;
    let mut gateway_matches = false;
    for line in route_information.lines().map(str::trim) {
        interface_matches |= line == expected_interface;
        gateway_matches |= line == expected_gateway;
    }
    interface_matches && gateway_matches
}

/** 清理本次连接主动添加的公网网关主机路由；该地址已不是主机路由时不做任何删除。 */
async fn remove_gateway_route(sudo_password: &str, host: &str) {
    let current = tokio::process::Command::new("route")
        .args(["-n", "get", host])
        .output()
        .await;
    let is_own_host_route = current
        .map(|output| {
            output.status.success()
                && is_host_route_for(&String::from_utf8_lossy(&output.stdout), host)
        })
        .unwrap_or(false);
    if is_own_host_route {
        let _ = run_sudo_command(sudo_password, "route", &["-n", "delete", "-host", host]).await;
    }
}

/** 发送 Fortinet 状态事件。 */
fn emit_status(
    app_handle: &AppHandle,
    status: VpnStatus,
    message: impl Into<String>,
    virtual_ip: Option<String>,
) {
    let _ = app_handle.emit(
        "vpn-status-changed",
        VpnStatePayload {
            vpn_type: VpnType::Fortinet,
            status,
            message: message.into(),
            virtual_ip,
            uptime: 0,
        },
    );
}

/** 从引擎结构化日志解析出的 macOS 原生 utun 生命周期与致命错误事件。 */
#[derive(Debug, Clone, PartialEq, Eq)]
enum FortinetTunnelEvent {
    Up {
        interface: String,
        ip: String,
    },
    Down {
        interface: String,
        reason: String,
    },
    FatalError(String),
}

/** 从 `YUYAN_UTUN_UP iface=... ip=...` 行解析原生 utun 接口名和虚拟 IPv4。 */
fn parse_utun_up_event(text: &str) -> Option<(String, String)> {
    let (_, payload) = text.split_once("YUYAN_UTUN_UP ")?;
    let mut interface = None;
    let mut ip = None;
    for token in payload.split_whitespace() {
        if let Some(value) = token.strip_prefix("iface=") {
            interface = Some(value.to_string());
        } else if let Some(value) = token.strip_prefix("ip=") {
            ip = Some(value.to_string());
        }
    }
    match (interface, ip) {
        (Some(interface), Some(ip))
            if interface.starts_with("utun")
                && ip.parse::<std::net::Ipv4Addr>().is_ok()
                && ip != "0.0.0.0" =>
        {
            Some((interface, ip))
        }
        _ => None,
    }
}

/** 从 `YUYAN_UTUN_DOWN iface=... reason=...` 行解析隧道停止信号。 */
fn parse_utun_down_event(text: &str) -> Option<(String, String)> {
    let (_, payload) = text.split_once("YUYAN_UTUN_DOWN ")?;
    let mut interface = None;
    let mut reason = "unknown".to_string();
    for token in payload.split_whitespace() {
        if let Some(value) = token.strip_prefix("iface=") {
            interface = Some(value.to_string());
        } else if let Some(value) = token.strip_prefix("reason=") {
            reason = value.to_string();
        }
    }
    interface.map(|iface| (iface, reason))
}

/** 识别不可重试的引擎致命错误，避免进入无意义的 75 秒空转或重试循环。 */
fn detect_fatal_engine_error(text: &str) -> Option<&'static str> {
    if text.contains("An error was detected in processing the options given") {
        return Some("系统 pppd 参数解析冲突（请检查 /etc/ppp/options 或升级至原生 utun 引擎）");
    }
    if text.contains("Failed to create macOS utun interface") {
        return Some("无法创建 macOS 原生 utun 虚拟网卡，请确认管理员权限与系统网络状态");
    }
    if text.contains("Could not authenticate to gateway") {
        return Some("北京服务器 VPN 账号或密码认证失败，请核对凭据后重试");
    }
    if text.contains("Could not get VPN configuration") {
        return Some("无法获取 FortiGate VPN 配置，请检查日志中的 HTTP 状态码");
    }
    if text.contains("certificate digest is not in the local whitelist") {
        return Some("北京 VPN 网关证书摘要不在白名单中，请检查网络劫持或更新证书指纹");
    }
    None
}

/** 单次引擎运行期间从日志提取的连接进度信号，用于判断失败后能否安全自动重试。 */
#[derive(Default)]
struct FortinetAttemptSignals {
    authenticated: AtomicBool,
    tunnel_up: AtomicBool,
    fatal_error: AtomicBool,
    fatal_message: std::sync::Mutex<Option<String>>,
}

impl FortinetAttemptSignals {
    /** 识别认证成功、隧道建立与致命不可重试错误的关键日志行。 */
    fn record(&self, text: &str) {
        if text.contains("Authenticated.") || text.contains("Remote gateway has allocated a VPN") {
            self.authenticated.store(true, Ordering::Relaxed);
        }
        if text.contains("Tunnel is up and running") || text.contains("YUYAN_UTUN_UP ") {
            self.tunnel_up.store(true, Ordering::Relaxed);
        }
        if let Some(message) = detect_fatal_engine_error(text) {
            self.fatal_error.store(true, Ordering::Relaxed);
            if let Ok(mut guard) = self.fatal_message.lock() {
                if guard.is_none() {
                    *guard = Some(message.to_string());
                }
            }
        }
    }

    /** 读取本次运行捕获的首条致命错误说明。 */
    fn take_fatal_message(&self) -> Option<String> {
        self.fatal_message
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }
}

/** 读取并转发 openfortivpn 的单路日志，同时投递结构化隧道生命周期事件。 */
async fn forward_logs<R>(
    reader: R,
    app_handle: AppHandle,
    signals: Arc<FortinetAttemptSignals>,
    event_tx: mpsc::UnboundedSender<FortinetTunnelEvent>,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(text)) = lines.next_line().await {
        signals.record(&text);
        if let Some((interface, ip)) = parse_utun_up_event(&text) {
            let _ = event_tx.send(FortinetTunnelEvent::Up { interface, ip });
        } else if let Some((interface, reason)) = parse_utun_down_event(&text) {
            let _ = event_tx.send(FortinetTunnelEvent::Down { interface, reason });
        } else if let Some(fatal_message) = detect_fatal_engine_error(&text) {
            let _ = event_tx.send(FortinetTunnelEvent::FatalError(fatal_message.to_string()));
        }
        emit_vpn_log(&app_handle, VpnType::Fortinet, text);
    }
}

/** Fortinet 引擎单次拉起后的进程句柄、日志流与一次性配置路径。 */
struct FortinetEngineLaunch {
    child: tokio::process::Child,
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    config_path: std::path::PathBuf,
}

/** 写入一次性配置并拉起 openfortivpn；清理代理环境变量避免第三方代理劫持隧道握手。 */
async fn launch_fortinet_engine(
    openfortivpn_bin: &std::path::Path,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    sudo_password: &str,
) -> Result<FortinetEngineLaunch, String> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let config_path = std::env::temp_dir().join(format!("openfortivpn-{timestamp}.conf"));
    let config = format!(
        "host = {host}\nport = {port}\nusername = {username}\npassword = {password}\ntrusted-cert = 491a5bbe4cc44c3e42141d9babfbdd29eee75aaf36401221a1dac9305c846b56\ninsecure-ssl = 1\n"
    );
    if let Err(error) = write_secure_config(&config_path, config.as_bytes()) {
        return Err(format!("写入 Fortinet 临时配置失败: {error}"));
    }

    let mut command = tokio::process::Command::new("sudo");
    command
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg("/usr/bin/env")
        .arg("-u")
        .arg("http_proxy")
        .arg("-u")
        .arg("https_proxy")
        .arg("-u")
        .arg("all_proxy")
        .arg("-u")
        .arg("HTTP_PROXY")
        .arg("-u")
        .arg("HTTPS_PROXY")
        .arg("-u")
        .arg("ALL_PROXY")
        .arg(openfortivpn_bin)
        .arg("-c")
        .arg(&config_path)
        .arg("--no-routes")
        .arg("--no-dns")
        .arg("--pppd-no-peerdns")
        .arg("--persistent=3")
        .arg("--min-tls=1.0")
        .arg("--cipher-list=DHE-RSA-AES128-SHA:DHE-RSA-AES256-SHA:@SECLEVEL=0")
        .arg("-v")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("无法拉起内置 openfortivpn: {error}"));
        }
    };

    let stdin_result = match child.stdin.take() {
        Some(mut stdin) => {
            stdin
                .write_all(format!("{sudo_password}\n").as_bytes())
                .await
        }
        None => Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "无法打开 openfortivpn stdin",
        )),
    };
    if let Err(error) = stdin_result {
        if let Some(process_id) = child.id() {
            terminate_managed_process_group(sudo_password, process_id).await;
        }
        let _ = child.kill().await;
        let _ = std::fs::remove_file(&config_path);
        return Err(format!("向 sudo 写入凭据失败: {error}"));
    }

    let (stdout, stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(stdout), Some(stderr)) => (stdout, stderr),
        _ => {
            if let Some(process_id) = child.id() {
                terminate_managed_process_group(sudo_password, process_id).await;
            }
            let _ = child.kill().await;
            let _ = std::fs::remove_file(&config_path);
            return Err("无法读取内置 openfortivpn 日志".to_string());
        }
    };

    Ok(FortinetEngineLaunch {
        child,
        stdout,
        stderr,
        config_path,
    })
}

/** 引擎读取配置后延迟删除包含凭据的一次性文件，并同步清理 manager 记录。 */
fn schedule_config_removal(
    manager: Arc<Mutex<VpnManagerInner>>,
    config_path: std::path::PathBuf,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let _ = tokio::fs::remove_file(&config_path).await;
        let mut inner = manager.lock().await;
        if inner.fortinet_config_path.as_ref() == Some(&config_path) {
            inner.fortinet_config_path = None;
        }
    });
}

/** 等待本次 openfortivpn 创建或重建传统 PPP 接口并取得有效 IPv4（兼容回退路径）。 */
async fn wait_for_ppp_readiness(
    existing_ppp_interfaces: &HashSet<String>,
    manager: &Arc<Mutex<VpnManagerInner>>,
    session_id: u64,
) -> Option<(String, String)> {
    loop {
        let (same_session, status) = {
            let inner = manager.lock().await;
            (inner.fortinet_session_id == session_id, inner.fortinet_status)
        };
        if !same_session
            || matches!(
                status,
                VpnStatus::Disconnected | VpnStatus::Disconnecting | VpnStatus::Error
            )
        {
            return None;
        }

        let current = list_ppp_interfaces().await;
        for interface_name in current.difference(existing_ppp_interfaces) {
            if let Some(assigned_ip) = interface_ipv4(interface_name)
                .await
                .filter(|ip| ip != "0.0.0.0")
            {
                return Some((interface_name.clone(), assigned_ip));
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/** 隧道就绪等待结果：区分原生 utun/PPP 成功就绪、不可重试致命错误与外部中止。 */
#[cfg(target_os = "macos")]
enum TunnelReadiness {
    Ready { interface: String, ip: String },
    Fatal(String),
    Aborted,
}

/** Fortinet 分流网络守护任务的上下文参数，避免函数参数过多并绑定会话隔离。 */
#[cfg(target_os = "macos")]
struct FortinetSplitNetworkContext {
    sudo_password: String,
    existing_ppp_interfaces: HashSet<String>,
    custom_routes: Vec<String>,
    primary_network: PrimaryNetworkState,
    gateway_host: String,
    event_rx: mpsc::UnboundedReceiver<FortinetTunnelEvent>,
    manager: Arc<Mutex<VpnManagerInner>>,
    lifecycle_lock: Arc<Mutex<()>>,
    app_handle: AppHandle,
    session_id: u64,
}

/** 统一回收 Fortinet 异常退出路径的进程、网关主机路由与代理出口配置，并在生命周期锁内杜绝竞态。 */
#[cfg(target_os = "macos")]
async fn cleanup_fortinet_error_resources(
    ctx: &FortinetSplitNetworkContext,
    error: impl Into<String>,
    only_if_connecting: bool,
) {
    let error = error.into();
    let _lifecycle_guard = ctx.lifecycle_lock.lock().await;
    let cleanup_handles = {
        let mut inner = ctx.manager.lock().await;
        if inner.fortinet_session_id != ctx.session_id {
            return;
        }
        if only_if_connecting && inner.fortinet_status != VpnStatus::Connecting {
            return;
        }
        if matches!(
            inner.fortinet_status,
            VpnStatus::Disconnected | VpnStatus::Disconnecting
        ) {
            return;
        }
        // 先递增 session_id 并切入 Disconnecting，阻止 watcher 抢发事件与并发重连互杀。
        inner.fortinet_session_id = inner.fortinet_session_id.wrapping_add(1);
        inner.fortinet_status = VpnStatus::Disconnecting;
        let self_handle = inner.fortinet_network_watcher.take();
        drop(self_handle);
        (
            inner.fortinet_child.take(),
            inner.fortinet_watcher.take(),
            inner.fortinet_config_path.take(),
            inner.fortinet_gateway_host.take(),
            inner.fortinet_mihomo_state.take(),
        )
    };

    let (child, watcher, config_path, gateway_target, mihomo_state) = cleanup_handles;
    emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error.clone());

    let process_id = child.as_ref().and_then(|child| child.id());
    if let Err(cleanup_error) = macos_process::terminate_managed_sidecar(
        &ctx.sudo_password,
        process_id,
        "openfortivpn",
        true,
    )
    .await
    {
        emit_vpn_log(
            &ctx.app_handle,
            VpnType::Fortinet,
            format!("Fortinet 异常退出清理残留进程失败：{cleanup_error}"),
        );
    }
    if let Some(mut child) = child {
        let _ = child.kill().await;
    }
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    if let Some(config_path) = config_path {
        let _ = tokio::fs::remove_file(config_path).await;
    }
    if let Some(gateway_target) = gateway_target {
        remove_gateway_route(&ctx.sudo_password, &gateway_target).await;
    }
    restore_mihomo_interface(mihomo_state).await;

    {
        let mut inner = ctx.manager.lock().await;
        inner.fortinet_status = VpnStatus::Error;
        inner.fortinet_ip = None;
        inner.fortinet_start_time = None;
    }
    emit_status(&ctx.app_handle, VpnStatus::Error, error, None);
}

/** 优先消费原生 utun 结构化就绪/致命事件，同时保留传统 PPP 接口探测兜底。 */
#[cfg(target_os = "macos")]
async fn wait_for_tunnel_readiness(
    existing_ppp_interfaces: &HashSet<String>,
    event_rx: &mut mpsc::UnboundedReceiver<FortinetTunnelEvent>,
    manager: &Arc<Mutex<VpnManagerInner>>,
    session_id: u64,
) -> TunnelReadiness {
    let ppp_fut = wait_for_ppp_readiness(existing_ppp_interfaces, manager, session_id);
    tokio::pin!(ppp_fut);
    loop {
        tokio::select! {
            maybe_event = event_rx.recv() => {
                match maybe_event {
                    Some(FortinetTunnelEvent::Up { interface, ip }) => {
                        return TunnelReadiness::Ready { interface, ip };
                    }
                    Some(FortinetTunnelEvent::FatalError(message)) => {
                        return TunnelReadiness::Fatal(message);
                    }
                    Some(FortinetTunnelEvent::Down { .. }) => {
                        // 忽略重连前残留的旧下线事件，继续等待新隧道建立。
                    }
                    None => return TunnelReadiness::Aborted,
                }
            }
            ppp_ready = &mut ppp_fut => {
                return match ppp_ready {
                    Some((interface, ip)) => TunnelReadiness::Ready { interface, ip },
                    None => TunnelReadiness::Aborted,
                };
            }
        }
    }
}

/** 基于原生 utun 事件 + macOS PF_ROUTE / 休眠时钟事件维护分流路由与快速自愈。 */
#[cfg(target_os = "macos")]
async fn maintain_split_network(mut ctx: FortinetSplitNetworkContext) {
    let mut has_connected = false;
    let mut net_event_rx = spawn_network_event_watcher();
    let mut net_events_open = true;

    loop {
        let readiness = tokio::time::timeout(
            std::time::Duration::from_secs(75),
            wait_for_tunnel_readiness(
                &ctx.existing_ppp_interfaces,
                &mut ctx.event_rx,
                &ctx.manager,
                ctx.session_id,
            ),
        )
        .await;

        let (interface_name, assigned_ip) = match readiness {
            Ok(TunnelReadiness::Ready { interface, ip }) => (interface, ip),
            Ok(TunnelReadiness::Fatal(message)) => {
                cleanup_fortinet_error_resources(&ctx, message, false).await;
                return;
            }
            Ok(TunnelReadiness::Aborted) => return,
            Err(_) => {
                let error = if has_connected {
                    "北京服务器 VPN 隧道中断后在 75 秒内未恢复，已终止连接并恢复公网"
                } else {
                    "北京服务器 VPN 在 75 秒内未建立隧道，已终止连接并恢复公网"
                };
                cleanup_fortinet_error_resources(&ctx, error, true).await;
                return;
            }
        };

        let is_legacy_ppp = interface_name.starts_with("ppp");
        if is_legacy_ppp {
            if let Err(error) = repair_primary_network(
                &ctx.sudo_password,
                &interface_name,
                &ctx.primary_network,
            )
            .await
            {
                cleanup_fortinet_error_resources(&ctx, error, false).await;
                return;
            }
        }

        if let Err(error) =
            install_split_routes(&ctx.sudo_password, &ctx.custom_routes, &interface_name).await
        {
            cleanup_fortinet_error_resources(&ctx, error, false).await;
            return;
        }

        // 清空由自身注入路由产生的 PF_ROUTE 回声事件，避免立即重复巡检。
        while net_event_rx.try_recv().is_ok() {}

        {
            let mut inner = ctx.manager.lock().await;
            if inner.fortinet_session_id != ctx.session_id
                || matches!(
                    inner.fortinet_status,
                    VpnStatus::Disconnected | VpnStatus::Disconnecting | VpnStatus::Error
                )
            {
                return;
            }
            inner.fortinet_ip = Some(assigned_ip.clone());
            inner.fortinet_status = VpnStatus::Connected;
        }
        emit_vpn_log(
            &ctx.app_handle,
            VpnType::Fortinet,
            format!("北京服务器 VPN 隧道已就绪 ({interface_name}, {assigned_ip})"),
        );
        let connected_message = if has_connected {
            "北京服务器 VPN 已自动重连，内网路由已恢复"
        } else {
            "北京服务器 VPN 已连接，内网路由已就绪"
        };
        emit_status(
            &ctx.app_handle,
            VpnStatus::Connected,
            connected_message,
            Some(assigned_ip),
        );
        has_connected = true;

        let mut safety_interval = tokio::time::interval(std::time::Duration::from_secs(15));
        safety_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        safety_interval.tick().await;

        let tunnel_down_reason: Option<String> = loop {
            let (same_session, status) = {
                let inner = ctx.manager.lock().await;
                (
                    inner.fortinet_session_id == ctx.session_id,
                    inner.fortinet_status,
                )
            };
            if !same_session
                || matches!(
                    status,
                    VpnStatus::Disconnected | VpnStatus::Disconnecting | VpnStatus::Error
                )
            {
                return;
            }

            tokio::select! {
                maybe_event = ctx.event_rx.recv() => {
                    match maybe_event {
                        Some(FortinetTunnelEvent::Down { interface, reason }) => {
                            if interface == interface_name || interface.is_empty() {
                                break Some(reason);
                            }
                        }
                        Some(FortinetTunnelEvent::FatalError(message)) => {
                            cleanup_fortinet_error_resources(&ctx, message, false).await;
                            return;
                        }
                        Some(FortinetTunnelEvent::Up { .. }) => {}
                        None => return,
                    }
                }
                maybe_net_event = net_event_rx.recv(), if net_events_open => {
                    match maybe_net_event {
                        Some(SystemNetworkEvent::SystemWokeFromSleep { sleep_secs }) => {
                            emit_vpn_log(
                                &ctx.app_handle,
                                VpnType::Fortinet,
                                format!("检测到 macOS 休眠唤醒（休眠约 {sleep_secs} 秒），立即刷新公网出口并触发隧道快速重连"),
                            );
                            if let Ok(current_network) = get_primary_network_state().await {
                                if is_physical_interface(&current_network.interface)
                                    && current_network != ctx.primary_network
                                {
                                    ctx.primary_network = current_network;
                                    if let Err(error) = follow_mihomo_interface(&ctx.primary_network.interface).await {
                                        emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                                    }
                                }
                            }
                            match ensure_gateway_route(&ctx.sudo_password, &ctx.gateway_host, &ctx.primary_network).await {
                                Ok(GatewayRouteOutcome::Added { target, .. }) => {
                                    let mut inner = ctx.manager.lock().await;
                                    if inner.fortinet_session_id == ctx.session_id {
                                        inner.fortinet_gateway_host = Some(target);
                                    }
                                }
                                Ok(GatewayRouteOutcome::Unchanged | GatewayRouteOutcome::ProxyManaged) => {}
                                Err(error) => emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error),
                            }
                            let child_pid = {
                                let inner = ctx.manager.lock().await;
                                (inner.fortinet_session_id == ctx.session_id)
                                    .then(|| inner.fortinet_child.as_ref().and_then(|child| child.id()))
                                    .flatten()
                            };
                            request_fast_reconnect(&ctx.sudo_password, child_pid).await;
                            while net_event_rx.try_recv().is_ok() {}
                        }
                        Some(SystemNetworkEvent::RouteOrInterfaceChanged) => {
                            // 合并 300ms 内的突发内核路由/接口事件，并保留期间到达的休眠唤醒信号。
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                            let mut saw_wake = None;
                            while let Ok(queued) = net_event_rx.try_recv() {
                                if let SystemNetworkEvent::SystemWokeFromSleep { sleep_secs } = queued {
                                    saw_wake = Some(sleep_secs);
                                }
                            }

                            if !interface_exists(&interface_name).await {
                                break Some("interface_removed".to_string());
                            }

                            let mut network_switched = false;
                            if let Ok(current_network) = get_primary_network_state().await {
                                if is_physical_interface(&current_network.interface)
                                    && current_network != ctx.primary_network
                                {
                                    emit_vpn_log(
                                        &ctx.app_handle,
                                        VpnType::Fortinet,
                                        format!(
                                            "检测到公网出口切换：{} ({}) -> {} ({})",
                                            ctx.primary_network.interface,
                                            ctx.primary_network.router,
                                            current_network.interface,
                                            current_network.router
                                        ),
                                    );
                                    ctx.primary_network = current_network;
                                    network_switched = true;
                                    if let Err(error) = follow_mihomo_interface(&ctx.primary_network.interface).await {
                                        emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                                    }
                                }
                            }

                            let mut mutated_routes = false;
                            match ensure_gateway_route(&ctx.sudo_password, &ctx.gateway_host, &ctx.primary_network).await {
                                Ok(GatewayRouteOutcome::Added { target, .. }) => {
                                    mutated_routes = true;
                                    let mut inner = ctx.manager.lock().await;
                                    if inner.fortinet_session_id == ctx.session_id {
                                        inner.fortinet_gateway_host = Some(target);
                                    }
                                }
                                Ok(GatewayRouteOutcome::Unchanged | GatewayRouteOutcome::ProxyManaged) => {}
                                Err(error) => emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error),
                            }

                            if is_legacy_ppp {
                                if let Err(error) =
                                    repair_primary_network(&ctx.sudo_password, &interface_name, &ctx.primary_network).await
                                {
                                    emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                                }
                            }
                            for route in &ctx.custom_routes {
                                if !route_uses_interface(route, &interface_name).await {
                                    mutated_routes = true;
                                    if let Err(error) = install_split_routes(
                                        &ctx.sudo_password,
                                        std::slice::from_ref(route),
                                        &interface_name,
                                    )
                                    .await
                                    {
                                        emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                                    }
                                }
                            }

                            if network_switched || saw_wake.is_some() {
                                let reason = if let Some(sleep_secs) = saw_wake {
                                    format!("休眠唤醒 ({sleep_secs}s)")
                                } else {
                                    "公网出口切换".to_string()
                                };
                                emit_vpn_log(
                                    &ctx.app_handle,
                                    VpnType::Fortinet,
                                    format!("因{reason}主动触发 Fortinet 毫秒级快速重连"),
                                );
                                let child_pid = {
                                    let inner = ctx.manager.lock().await;
                                    (inner.fortinet_session_id == ctx.session_id)
                                        .then(|| inner.fortinet_child.as_ref().and_then(|child| child.id()))
                                        .flatten()
                                };
                                request_fast_reconnect(&ctx.sudo_password, child_pid).await;
                            }

                            if mutated_routes {
                                while net_event_rx.try_recv().is_ok() {}
                            }
                        }
                        None => {
                            net_events_open = false;
                        }
                    }
                }
                _ = safety_interval.tick() => {
                    if !interface_exists(&interface_name).await {
                        break Some("interface_missing".to_string());
                    }
                    let mut mutated_routes = false;
                    match ensure_gateway_route(&ctx.sudo_password, &ctx.gateway_host, &ctx.primary_network).await {
                        Ok(GatewayRouteOutcome::Added { target, .. }) => {
                            mutated_routes = true;
                            let mut inner = ctx.manager.lock().await;
                            if inner.fortinet_session_id == ctx.session_id {
                                inner.fortinet_gateway_host = Some(target);
                            }
                        }
                        Ok(GatewayRouteOutcome::Unchanged | GatewayRouteOutcome::ProxyManaged) => {}
                        Err(error) => emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error),
                    }
                    if is_legacy_ppp {
                        if let Err(error) =
                            repair_primary_network(&ctx.sudo_password, &interface_name, &ctx.primary_network).await
                        {
                            emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                        }
                    }
                    for route in &ctx.custom_routes {
                        if !route_uses_interface(route, &interface_name).await {
                            mutated_routes = true;
                            if let Err(error) = install_split_routes(
                                &ctx.sudo_password,
                                std::slice::from_ref(route),
                                &interface_name,
                            )
                            .await
                            {
                                emit_vpn_log(&ctx.app_handle, VpnType::Fortinet, error);
                            }
                        }
                    }
                    if mutated_routes {
                        while net_event_rx.try_recv().is_ok() {}
                    }
                }
            }
        };

        {
            let mut inner = ctx.manager.lock().await;
            if inner.fortinet_session_id != ctx.session_id
                || inner.fortinet_status != VpnStatus::Connected
            {
                return;
            }
            inner.fortinet_status = VpnStatus::Connecting;
            inner.fortinet_ip = None;
        }
        let down_hint = tunnel_down_reason
            .as_deref()
            .map(|reason| format!("（原因: {reason}）"))
            .unwrap_or_default();
        emit_vpn_log(
            &ctx.app_handle,
            VpnType::Fortinet,
            format!("检测到隧道中断{down_hint}，正在自动重连并等待恢复分流路由"),
        );
        emit_status(
            &ctx.app_handle,
            VpnStatus::Connecting,
            "北京服务器 VPN 隧道中断，正在自动重连",
            None,
        );
    }
}

/** 连接北京 Fortinet VPN，并仅注入北京内网所需的分流路由。 */
#[tauri::command]
pub async fn connect_fortinet(
    app_handle: AppHandle,
    state: tauri::State<'_, VpnManager>,
    password: String,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if password.contains('\r') || password.contains('\n') {
            return Err("北京服务器 VPN 密码不能包含换行符".to_string());
        }
        let fortinet_config = load_vpn_config(app_handle.clone()).await?.fortinet;
        validate_vpn_connection_config("Fortinet", &fortinet_config)?;
        super::windows::connect_fortinet(&app_handle, state.inner(), fortinet_config, password)
            .await
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err("当前操作系统暂不支持北京服务器 VPN 连接".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let _lifecycle_guard = state.inner().fortinet_lifecycle_lock.lock().await;
        state.inner().ensure_connections_allowed()?;

        if password.contains('\r') || password.contains('\n') {
            return Err("北京服务器 VPN 密码不能包含换行符".to_string());
        }

        let openfortivpn_bin = resolve_macos_sidecar("openfortivpn")?;

        if !openfortivpn_bin.is_file() {
            return Err(format!(
                "安装包缺少当前架构的 openfortivpn: {}",
                openfortivpn_bin.display()
            ));
        }
        let openfortivpn_version = verify_macos_openfortivpn_version(&openfortivpn_bin).await?;
        emit_vpn_log(
            &app_handle,
            VpnType::Fortinet,
            format!("Fortinet 引擎版本校验通过：openfortivpn {openfortivpn_version}"),
        );

        let fortinet_config = load_vpn_config(app_handle.clone()).await?.fortinet;
        validate_vpn_connection_config("Fortinet", &fortinet_config)?;
        let host = fortinet_config.host.clone();
        let port = fortinet_config.port;
        let username = fortinet_config.username.clone();
        let custom_routes = fortinet_config.custom_routes;

        let (
            sudo_password,
            session_id,
            old_child,
            old_watcher,
            old_network_watcher,
            old_gateway_host,
            old_mihomo_state,
            old_config_path,
        ) = {
            let mut inner = state.inner.lock().await;
            if matches!(
                inner.fortinet_status,
                VpnStatus::Connecting | VpnStatus::Connected | VpnStatus::Disconnecting
            ) {
                return Err("北京服务器 VPN 已经连接、正在连接或正在断开中".to_string());
            }
            let sudo_password = inner
                .sudo_password
                .clone()
                .ok_or("请先验证 macOS 系统权限")?;
            inner.fortinet_session_id = inner.fortinet_session_id.wrapping_add(1);
            let session_id = inner.fortinet_session_id;
            inner.fortinet_status = VpnStatus::Connecting;
            inner.fortinet_start_time = Some(std::time::Instant::now());
            inner.fortinet_ip = None;
            (
                sudo_password,
                session_id,
                inner.fortinet_child.take(),
                inner.fortinet_watcher.take(),
                inner.fortinet_network_watcher.take(),
                inner.fortinet_gateway_host.take(),
                inner.fortinet_mihomo_state.take(),
                inner.fortinet_config_path.take(),
            )
        };

        let had_stale_handles = old_child.is_some()
            || old_watcher.is_some()
            || old_network_watcher.is_some()
            || old_gateway_host.is_some()
            || old_mihomo_state.is_some()
            || old_config_path.is_some();

        if let Some(watcher) = old_watcher {
            watcher.abort();
        }
        if let Some(network_watcher) = old_network_watcher {
            network_watcher.abort();
        }
        let stale_cleanup_result = if let Some(mut old_child) = old_child {
            let result = macos_process::terminate_managed_sidecar(
                &sudo_password,
                old_child.id(),
                "openfortivpn",
                true,
            )
            .await;
            let _ = old_child.kill().await;
            result
        } else {
            // 清理当前 App 旧版本或异常退出遗留的引擎进程，避免与本次会话争用，且不误伤外部/调试实例。
            macos_process::terminate_app_sidecar(&sudo_password, "openfortivpn").await
        };
        if let Some(config_path) = old_config_path {
            let _ = tokio::fs::remove_file(config_path).await;
        }
        if let Some(gateway_host) = old_gateway_host {
            remove_gateway_route(&sudo_password, &gateway_host).await;
        }
        restore_mihomo_interface(old_mihomo_state).await;
        if let Err(error) = stale_cleanup_result {
            emit_vpn_log(
                &app_handle,
                VpnType::Fortinet,
                format!("连接前清理残留进程失败：{error}"),
            );
            mark_start_error(&state, session_id).await;
            return Err(format!("连接前清理残留 Fortinet 进程失败：{error}"));
        }
        if had_stale_handles {
            emit_vpn_log(
                &app_handle,
                VpnType::Fortinet,
                "检测到上一次北京服务器会话的残留进程，已回收后重新连接",
            );
        }

        if let Err(error) = state.inner().ensure_connections_allowed() {
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let primary_network = match get_primary_network_state().await {
            Ok(network) => network,
            Err(error) => {
                mark_start_error(&state, session_id).await;
                return Err(error);
            }
        };
        let existing_ppp_interfaces = list_ppp_interfaces().await;

        let (gateway_route_target, bypassed_proxy_tun) =
            match ensure_gateway_route(&sudo_password, &host, &primary_network).await {
                Ok(GatewayRouteOutcome::Added {
                    target,
                    bypassed_tun,
                }) => {
                    if let Some(tun_iface) = bypassed_tun.as_deref() {
                        emit_vpn_log(
                            &app_handle,
                            VpnType::Fortinet,
                            format!(
                                "检测到第三方 TUN 代理网卡 ({tun_iface}) 正在接管公网路由，已将北京 VPN 网关 {target} 固定直连物理出口 {}",
                                primary_network.interface
                            ),
                        );
                    }
                    (Some(target), bypassed_tun)
                }
                Ok(GatewayRouteOutcome::ProxyManaged) => {
                    emit_vpn_log(
                        &app_handle,
                        VpnType::Fortinet,
                        "检测到 Mihomo Fake-IP，保留 TUN 接管 VPN 网关连接",
                    );
                    (None, None)
                }
                Ok(GatewayRouteOutcome::Unchanged) => (None, None),
                Err(error) => {
                    mark_start_error(&state, session_id).await;
                    return Err(error);
                }
            };
        if let Some(route_target) = gateway_route_target.as_ref() {
            let mut inner = state.inner.lock().await;
            if inner.fortinet_session_id == session_id {
                inner.fortinet_gateway_host = Some(route_target.clone());
            }
        }

        if let Err(error) = verify_gateway_reachable(&host, port).await {
            if let Some(route_target) = gateway_route_target.as_ref() {
                remove_gateway_route(&sudo_password, route_target).await;
            }
            {
                let mut inner = state.inner.lock().await;
                if inner.fortinet_session_id == session_id {
                    inner.fortinet_gateway_host = None;
                }
            }
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let mihomo_state = match pin_mihomo_interface(&primary_network.interface).await {
            Ok(state) => state,
            Err(error) => {
                if let Some(route_target) = gateway_route_target.as_ref() {
                    remove_gateway_route(&sudo_password, route_target).await;
                }
                {
                    let mut inner = state.inner.lock().await;
                    if inner.fortinet_session_id == session_id {
                        inner.fortinet_gateway_host = None;
                    }
                }
                mark_start_error(&state, session_id).await;
                return Err(format!("固定公网代理出口失败: {error}"));
            }
        };
        if let Some(ref pinned) = mihomo_state {
            emit_vpn_log(
                &app_handle,
                VpnType::Fortinet,
                format!(
                    "已固定 {} 公网出口至 {}，避免代理回环",
                    pinned.label(),
                    primary_network.interface
                ),
            );
        } else if bypassed_proxy_tun.is_some() {
            emit_vpn_log(
                &app_handle,
                VpnType::Fortinet,
                "当前第三方代理未使用 Mihomo 控制端（如 OKZTWO/Sing-box/Surge 等），已启用原生 utun 隧道与网关直连共存模式",
            );
        }
        {
            let mut inner = state.inner.lock().await;
            if inner.fortinet_session_id == session_id {
                inner.fortinet_mihomo_state = mihomo_state;
            }
        }

        if let Err(error) = state.inner().ensure_connections_allowed() {
            if let Some(route_target) = gateway_route_target.as_ref() {
                remove_gateway_route(&sudo_password, route_target).await;
            }
            let mihomo_state = {
                let mut inner = state.inner.lock().await;
                if inner.fortinet_session_id == session_id {
                    inner.fortinet_gateway_host = None;
                    inner.fortinet_mihomo_state.take()
                } else {
                    None
                }
            };
            restore_mihomo_interface(mihomo_state).await;
            mark_start_error(&state, session_id).await;
            return Err(error);
        }

        let launch = match launch_fortinet_engine(
            &openfortivpn_bin,
            &host,
            port,
            &username,
            &password,
            &sudo_password,
        )
        .await
        {
            Ok(launch) => launch,
            Err(error) => {
                if let Some(route_target) = gateway_route_target.as_ref() {
                    remove_gateway_route(&sudo_password, route_target).await;
                }
                let mihomo_state = {
                    let mut inner = state.inner.lock().await;
                    if inner.fortinet_session_id == session_id {
                        inner.fortinet_gateway_host = None;
                        inner.fortinet_mihomo_state.take()
                    } else {
                        None
                    }
                };
                restore_mihomo_interface(mihomo_state).await;
                mark_start_error(&state, session_id).await;
                return Err(error);
            }
        };
        let FortinetEngineLaunch {
            child,
            stdout,
            stderr,
            config_path: temp_config_path,
        } = launch;
        {
            let mut inner = state.inner.lock().await;
            if inner.fortinet_session_id == session_id {
                inner.fortinet_config_path = Some(temp_config_path.clone());
            }
        }

        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let network_watcher = tokio::spawn(maintain_split_network(FortinetSplitNetworkContext {
            sudo_password: sudo_password.clone(),
            existing_ppp_interfaces,
            custom_routes,
            primary_network,
            gateway_host: host.clone(),
            event_rx,
            manager: state.inner.clone(),
            lifecycle_lock: state.inner().fortinet_lifecycle_lock.clone(),
            app_handle: app_handle.clone(),
            session_id,
        }));

        let manager = state.inner.clone();
        let watcher_app = app_handle.clone();
        let cleanup_password = sudo_password.clone();
        let engine_binary = openfortivpn_bin.clone();
        let engine_host = host.clone();
        let engine_username = username.clone();
        let engine_password = password.clone();
        let first_config_path = temp_config_path.clone();
        let watcher = tokio::spawn(async move {
            let mut engine_stdout = stdout;
            let mut engine_stderr = stderr;
            let mut current_config = first_config_path;
            let mut failed_attempts: u32 = 0;
            loop {
                schedule_config_removal(manager.clone(), current_config.clone());

                let signals = Arc::new(FortinetAttemptSignals::default());
                tokio::join!(
                    forward_logs(
                        engine_stdout,
                        watcher_app.clone(),
                        signals.clone(),
                        event_tx.clone()
                    ),
                    forward_logs(
                        engine_stderr,
                        watcher_app.clone(),
                        signals.clone(),
                        event_tx.clone()
                    )
                );

                // 引擎进程已退出；决定自动重试还是最终收尾。
                let (same_session, status) = {
                    let inner = manager.lock().await;
                    (inner.fortinet_session_id == session_id, inner.fortinet_status)
                };
                if !same_session {
                    break;
                }
                let tunnel_seen =
                    signals.tunnel_up.load(Ordering::Relaxed) || status == VpnStatus::Connected;
                if tunnel_seen {
                    // 隧道成功建立过，此后的中断视为新一轮故障，重置重试预算。
                    failed_attempts = 0;
                }
                failed_attempts += 1;
                let authenticated =
                    tunnel_seen || signals.authenticated.load(Ordering::Relaxed);
                let fatal_error = signals.fatal_error.load(Ordering::Relaxed);

                if !fatal_error
                    && matches!(status, VpnStatus::Connecting | VpnStatus::Connected)
                    && authenticated
                    && failed_attempts <= FORTINET_MAX_AUTO_RETRIES
                {
                    emit_vpn_log(
                        &watcher_app,
                        VpnType::Fortinet,
                        format!(
                            "Fortinet 引擎在隧道就绪前退出（网关重置旧会话），{} 秒后自动重试（第 {failed_attempts}/{FORTINET_MAX_AUTO_RETRIES} 次）",
                            FORTINET_RETRY_DELAY.as_secs()
                        ),
                    );
                    if status == VpnStatus::Connecting {
                        emit_status(
                            &watcher_app,
                            VpnStatus::Connecting,
                            "北京服务器 VPN 握手被网关重置，正在自动重试",
                            None,
                        );
                    }
                    tokio::time::sleep(FORTINET_RETRY_DELAY).await;

                    let still_wanted = {
                        let inner = manager.lock().await;
                        inner.fortinet_session_id == session_id
                            && matches!(
                                inner.fortinet_status,
                                VpnStatus::Connecting | VpnStatus::Connected
                            )
                    };
                    if still_wanted {
                        match launch_fortinet_engine(
                            &engine_binary,
                            &engine_host,
                            port,
                            &engine_username,
                            &engine_password,
                            &cleanup_password,
                        )
                        .await
                        {
                            Ok(launch) => {
                                let FortinetEngineLaunch {
                                    mut child,
                                    stdout,
                                    stderr,
                                    config_path,
                                } = launch;
                                let mut inner = manager.lock().await;
                                if inner.fortinet_session_id == session_id
                                    && matches!(
                                        inner.fortinet_status,
                                        VpnStatus::Connecting | VpnStatus::Connected
                                    )
                                {
                                    inner.fortinet_child = Some(child);
                                    inner.fortinet_config_path = Some(config_path.clone());
                                    drop(inner);
                                    engine_stdout = stdout;
                                    engine_stderr = stderr;
                                    current_config = config_path;
                                    continue;
                                }
                                drop(inner);
                                // 用户在重试窗口内断开或新会话接管，回收刚拉起的引擎进程与配置。
                                if let Some(process_id) = child.id() {
                                    terminate_managed_process_group(
                                        &cleanup_password,
                                        process_id,
                                    )
                                    .await;
                                }
                                let _ = child.kill().await;
                                let _ = tokio::fs::remove_file(&config_path).await;
                            }
                            Err(error) => {
                                emit_vpn_log(
                                    &watcher_app,
                                    VpnType::Fortinet,
                                    format!("自动重试拉起 Fortinet 引擎失败: {error}"),
                                );
                            }
                        }
                    }
                }

                // 用户断开、致命错误、重试预算耗尽或不可重试的失败：执行最终清理。
                let fatal_message = signals.take_fatal_message();
                let exit_cleanup = {
                    let mut inner = manager.lock().await;
                    if inner.fortinet_session_id != session_id {
                        None
                    } else {
                        let was_already_error = inner.fortinet_status == VpnStatus::Error;
                        let exit_status = if matches!(
                            inner.fortinet_status,
                            VpnStatus::Disconnecting | VpnStatus::Disconnected
                        ) {
                            VpnStatus::Disconnected
                        } else {
                            VpnStatus::Error
                        };
                        inner.fortinet_status = exit_status;
                        inner.fortinet_ip = None;
                        inner.fortinet_start_time = None;
                        inner.fortinet_child = None;
                        if let Some(network_watcher) = inner.fortinet_network_watcher.take() {
                            network_watcher.abort();
                        }
                        Some((
                            was_already_error,
                            exit_status,
                            inner.fortinet_gateway_host.take(),
                            inner.fortinet_mihomo_state.take(),
                        ))
                    }
                };

                let Some((was_already_error, exit_status, gateway_host, mihomo_state)) =
                    exit_cleanup
                else {
                    break;
                };

                if let Some(gateway_host) = gateway_host {
                    remove_gateway_route(&cleanup_password, &gateway_host).await;
                }
                restore_mihomo_interface(mihomo_state).await;
                if !(was_already_error && exit_status == VpnStatus::Error) {
                    let exit_message = if exit_status == VpnStatus::Error {
                        fatal_message
                            .unwrap_or_else(|| "北京服务器 VPN 进程意外退出，请检查日志".to_string())
                    } else {
                        "已断开".to_string()
                    };
                    emit_status(&watcher_app, exit_status, exit_message, None);
                }
                break;
            }
        });

        let mut child = Some(child);
        let mut watcher = Some(watcher);
        let mut network_watcher = Some(network_watcher);
        let abort_reason = {
            let mut inner = state.inner.lock().await;
            if state.inner().is_shutting_down() {
                Some("应用正在安全退出，已回收 Fortinet 连接进程")
            } else if inner.fortinet_session_id != session_id {
                Some("当前 Fortinet 连接已被新的断开或重连操作取代，已回收旧连接进程")
            } else {
                inner.fortinet_child = child.take();
                inner.fortinet_watcher = watcher.take();
                inner.fortinet_network_watcher = network_watcher.take();
                None
            }
        };

        if let Some(reason) = abort_reason {
            if let Some(watcher) = watcher {
                watcher.abort();
            }
            if let Some(network_watcher) = network_watcher {
                network_watcher.abort();
            }
            if let Some(mut child) = child {
                if let Some(process_id) = child.id() {
                    terminate_managed_process_group(&sudo_password, process_id).await;
                }
                let _ = child.kill().await;
            }
            let _ = tokio::fs::remove_file(&temp_config_path).await;
            let (gateway_target, mihomo_state) = {
                let mut inner = state.inner.lock().await;
                if inner.fortinet_session_id == session_id {
                    inner.fortinet_config_path = None;
                    inner.fortinet_status = VpnStatus::Disconnected;
                    inner.fortinet_start_time = None;
                    inner.fortinet_ip = None;
                    (
                        inner.fortinet_gateway_host.take(),
                        inner.fortinet_mihomo_state.take(),
                    )
                } else {
                    (None, None)
                }
            };
            if let Some(gateway_target) = gateway_target {
                remove_gateway_route(&sudo_password, &gateway_target).await;
            }
            restore_mihomo_interface(mihomo_state).await;
            return Err(reason.to_string());
        }

        Ok(())
    }
}

/** 断开北京 Fortinet VPN，并清理本次添加的网关路由与临时配置。 */
pub async fn disconnect_fortinet_managed(
    app_handle: &AppHandle,
    manager: &VpnManager,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        super::windows::disconnect(app_handle, manager, VpnType::Fortinet).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = (app_handle, manager);
        Err("当前操作系统暂不支持 Fortinet VPN 断开".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let _lifecycle_guard = manager.fortinet_lifecycle_lock.lock().await;
        let (
            child,
            watcher,
            network_watcher,
            sudo_password,
            gateway_host,
            mihomo_state,
            config_path,
        ) = {
            let mut inner = manager.inner.lock().await;
            let sudo_password = inner
                .sudo_password
                .clone()
                .ok_or("断开北京服务器 VPN 前需要重新验证 macOS 系统权限")?;
            // 立即递增 session_id：阻止旧 watcher / network_watcher 抢先修改状态或触发自动重试。
            inner.fortinet_session_id = inner.fortinet_session_id.wrapping_add(1);
            inner.fortinet_status = VpnStatus::Disconnecting;
            (
                inner.fortinet_child.take(),
                inner.fortinet_watcher.take(),
                inner.fortinet_network_watcher.take(),
                sudo_password,
                inner.fortinet_gateway_host.take(),
                inner.fortinet_mihomo_state.take(),
                inner.fortinet_config_path.take(),
            )
        };

        if let Some(network_watcher) = network_watcher {
            network_watcher.abort();
        }

        let child_pid = child.as_ref().and_then(|child| child.id());
        // 统一沿进程树优雅终止并兜底强杀受管引擎与当前 App 残留进程，避免 sudo use_pty 遗留孤儿。
        let cleanup_result = macos_process::terminate_managed_sidecar(
            &sudo_password,
            child_pid,
            "openfortivpn",
            true,
        )
        .await;
        if let Some(mut child) = child {
            let _ = child.kill().await;
        }
        if let Some(watcher) = watcher {
            watcher.abort();
        }
        if let Some(config_path) = config_path {
            let _ = tokio::fs::remove_file(config_path).await;
        }

        if let Some(gateway_host) = gateway_host {
            remove_gateway_route(&sudo_password, &gateway_host).await;
        }
        restore_mihomo_interface(mihomo_state).await;

        match cleanup_result {
            Ok(()) => {
                {
                    let mut inner = manager.inner.lock().await;
                    inner.fortinet_status = VpnStatus::Disconnected;
                    inner.fortinet_ip = None;
                    inner.fortinet_start_time = None;
                }
                emit_status(app_handle, VpnStatus::Disconnected, "已断开", None);
                Ok(())
            }
            Err(error) => {
                let message = format!("断开北京服务器 VPN 时未能完全清理后台进程：{error}");
                emit_vpn_log(app_handle, VpnType::Fortinet, message.clone());
                {
                    let mut inner = manager.inner.lock().await;
                    inner.fortinet_status = VpnStatus::Error;
                    inner.fortinet_ip = None;
                    inner.fortinet_start_time = None;
                }
                emit_status(app_handle, VpnStatus::Error, message.clone(), None);
                Err(message)
            }
        }
    }
}

/** 提供给前端的北京 Fortinet 断开命令。 */
#[tauri::command]
pub async fn disconnect_fortinet(
    app_handle: AppHandle,
    state: tauri::State<'_, VpnManager>,
) -> Result<(), String> {
    disconnect_fortinet_managed(&app_handle, state.inner()).await
}

#[cfg(test)]
mod tests {
    use super::{
        detect_fatal_engine_error, is_host_route_for, is_mihomo_fake_ip, is_physical_interface,
        parse_utun_down_event, parse_utun_up_event, route_destination,
        route_matches_primary_network, routed_ipv4_destination, FortinetAttemptSignals, Ordering,
        PrimaryNetworkState,
    };

    /** 验证 CIDR 路由可提取 route get 所需的目标地址。 */
    #[test]
    fn extracts_route_destination() {
        assert_eq!(route_destination("192.168.100.0/24"), "192.168.100.0");
    }

    /** 只有认证成功与隧道就绪的关键日志行才会触发自动重试信号，且识别致命错误阻止盲目重试。 */
    #[test]
    fn records_engine_progress_signals() {
        let signals = FortinetAttemptSignals::default();
        signals.record("DEBUG:  Resolving gateway host ip");
        signals.record("ERROR:  SSL_connect: error:00000000:lib(0)::reason(0)");
        assert!(!signals.authenticated.load(Ordering::Relaxed));
        assert!(!signals.tunnel_up.load(Ordering::Relaxed));
        assert!(!signals.fatal_error.load(Ordering::Relaxed));

        signals.record("INFO:   Authenticated.");
        assert!(signals.authenticated.load(Ordering::Relaxed));
        assert!(!signals.tunnel_up.load(Ordering::Relaxed));

        signals.record("INFO:   YUYAN_UTUN_UP iface=utun7 ip=10.212.134.200 peer=169.254.2.1 mtu=1354");
        assert!(signals.tunnel_up.load(Ordering::Relaxed));

        signals.record("ERROR:  Could not authenticate to gateway (Invalid credentials).");
        assert!(signals.fatal_error.load(Ordering::Relaxed));
        assert!(signals
            .take_fatal_message()
            .is_some_and(|message| message.contains("认证失败")));
    }

    /** 验证原生 utun 生命周期结构化事件和致命引擎错误解析准确。 */
    #[test]
    fn parses_utun_lifecycle_and_fatal_errors() {
        assert_eq!(
            parse_utun_up_event(
                "INFO:   YUYAN_UTUN_UP iface=utun5 ip=10.212.134.88 peer=169.254.2.1 mtu=1354"
            ),
            Some(("utun5".to_string(), "10.212.134.88".to_string()))
        );
        assert_eq!(
            parse_utun_up_event("INFO:   YUYAN_UTUN_UP iface=ppp0 ip=10.0.0.1"),
            None
        );
        assert_eq!(
            parse_utun_up_event("INFO:   YUYAN_UTUN_UP iface=utun5 ip=0.0.0.0"),
            None
        );
        assert_eq!(
            parse_utun_down_event("INFO:   YUYAN_UTUN_DOWN iface=utun5 reason=keepalive_timeout"),
            Some(("utun5".to_string(), "keepalive_timeout".to_string()))
        );
        assert!(detect_fatal_engine_error(
            "ERROR:  pppd: An error was detected in processing the options given"
        )
        .is_some());
        assert!(detect_fatal_engine_error("ERROR:  Failed to create macOS utun interface").is_some());
        assert!(detect_fatal_engine_error("INFO:   Tunnel is up and running.").is_none());
    }

    /** 验证只有真实物理接口可被选为动态公网出口。 */
    #[test]
    fn identifies_physical_network_interfaces() {
        assert!(is_physical_interface("en0"));
        assert!(is_physical_interface("en10"));
        assert!(!is_physical_interface("ppp0"));
        assert!(!is_physical_interface("utun1024"));
    }

    /** 验证网关主机路由必须同时匹配当前接口和路由器。 */
    #[test]
    fn matches_current_primary_network_route() {
        let network = PrimaryNetworkState {
            interface: "en10".to_string(),
            service: "ethernet-service".to_string(),
            router: "192.168.100.1".to_string(),
        };
        let current = "gateway: 192.168.100.1\ninterface: en10\n";
        let stale = "gateway: 172.20.10.1\ninterface: en0\n";

        assert!(route_matches_primary_network(current, &network));
        assert!(!route_matches_primary_network(stale, &network));
    }

    /** 验证 Clash/Mihomo Fake-IP 网段不会被错误固定到物理网关。 */
    #[test]
    fn identifies_mihomo_fake_ip_range() {
        assert!(is_mihomo_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(is_mihomo_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_mihomo_fake_ip("198.20.0.1".parse().unwrap()));
        assert!(!is_mihomo_fake_ip("203.0.113.10".parse().unwrap()));
    }

    /** `route -n get 219.141.235.68` 命中 Mihomo TUN 分片路由时的真实输出。 */
    const ROUTE_VIA_TUN_SPLIT: &str = "   route to: 219.141.235.68\n\
        destination: 128.0.0.0\n       mask: 128.0.0.0\n    gateway: 198.18.0.1\n  \
        interface: utun1024\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n";
    /** App 固定网关出口后，同一查询命中自身主机路由时的输出。 */
    const ROUTE_VIA_HOST_ROUTE: &str = "   route to: 219.141.235.68\n\
        destination: 219.141.235.68\n    gateway: 192.168.100.1\n  \
        interface: en10\n      flags: <UP,GATEWAY,HOST,DONE,STATIC>\n";

    /** 验证提取的是被查询主机的数值地址，而不是命中路由表项的网络地址。 */
    #[test]
    fn extracts_routed_ipv4_destination() {
        assert_eq!(
            routed_ipv4_destination(ROUTE_VIA_TUN_SPLIT),
            Some("219.141.235.68".parse().unwrap())
        );

        let resolved_domain = "   route to: 198.18.0.188\ndestination: 128.0.0.0\n       \
            mask: 128.0.0.0\n    gateway: 198.18.0.1\n  interface: utun1024\n";
        assert_eq!(
            routed_ipv4_destination(resolved_domain),
            Some("198.18.0.188".parse().unwrap())
        );
        assert_eq!(routed_ipv4_destination("destination: default\n"), None);
    }

    /** 验证只有命中该地址自身的主机路由时才允许 `route delete -host`。 */
    #[test]
    fn deletes_only_exact_host_routes() {
        assert!(is_host_route_for(ROUTE_VIA_HOST_ROUTE, "219.141.235.68"));
        assert!(!is_host_route_for(ROUTE_VIA_TUN_SPLIT, "219.141.235.68"));
        // 回归：网段路由的网络地址不得被当作主机路由删除（曾误删 128.0.0.0/1）。
        assert!(!is_host_route_for(ROUTE_VIA_TUN_SPLIT, "128.0.0.0"));
        assert!(!is_host_route_for(ROUTE_VIA_HOST_ROUTE, "219.141.235.69"));
    }
}
