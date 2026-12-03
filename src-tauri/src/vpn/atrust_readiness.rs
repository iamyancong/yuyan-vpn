#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::time::Duration;

/** 单次 aTrust 连接期间最多缓存的待探活内网路由条目数。 */
const MAX_PENDING_ROUTES: usize = 64;
/** 未取得虚拟 IP 前在 `Connecting` 状态等待隧道登录与分配 IP 的超时上限。 */
pub(crate) const ATRUST_IP_WAIT_TIMEOUT: Duration = Duration::from_secs(90);
/** 取得虚拟 IP 后等待网卡、路由与 DNS 全部就绪的超时上限。 */
pub(crate) const ATRUST_ROUTE_READY_TIMEOUT: Duration = Duration::from_secs(45);

/** 从 CIDR 字符串提取 `route -n get` 所需的目标网段/主机地址。 */
pub(crate) fn route_destination(cidr: &str) -> &str {
    let trimmed = cidr.trim();
    trimmed.split('/').next().unwrap_or(trimmed).trim()
}

/** 从 macOS `route -n get` 命令输出中解析实际承载流量的 `interface:` 字段。 */
pub(crate) fn parse_route_get_interface(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("interface:")
            .map(str::trim)
            .filter(|iface| !iface.is_empty())
            .map(str::to_string)
    })
}

/** aTrust 隧道在连接就绪判定时刻的各阶段状态快照。 */
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadinessSnapshot {
    pub has_ip: bool,
    pub has_interface: bool,
    pub route_ready: bool,
    pub stack_ready: bool,
    pub dns_bind_conflict: bool,
}

impl ReadinessSnapshot {
    /** 返回尚未就绪的检查项名称列表。 */
    pub fn missing_items(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.has_ip {
            missing.push("ip");
        }
        if !self.has_interface {
            missing.push("interface");
        }
        if !self.route_ready {
            missing.push("route_ready");
        }
        if !self.stack_ready {
            missing.push("stack_ready");
        }
        missing
    }
}

/** 根据超时瞬间的就绪快照生成精确的用户可见提示文案。 */
pub(crate) fn timeout_user_message(snapshot: ReadinessSnapshot) -> String {
    if !snapshot.has_ip {
        "长沙服务器登录或建立隧道超时，未收到服务端分配的虚拟 IP，请检查网络或账号后重试"
            .to_string()
    } else if !snapshot.has_interface {
        "长沙服务器已分配虚拟 IP，但虚拟网卡未就绪，请检查日志".to_string()
    } else if !snapshot.route_ready {
        if snapshot.dns_bind_conflict {
            "长沙服务器已登录，但检测到虚拟网卡或本地 DNS 端口冲突（可能存在残留或外部 aTrust 进程），请检查日志"
                .to_string()
        } else {
            "长沙服务器已登录，但内网路由未就绪，请检查日志".to_string()
        }
    } else {
        "长沙服务器内网路由已就绪，但 DNS 初始化未完成，请检查日志".to_string()
    }
}

/** 生成用于诊断日志的 aTrust 就绪超时详情，并在发生网卡抢占或端口冲突时明确归因。 */
pub(crate) fn build_timeout_diagnostic(
    snapshot: ReadinessSnapshot,
    expected_interface: Option<&str>,
    probe_route: Option<&str>,
    route_get_output: Option<&str>,
    route_get_error: Option<&str>,
) -> String {
    let missing = snapshot.missing_items();
    let missing_text = if missing.is_empty() {
        "none".to_string()
    } else {
        missing.join(", ")
    };
    let expected_text = expected_interface.unwrap_or("未知");
    let probe_text = probe_route.unwrap_or("无");
    let actual_interface = route_get_output.and_then(parse_route_get_interface);
    let actual_text = match actual_interface.as_deref() {
        Some(iface) => iface.to_string(),
        None => match route_get_error.map(str::trim).filter(|err| !err.is_empty()) {
            Some(err) => format!("查询失败({err})"),
            None => "未知".to_string(),
        },
    };

    let conflict_note = match (expected_interface, actual_interface.as_deref()) {
        (Some(expected), Some(actual)) if actual != expected => {
            format!("；路由被 {actual} 占用（可能为残留的旧连接网卡），期望 {expected}")
        }
        _ => String::new(),
    };
    let dns_note = if snapshot.dns_bind_conflict {
        "；检测到本地 DNS 端口冲突（address already in use，可能存在残留或外部 aTrust 进程）"
    } else {
        ""
    };

    format!(
        "aTrust 连接就绪超时诊断: 缺失项=[{missing_text}], 期望网卡={expected_text}, 探测目标={probe_text}, route -n get 实际网卡={actual_text}{conflict_note}{dns_note}"
    )
}

/** 将新出现的服务端路由加入待探活列表（去重，最多保留 64 条）。 */
pub(crate) fn push_pending_route(pending: &mut Vec<String>, route: &str) -> bool {
    let route = route.trim();
    if route.is_empty()
        || pending.len() >= MAX_PENDING_ROUTES
        || pending.iter().any(|existing| existing == route)
    {
        return false;
    }
    pending.push(route.to_string());
    true
}

/** 判断当前是否应当启动唯一的后台路由探活任务。 */
pub(crate) fn should_start_route_probe(
    route_ready: bool,
    probe_active: bool,
    has_interface: bool,
    has_pending: bool,
) -> bool {
    !route_ready && !probe_active && has_interface && has_pending
}

/** 计算路由探活轮询间隔：前 2 秒每 100ms 一次，之后降频为每 500ms 一次。 */
pub(crate) fn route_probe_interval(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_secs(2) {
        Duration::from_millis(100)
    } else {
        Duration::from_millis(500)
    }
}

/** 判断当前 aTrust 连接是否已超过对应阶段的就绪等待时间。 */
pub(crate) fn readiness_timed_out(connecting_elapsed: Duration, since_ip: Option<Duration>) -> bool {
    match since_ip {
        Some(elapsed_since_ip) => elapsed_since_ip >= ATRUST_ROUTE_READY_TIMEOUT,
        None => connecting_elapsed >= ATRUST_IP_WAIT_TIMEOUT,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_timeout_diagnostic, parse_route_get_interface, push_pending_route,
        readiness_timed_out, route_destination, route_probe_interval, should_start_route_probe,
        timeout_user_message, ReadinessSnapshot, ATRUST_IP_WAIT_TIMEOUT,
        ATRUST_ROUTE_READY_TIMEOUT,
    };
    use std::time::Duration;

    const ROUTE_GET_UTUN1025: &str = "   route to: 10.10.90.114\n\
        destination: 10.0.0.0\n\
               mask: 255.0.0.0\n\
          interface: utun1025\n\
              flags: <UP,DONE,STATIC,PRCLONING>\n";

    const ROUTE_GET_UTUN1026: &str = "   route to: 10.10.90.114\n\
        destination: 10.10.0.0\n\
               mask: 255.255.0.0\n\
          interface:   utun1026  \n\
              flags: <UP,DONE,STATIC>\n";

    /** 验证 CIDR 提取目标地址与 macOS `route -n get` 的 `interface` 行解析。 */
    #[test]
    fn parses_route_destination_and_interface() {
        assert_eq!(route_destination("10.10.90.114/32"), "10.10.90.114");
        assert_eq!(route_destination(" 10.10.0.0/16 "), "10.10.0.0");
        assert_eq!(route_destination("10.10.90.114"), "10.10.90.114");

        assert_eq!(
            parse_route_get_interface(ROUTE_GET_UTUN1025),
            Some("utun1025".to_string())
        );
        assert_eq!(
            parse_route_get_interface(ROUTE_GET_UTUN1026),
            Some("utun1026".to_string())
        );
        assert_eq!(
            parse_route_get_interface("   route to: 10.10.90.114\ndestination: default\n"),
            None
        );
    }

    /** 验证旧网卡 `utun1025` 顶掉新网卡 `utun1026` 路由、DNS 端口冲突与查询失败时诊断日志给出明确归因。 */
    #[test]
    fn builds_diagnostic_highlighting_hijacked_interface() {
        let snapshot = ReadinessSnapshot {
            has_ip: true,
            has_interface: true,
            route_ready: false,
            stack_ready: true,
            dns_bind_conflict: false,
        };
        let diagnostic = build_timeout_diagnostic(
            snapshot,
            Some("utun1026"),
            Some("10.10.90.114/32"),
            Some(ROUTE_GET_UTUN1025),
            None,
        );
        assert!(diagnostic.contains("route_ready"));
        assert!(diagnostic.contains("utun1026"));
        assert!(diagnostic.contains("10.10.90.114/32"));
        assert!(diagnostic.contains("路由被 utun1025 占用（可能为残留的旧连接网卡），期望 utun1026"));

        let same_iface = build_timeout_diagnostic(
            snapshot,
            Some("utun1026"),
            Some("10.10.90.114/32"),
            Some(ROUTE_GET_UTUN1026),
            None,
        );
        assert!(!same_iface.contains("占用"));

        let dns_conflict = ReadinessSnapshot {
            dns_bind_conflict: true,
            ..snapshot
        };
        let conflict_diag = build_timeout_diagnostic(
            dns_conflict,
            Some("utun1026"),
            Some("10.10.90.114/32"),
            None,
            Some("route: writing to routing socket: not in table"),
        );
        assert!(conflict_diag.contains("查询失败(route: writing to routing socket: not in table)"));
        assert!(conflict_diag.contains("address already in use"));
        assert!(timeout_user_message(dns_conflict).contains("DNS 端口冲突"));
    }

    /** 验证 `missing_items` 与 `timeout_user_message` 完整覆盖四种超时场景。 */
    #[test]
    fn reports_missing_items_and_timeout_messages_for_all_stages() {
        let no_ip = ReadinessSnapshot {
            has_ip: false,
            has_interface: false,
            route_ready: false,
            stack_ready: false,
            dns_bind_conflict: false,
        };
        assert_eq!(
            no_ip.missing_items(),
            vec!["ip", "interface", "route_ready", "stack_ready"]
        );
        assert_eq!(
            timeout_user_message(no_ip),
            "长沙服务器登录或建立隧道超时，未收到服务端分配的虚拟 IP，请检查网络或账号后重试"
        );

        let no_interface = ReadinessSnapshot {
            has_ip: true,
            has_interface: false,
            route_ready: false,
            stack_ready: false,
            dns_bind_conflict: false,
        };
        assert_eq!(
            no_interface.missing_items(),
            vec!["interface", "route_ready", "stack_ready"]
        );
        assert_eq!(
            timeout_user_message(no_interface),
            "长沙服务器已分配虚拟 IP，但虚拟网卡未就绪，请检查日志"
        );

        let no_route = ReadinessSnapshot {
            has_ip: true,
            has_interface: true,
            route_ready: false,
            stack_ready: false,
            dns_bind_conflict: false,
        };
        assert_eq!(no_route.missing_items(), vec!["route_ready", "stack_ready"]);
        assert_eq!(
            timeout_user_message(no_route),
            "长沙服务器已登录，但内网路由未就绪，请检查日志"
        );

        let no_stack = ReadinessSnapshot {
            has_ip: true,
            has_interface: true,
            route_ready: true,
            stack_ready: false,
            dns_bind_conflict: false,
        };
        assert_eq!(no_stack.missing_items(), vec!["stack_ready"]);
        assert_eq!(
            timeout_user_message(no_stack),
            "长沙服务器内网路由已就绪，但 DNS 初始化未完成，请检查日志"
        );
    }

    /** 验证待探活路由缓存支持去重并严格限制 64 条上限。 */
    #[test]
    fn deduplicates_and_caps_pending_routes() {
        let mut pending = Vec::new();
        assert!(!push_pending_route(&mut pending, "   "));
        assert!(push_pending_route(&mut pending, "10.10.0.0/16"));
        assert!(!push_pending_route(&mut pending, "10.10.0.0/16"));
        assert_eq!(pending.len(), 1);

        for idx in 1..70 {
            let route = format!("10.20.{idx}.0/24");
            let inserted = push_pending_route(&mut pending, &route);
            if idx < 64 {
                assert!(inserted);
            } else {
                assert!(!inserted);
            }
        }
        assert_eq!(pending.len(), 64);
    }

    /** 验证路由探活启动条件真值表（包含早到路由在网卡名称到达后触发补检）。 */
    #[test]
    fn evaluates_route_probe_start_truth_table() {
        // Add route 早于 Interface Name：无网卡时不启动，网卡到达后启动
        assert!(!should_start_route_probe(false, false, false, true));
        assert!(should_start_route_probe(false, false, true, true));

        // 已启动探活时不重复启动
        assert!(!should_start_route_probe(false, true, true, true));
        // 路由已就绪时不启动
        assert!(!should_start_route_probe(true, false, true, true));
        // 无待探活路由时不启动
        assert!(!should_start_route_probe(false, false, true, false));
    }

    /** 验证路由探活在 2 秒前使用 100ms 间隔，2 秒后降频至 500ms。 */
    #[test]
    fn switches_route_probe_interval_at_two_seconds() {
        assert_eq!(
            route_probe_interval(Duration::from_millis(0)),
            Duration::from_millis(100)
        );
        assert_eq!(
            route_probe_interval(Duration::from_millis(1999)),
            Duration::from_millis(100)
        );
        assert_eq!(
            route_probe_interval(Duration::from_secs(2)),
            Duration::from_millis(500)
        );
        assert_eq!(
            route_probe_interval(Duration::from_secs(5)),
            Duration::from_millis(500)
        );
    }

    /** 验证未拿 IP 90s 超时、拿到 IP 后仅按 `since_ip` 45s 超时判定。 */
    #[test]
    fn evaluates_readiness_timeout_thresholds() {
        assert_eq!(ATRUST_IP_WAIT_TIMEOUT, Duration::from_secs(90));
        assert_eq!(ATRUST_ROUTE_READY_TIMEOUT, Duration::from_secs(45));

        assert!(!readiness_timed_out(Duration::from_secs(89), None));
        assert!(readiness_timed_out(Duration::from_secs(90), None));

        assert!(!readiness_timed_out(
            Duration::from_secs(10),
            Some(Duration::from_secs(44))
        ));
        assert!(readiness_timed_out(
            Duration::from_secs(10),
            Some(Duration::from_secs(45))
        ));

        // 已拿到 IP 时即使此前 `Connecting` 总时长已很大，也只看 `since_ip`
        assert!(!readiness_timed_out(
            Duration::from_secs(120),
            Some(Duration::from_secs(44))
        ));
        assert!(readiness_timed_out(
            Duration::from_secs(120),
            Some(Duration::from_secs(45))
        ));
    }
}
