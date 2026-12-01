use super::resolve_macos_sidecar;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/** 优雅 SIGTERM 后等待进程自行退出的最长时间（毫秒）。 */
const GRACEFUL_EXIT_TIMEOUT_MS: u64 = 1500;
/** 优雅退出等待期间的轮询间隔（毫秒）。 */
const GRACEFUL_POLL_INTERVAL_MS: u64 = 100;
/** 补发 SIGKILL 后确认内核完成回收的最长时间（毫秒）。 */
const FORCE_KILL_WAIT_TIMEOUT_MS: u64 = 500;
/** 强杀确认阶段的轮询间隔（毫秒）。 */
const FORCE_KILL_POLL_INTERVAL_MS: u64 = 50;

/** 从 `ps` 输出解析出的单个进程条目。 */
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub args: String,
}

/** 进程树清理目标：优先向引擎本体发信号，再处理外层 `sudo` 包装进程。 */
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CleanupTargets {
    pub engine_pids: Vec<u32>,
    pub wrapper_pids: Vec<u32>,
}

impl CleanupTargets {
    /** 返回是否不存在任何待清理进程。 */
    pub fn is_empty(&self) -> bool {
        self.engine_pids.is_empty() && self.wrapper_pids.is_empty()
    }

    /** 按“引擎优先、包装进程在后”的顺序汇总去重后的全部 PID。 */
    pub fn all_pids_ordered(&self) -> Vec<u32> {
        let mut ordered = Vec::with_capacity(self.engine_pids.len() + self.wrapper_pids.len());
        ordered.extend_from_slice(&self.engine_pids);
        ordered.extend_from_slice(&self.wrapper_pids);
        ordered
    }
}

/** 读取当前系统所有进程的 `(pid, ppid, args)` 快照；`-ww` 防止长路径或含空格路径被截断。 */
pub(crate) async fn list_processes() -> Result<Vec<ProcessEntry>, String> {
    let output = tokio::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,ppid=,args="])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|error| format!("读取系统进程列表失败: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("读取系统进程列表失败: {}", stderr.trim()));
    }

    Ok(parse_ps_output(&String::from_utf8_lossy(&output.stdout)))
}

/** 解析 `/bin/ps -axww -o pid=,ppid=,args=` 输出，完整保留含空格的可执行路径。 */
pub(crate) fn parse_ps_output(output: &str) -> Vec<ProcessEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let Some(pid_end) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = trimmed[..pid_end].parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let after_pid = trimmed[pid_end..].trim_start();
        let Some(ppid_end) = after_pid.find(char::is_whitespace) else {
            continue;
        };
        let Ok(ppid) = after_pid[..ppid_end].parse::<u32>() else {
            continue;
        };
        let args = after_pid[ppid_end..].trim_start();
        if args.is_empty() {
            continue;
        }
        entries.push(ProcessEntry {
            pid,
            ppid,
            args: args.to_string(),
        });
    }
    entries
}

/** 生成指定 sidecar 对应的候选绝对路径（同时包含原始路径与符号链接规范路径）。 */
pub(crate) fn sidecar_candidate_paths(binary_name: &str) -> Vec<String> {
    let Ok(path) = resolve_macos_sidecar(binary_name) else {
        return Vec::new();
    };
    collect_candidate_paths(&path)
}

/** 从路径对象提取去重后的原始路径与规范路径。 */
fn collect_candidate_paths(path: &Path) -> Vec<String> {
    let mut candidates = Vec::new();
    let raw = path.to_string_lossy().into_owned();
    if !raw.is_empty() {
        candidates.push(raw);
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        let canonical_str = canonical.to_string_lossy().into_owned();
        if !canonical_str.is_empty() && !candidates.contains(&canonical_str) {
            candidates.push(canonical_str);
        }
    }
    candidates
}

/** 判断命令行是否直接启动了目标 sidecar 二进制（支持路径含空格与中文）。 */
pub(crate) fn args_matches_binary(args: &str, candidate_paths: &[String]) -> bool {
    let trimmed = args.trim_start();
    candidate_paths.iter().any(|candidate| {
        if candidate.is_empty() {
            return false;
        }
        matches!(
            trimmed.strip_prefix(candidate.as_str()),
            Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace)
        )
    })
}

/** 判断命令行是否为 `sudo` 包装进程。 */
fn args_is_sudo_command(args: &str) -> bool {
    let trimmed = args.trim_start();
    matches!(
        trimmed.strip_prefix("sudo"),
        Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace)
    ) || matches!(
        trimmed.strip_prefix("/usr/bin/sudo"),
        Some(rest) if rest.is_empty() || rest.starts_with(char::is_whitespace)
    )
}

/** 判断命令行是否为包裹了目标 sidecar 的 `sudo` 进程。 */
pub(crate) fn args_is_sudo_wrapper_for(args: &str, candidate_paths: &[String]) -> bool {
    if !args_is_sudo_command(args) {
        return false;
    }
    candidate_paths.iter().any(|candidate| {
        if candidate.is_empty() {
            return false;
        }
        let mut search_start = 0;
        while let Some(offset) = args[search_start..].find(candidate.as_str()) {
            let start = search_start + offset;
            let end = start + candidate.len();
            let before_ok = start == 0
                || args[..start]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace);
            let after_ok = end == args.len()
                || args[end..].chars().next().is_some_and(char::is_whitespace);
            if before_ok && after_ok {
                return true;
            }
            search_start = end;
        }
        false
    })
}

/**
 * 收集以 `root_pid` 为根的完整进程树（后序：最深子进程在前，父进程在后）。
 *
 * macOS `sudo` 默认启用 `use_pty`，会创建新的会话和 PGID，
 * 因此必须沿 `ppid` 树向下追踪真实子进程，而不是依赖外层 `sudo` 的进程组。
 */
pub(crate) fn collect_descendant_pids_post_order(
    entries: &[ProcessEntry],
    root_pid: u32,
    current_pid: u32,
) -> Vec<u32> {
    if root_pid <= 1 || root_pid == current_pid {
        return Vec::new();
    }

    let mut exists = HashSet::with_capacity(entries.len());
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries {
        exists.insert(entry.pid);
        children_map.entry(entry.ppid).or_default().push(entry.pid);
    }
    if !exists.contains(&root_pid) {
        return Vec::new();
    }

    fn dfs(
        pid: u32,
        current_pid: u32,
        children_map: &HashMap<u32, Vec<u32>>,
        visited: &mut HashSet<u32>,
        result: &mut Vec<u32>,
    ) {
        if pid <= 1 || pid == current_pid || !visited.insert(pid) {
            return;
        }
        if let Some(children) = children_map.get(&pid) {
            for &child_pid in children {
                dfs(child_pid, current_pid, children_map, visited, result);
            }
        }
        result.push(pid);
    }

    let mut visited = HashSet::new();
    let mut result = Vec::new();
    dfs(root_pid, current_pid, &children_map, &mut visited, &mut result);
    result
}

/**
 * 汇总某个 sidecar 的清理目标（受管进程树 + 可选同 App 残留引擎及其 `sudo` 包装进程）。
 *
 * 结果始终排除 `pid <= 1` 与当前主进程自身，并按叶子优先顺序排列。
 */
pub(crate) fn collect_cleanup_targets(
    entries: &[ProcessEntry],
    root_pid: Option<u32>,
    candidate_paths: &[String],
    include_app_residuals: bool,
    current_pid: u32,
) -> CleanupTargets {
    let by_pid: HashMap<u32, &ProcessEntry> = entries.iter().map(|entry| (entry.pid, entry)).collect();
    let mut ordered_candidates = Vec::new();
    let mut seen = HashSet::new();

    let mut push_unique = |pid: u32| {
        if pid > 1 && pid != current_pid && seen.insert(pid) {
            ordered_candidates.push(pid);
        }
    };

    if let Some(pid) = root_pid {
        for descendant_pid in collect_descendant_pids_post_order(entries, pid, current_pid) {
            push_unique(descendant_pid);
        }
    }

    if include_app_residuals && !candidate_paths.is_empty() {
        for entry in entries {
            if !args_matches_binary(&entry.args, candidate_paths) {
                continue;
            }
            for descendant_pid in collect_descendant_pids_post_order(entries, entry.pid, current_pid) {
                push_unique(descendant_pid);
            }
            let mut ancestor_pid = entry.ppid;
            let mut depth = 0;
            while ancestor_pid > 1 && ancestor_pid != current_pid && depth < 6 {
                depth += 1;
                let Some(ancestor) = by_pid.get(&ancestor_pid) else {
                    break;
                };
                if args_is_sudo_wrapper_for(&ancestor.args, candidate_paths) {
                    push_unique(ancestor.pid);
                    ancestor_pid = ancestor.ppid;
                } else {
                    break;
                }
            }
        }
    }

    let mut targets = CleanupTargets::default();
    for pid in ordered_candidates {
        let is_sudo_wrapper = by_pid
            .get(&pid)
            .is_some_and(|entry| args_is_sudo_command(&entry.args));
        if is_sudo_wrapper {
            targets.wrapper_pids.push(pid);
        } else {
            targets.engine_pids.push(pid);
        }
    }
    targets
}

/** 仅返回当前 App 目录对应的运行中 sidecar 引擎本体 PID，不匹配开发版或其他外部进程。 */
pub(crate) fn find_matching_sidecar_pids(
    entries: &[ProcessEntry],
    candidate_paths: &[String],
    current_pid: u32,
) -> Vec<u32> {
    if candidate_paths.is_empty() {
        return Vec::new();
    }
    entries
        .iter()
        .filter(|entry| {
            entry.pid > 1
                && entry.pid != current_pid
                && args_matches_binary(&entry.args, candidate_paths)
        })
        .map(|entry| entry.pid)
        .collect()
}

/** 查找当前 App 指定 sidecar 正在运行的引擎本体 PID。 */
pub(crate) async fn find_app_sidecar_pids(binary_name: &str) -> Vec<u32> {
    let candidates = sidecar_candidate_paths(binary_name);
    if candidates.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = list_processes().await else {
        return Vec::new();
    };
    find_matching_sidecar_pids(&entries, &candidates, std::process::id())
}

/** 判断当前 App 归属的指定 sidecar 引擎是否仍在运行。 */
pub(crate) async fn has_app_sidecar_process(binary_name: &str) -> bool {
    !find_app_sidecar_pids(binary_name).await.is_empty()
}

/** 汇总当前 App 全部残留 VPN 引擎名称与对应的清理 PID（引擎优先、`sudo` 包装在后）。 */
pub(crate) async fn find_app_residual_cleanup_targets(
    managed_root_pids: &[u32],
) -> (Vec<&'static str>, Vec<u32>) {
    let Ok(entries) = list_processes().await else {
        return (Vec::new(), Vec::new());
    };
    let current_pid = std::process::id();
    let mut names = Vec::new();
    let mut engine_pids = Vec::new();
    let mut wrapper_pids = Vec::new();
    let mut seen = HashSet::new();

    for binary_name in ["openfortivpn", "zju-connect"] {
        let candidates = sidecar_candidate_paths(binary_name);
        if find_matching_sidecar_pids(&entries, &candidates, current_pid).is_empty() {
            continue;
        }
        names.push(binary_name);
        let targets = collect_cleanup_targets(&entries, None, &candidates, true, current_pid);
        for pid in targets.engine_pids {
            if seen.insert(pid) {
                engine_pids.push(pid);
            }
        }
        for pid in targets.wrapper_pids {
            if seen.insert(pid) {
                wrapper_pids.push(pid);
            }
        }
    }

    for &root_pid in managed_root_pids {
        let targets = collect_cleanup_targets(&entries, Some(root_pid), &[], false, current_pid);
        for pid in targets.engine_pids {
            if seen.insert(pid) {
                engine_pids.push(pid);
            }
        }
        for pid in targets.wrapper_pids {
            if seen.insert(pid) {
                wrapper_pids.push(pid);
            }
        }
    }

    engine_pids.extend(wrapper_pids);
    (names, engine_pids)
}

/** 使用已验证的 sudo 凭据向一组 PID 发送信号。 */
async fn run_sudo_kill(sudo_password: &str, signal: &str, pids: &[u32]) -> bool {
    if pids.is_empty() {
        return false;
    }
    let pid_args: Vec<String> = pids.iter().map(u32::to_string).collect();
    let mut command = tokio::process::Command::new("/usr/bin/sudo");
    command
        .arg("-S")
        .arg("-p")
        .arg("")
        .arg("/bin/kill")
        .arg(signal)
        .args(&pid_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let Ok(mut child) = command.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin
            .write_all(format!("{sudo_password}\n").as_bytes())
            .await;
    }
    child
        .wait()
        .await
        .map(|status| status.success())
        .unwrap_or(false)
}

/** 合并历史追踪 PID 与当前快照中的同源存活进程，避免外层 `sudo` 先退出后漏杀引擎。 */
fn collect_remaining_alive_pids(
    entries: &[ProcessEntry],
    root_pid: Option<u32>,
    candidate_paths: &[String],
    include_app_residuals: bool,
    tracked_pids: &HashSet<u32>,
    current_pid: u32,
) -> CleanupTargets {
    let mut targets = collect_cleanup_targets(
        entries,
        root_pid,
        candidate_paths,
        include_app_residuals,
        current_pid,
    );
    let mut already_included: HashSet<u32> = targets.all_pids_ordered().into_iter().collect();

    for entry in entries {
        if entry.pid <= 1
            || entry.pid == current_pid
            || !tracked_pids.contains(&entry.pid)
            || already_included.contains(&entry.pid)
        {
            continue;
        }
        // 二次校验命令行归属，彻底避免极低概率 PID 复用误杀无关进程。
        let still_related = args_matches_binary(&entry.args, candidate_paths)
            || args_is_sudo_wrapper_for(&entry.args, candidate_paths);
        if !still_related {
            continue;
        }
        already_included.insert(entry.pid);
        if args_is_sudo_command(&entry.args) {
            targets.wrapper_pids.push(entry.pid);
        } else {
            targets.engine_pids.push(entry.pid);
        }
    }

    targets
}

/**
 * 优雅停止并兜底强杀当前 App 托管的 macOS sidecar 进程树。
 *
 * 1. 先向引擎本体发送 `SIGTERM`（若引擎尚未拉起则向包装 `sudo` 发 `SIGTERM`），
 *    避免先杀外层 `sudo` 导致内层会话和引擎脱离托管成为孤儿；
 * 2. 轮询等待最多 1.5 秒，全部退出即刻返回；
 * 3. 超时仍存活（例如弱网下 `openfortivpn` 阻塞于登出握手）时补发 `SIGKILL` 强制回收。
 */
pub(crate) async fn terminate_managed_sidecar(
    sudo_password: &str,
    root_pid: Option<u32>,
    binary_name: &str,
    include_app_residuals: bool,
) {
    let candidates = sidecar_candidate_paths(binary_name);
    let current_pid = std::process::id();

    let Ok(initial_entries) = list_processes().await else {
        return;
    };
    let initial_targets = collect_cleanup_targets(
        &initial_entries,
        root_pid,
        &candidates,
        include_app_residuals,
        current_pid,
    );
    if initial_targets.is_empty() {
        return;
    }

    let mut tracked_pids: HashSet<u32> = initial_targets.all_pids_ordered().into_iter().collect();

    // 先优雅通知引擎本体，让外层 sudo 随子进程自然回收；若仅存在包装进程则直接通知包装进程。
    let graceful_pids = if !initial_targets.engine_pids.is_empty() {
        &initial_targets.engine_pids
    } else {
        &initial_targets.wrapper_pids
    };
    let _ = run_sudo_kill(sudo_password, "-TERM", graceful_pids).await;

    let max_graceful_checks = (GRACEFUL_EXIT_TIMEOUT_MS / GRACEFUL_POLL_INTERVAL_MS).max(1);
    for _ in 0..max_graceful_checks {
        tokio::time::sleep(Duration::from_millis(GRACEFUL_POLL_INTERVAL_MS)).await;
        let Ok(entries) = list_processes().await else {
            continue;
        };
        let remaining = collect_remaining_alive_pids(
            &entries,
            root_pid,
            &candidates,
            include_app_residuals,
            &tracked_pids,
            current_pid,
        );
        if remaining.is_empty() {
            return;
        }
        tracked_pids.extend(remaining.all_pids_ordered());
    }

    // 优雅退出超时后，先强杀剩余引擎本体，再清理仍滞留的 sudo 包装进程。
    let Ok(entries) = list_processes().await else {
        return;
    };
    let remaining = collect_remaining_alive_pids(
        &entries,
        root_pid,
        &candidates,
        include_app_residuals,
        &tracked_pids,
        current_pid,
    );
    let force_pids = remaining.all_pids_ordered();
    if force_pids.is_empty() {
        return;
    }
    let _ = run_sudo_kill(sudo_password, "-KILL", &force_pids).await;

    let max_force_checks = (FORCE_KILL_WAIT_TIMEOUT_MS / FORCE_KILL_POLL_INTERVAL_MS).max(1);
    for _ in 0..max_force_checks {
        tokio::time::sleep(Duration::from_millis(FORCE_KILL_POLL_INTERVAL_MS)).await;
        let Ok(check_entries) = list_processes().await else {
            break;
        };
        let still_alive = collect_remaining_alive_pids(
            &check_entries,
            root_pid,
            &candidates,
            include_app_residuals,
            &tracked_pids,
            current_pid,
        );
        if still_alive.is_empty() {
            break;
        }
    }
}

/** 仅清理当前 App 遗留的指定 sidecar 进程，若无残留则立即返回不产生多余等待。 */
pub(crate) async fn terminate_app_sidecar(sudo_password: &str, binary_name: &str) {
    terminate_managed_sidecar(sudo_password, None, binary_name, true).await;
}

/** 沿进程树精准向当前 App 的目标 sidecar 引擎本体发送信号（如 `SIGUSR1` 快速重连）。 */
pub(crate) async fn signal_app_sidecar(
    sudo_password: &str,
    root_pid: Option<u32>,
    binary_name: &str,
    signal: &str,
) -> bool {
    let candidates = sidecar_candidate_paths(binary_name);
    if candidates.is_empty() {
        return false;
    }
    let Ok(entries) = list_processes().await else {
        return false;
    };
    let current_pid = std::process::id();
    let by_pid: HashMap<u32, &ProcessEntry> = entries.iter().map(|entry| (entry.pid, entry)).collect();

    let mut target_pids = Vec::new();
    if let Some(pid) = root_pid {
        for descendant_pid in collect_descendant_pids_post_order(&entries, pid, current_pid) {
            if by_pid
                .get(&descendant_pid)
                .is_some_and(|entry| args_matches_binary(&entry.args, &candidates))
            {
                target_pids.push(descendant_pid);
            }
        }
    }
    if target_pids.is_empty() {
        target_pids = find_matching_sidecar_pids(&entries, &candidates, current_pid);
    }
    if target_pids.is_empty() {
        return false;
    }

    run_sudo_kill(sudo_password, signal, &target_pids).await
}

/** 构造仅包含纯数字 PID 的两阶段（`SIGTERM -> SIGKILL`）管理员清理 shell 命令。 */
pub(crate) fn build_admin_kill_shell_command(pids: &[u32]) -> String {
    let pid_list = pids
        .iter()
        .filter(|&&pid| pid > 1)
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    if pid_list.is_empty() {
        return String::new();
    }
    format!(
        "/bin/kill -TERM {pid_list} >/dev/null 2>&1 || true; \
for _ in 1 2 3 4 5 6 7 8 9 10; do \
alive=0; \
for p in {pid_list}; do /bin/kill -0 \"$p\" >/dev/null 2>&1 && alive=1; done; \
[ \"$alive\" -eq 0 ] && break; \
/bin/sleep 0.15; \
done; \
/bin/kill -KILL {pid_list} >/dev/null 2>&1 || true"
    )
}

/** 构造 macOS 原生管理员提权清理 AppleScript；进程名仅接受白名单 sidecar 名。 */
pub(crate) fn build_admin_kill_applescript(pids: &[u32], process_names: &[&str]) -> String {
    let shell_command = build_admin_kill_shell_command(pids).replace('"', "\\\"");
    let safe_names = process_names
        .iter()
        .copied()
        .filter(|name| matches!(*name, "openfortivpn" | "zju-connect"))
        .collect::<Vec<_>>()
        .join("、");
    let display_names = if safe_names.is_empty() {
        "VPN"
    } else {
        &safe_names
    };
    let prompt = format!(
        "雨燕 SwiftVPN 检测到上次异常残留的 VPN 进程（{display_names}），需要管理员权限清理后才能继续。"
    );
    format!(
        "do shell script \"{shell_command}\" with administrator privileges with prompt \"{prompt}\""
    )
}

/** 判断 `osascript` 错误输出是否属于用户主动取消管理员授权。 */
pub(crate) fn is_osascript_user_canceled(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("user canceled") || lower.contains("(-128)") || stderr.contains("用户已取消")
}

/**
 * 在内存没有缓存 sudo 凭据但确有本 App 残留 root sidecar 时，
 * 通过 macOS 原生管理员授权弹窗（支持 Touch ID / 系统密码）一次性完成清理，打破更新与退出死锁。
 */
pub(crate) async fn terminate_pids_with_admin_prompt(
    pids: &[u32],
    process_names: &[&str],
) -> Result<(), String> {
    let valid_pids: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|&pid| pid > 1 && pid != std::process::id())
        .collect();
    if valid_pids.is_empty() {
        return Ok(());
    }

    let script = build_admin_kill_applescript(&valid_pids, process_names);
    let output = tokio::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|error| format!("拉起 macOS 管理员授权失败: {error}"))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let name_summary = process_names.join(", ");
    if is_osascript_user_canceled(&stderr) {
        return Err(format!(
            "已取消管理员授权，未能清理上次异常残留的 VPN 进程：{name_summary}"
        ));
    }
    Err(format!(
        "管理员清理残留 VPN 进程失败（{name_summary}）：{}",
        stderr.trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        args_is_sudo_wrapper_for, args_matches_binary, build_admin_kill_applescript,
        build_admin_kill_shell_command, collect_cleanup_targets,
        collect_descendant_pids_post_order, collect_remaining_alive_pids,
        find_matching_sidecar_pids, is_osascript_user_canceled, parse_ps_output, ProcessEntry,
    };
    use std::collections::HashSet;

    const PROD_FORTINET: &str = "/Applications/雨燕 SwiftVPN.app/Contents/MacOS/openfortivpn";
    const DEV_FORTINET: &str =
        "/Users/dev/yuyan-vpn/src-tauri/target/debug/openfortivpn";

    /** 验证解析 `ps` 输出时能完整保留包含中文与空格的可执行路径。 */
    #[test]
    fn parses_ps_output_with_spaces_in_app_path() {
        let sample = format!(
            "  42319     1 sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf\n\
             42336 42319 sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf\n\
             42337 42336 {PROD_FORTINET} -c /tmp/a.conf --persistent=3\n\
             11901  7768 Cursor Helper (Plugin): extension-host (user) openfortivpn [4-13]\n"
        );
        let parsed = parse_ps_output(&sample);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[2].pid, 42337);
        assert_eq!(parsed[2].ppid, 42336);
        assert!(parsed[2].args.starts_with(PROD_FORTINET));
    }

    /** 验证路径归属匹配仅命中当前 App 的 sidecar，隔离开发版与外部进程。 */
    #[test]
    fn isolates_app_sidecar_from_dev_and_unrelated_processes() {
        let candidates = vec![PROD_FORTINET.to_string()];
        let entries = vec![
            ProcessEntry {
                pid: 42319,
                ppid: 1,
                args: format!("sudo -S -p  /usr/bin/env {DEV_FORTINET} -c /tmp/dev.conf"),
            },
            ProcessEntry {
                pid: 42337,
                ppid: 42336,
                args: format!("{DEV_FORTINET} -c /tmp/dev.conf --persistent=3"),
            },
            ProcessEntry {
                pid: 51001,
                ppid: 51000,
                args: format!("{PROD_FORTINET} -c /tmp/prod.conf --persistent=3"),
            },
            ProcessEntry {
                pid: 51002,
                ppid: 1,
                args: format!("{PROD_FORTINET}-helper --version"),
            },
            ProcessEntry {
                pid: 11901,
                ppid: 7768,
                args: "Cursor Helper (Plugin): extension-host (user) openfortivpn".to_string(),
            },
        ];

        assert!(args_matches_binary(&entries[2].args, &candidates));
        assert!(!args_matches_binary(&entries[1].args, &candidates));
        assert!(!args_matches_binary(&entries[3].args, &candidates));
        assert!(!args_matches_binary(&entries[4].args, &candidates));
        assert_eq!(find_matching_sidecar_pids(&entries, &candidates, 99999), vec![51001]);
    }

    /** 验证 macOS `sudo use_pty` 两层包装下仍按“叶子引擎优先、sudo 在后”收集完整进程树。 */
    #[test]
    fn collects_sudo_pty_descendant_tree_leaf_first() {
        let candidates = vec![PROD_FORTINET.to_string()];
        let entries = vec![
            ProcessEntry {
                pid: 42319,
                ppid: 9000,
                args: format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf"),
            },
            ProcessEntry {
                pid: 42336,
                ppid: 42319,
                args: format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf"),
            },
            ProcessEntry {
                pid: 42337,
                ppid: 42336,
                args: format!("{PROD_FORTINET} -c /tmp/a.conf"),
            },
        ];

        assert_eq!(
            collect_descendant_pids_post_order(&entries, 42319, 9000),
            vec![42337, 42336, 42319]
        );
        let targets = collect_cleanup_targets(&entries, Some(42319), &candidates, false, 9000);
        assert_eq!(targets.engine_pids, vec![42337]);
        assert_eq!(targets.wrapper_pids, vec![42336, 42319]);
        assert_eq!(targets.all_pids_ordered(), vec![42337, 42336, 42319]);
    }

    /** 验证孤儿残留检测能一并定位同 App 引擎及其 `sudo` 包装祖先，且不波及 dev 进程。 */
    #[test]
    fn collects_orphan_residuals_and_their_sudo_wrappers_only_for_this_app() {
        let candidates = vec![PROD_FORTINET.to_string()];
        let entries = vec![
            ProcessEntry {
                pid: 42319,
                ppid: 1,
                args: format!("sudo -S -p  /usr/bin/env {DEV_FORTINET} -c /tmp/dev.conf"),
            },
            ProcessEntry {
                pid: 42337,
                ppid: 42319,
                args: format!("{DEV_FORTINET} -c /tmp/dev.conf"),
            },
            ProcessEntry {
                pid: 60001,
                ppid: 1,
                args: format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/prod.conf"),
            },
            ProcessEntry {
                pid: 60002,
                ppid: 60001,
                args: format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/prod.conf"),
            },
            ProcessEntry {
                pid: 60003,
                ppid: 60002,
                args: format!("{PROD_FORTINET} -c /tmp/prod.conf"),
            },
        ];

        assert!(args_is_sudo_wrapper_for(&entries[2].args, &candidates));
        assert!(!args_is_sudo_wrapper_for(&entries[0].args, &candidates));

        let targets = collect_cleanup_targets(&entries, None, &candidates, true, 99999);
        assert_eq!(targets.engine_pids, vec![60003]);
        assert_eq!(targets.wrapper_pids, vec![60002, 60001]);
    }

    /** 验证外层 sudo 先退出后仍能追踪已孤儿化的引擎，同时不会误杀被 OS 复用的无关 PID。 */
    #[test]
    fn tracks_orphaned_engine_after_sudo_exits_without_hitting_reused_pid() {
        let candidates = vec![PROD_FORTINET.to_string()];
        let tracked = HashSet::from([42337, 42336, 42319]);
        let entries_after_sudo_exit = vec![
            ProcessEntry {
                pid: 42337,
                ppid: 1,
                args: format!("{PROD_FORTINET} -c /tmp/prod.conf"),
            },
            ProcessEntry {
                pid: 42336,
                ppid: 1,
                args: "/bin/sleep 60".to_string(),
            },
        ];

        let remaining = collect_remaining_alive_pids(
            &entries_after_sudo_exit,
            Some(42319),
            &candidates,
            false,
            &tracked,
            9000,
        );
        assert_eq!(remaining.engine_pids, vec![42337]);
        assert!(remaining.wrapper_pids.is_empty());
    }

    /** 验证管理员提权脚本仅拼接纯数字 PID 与白名单进程名，并能识别取消状态。 */
    #[test]
    fn builds_safe_admin_kill_applescript_and_detects_cancel() {
        let shell = build_admin_kill_shell_command(&[42337, 42336, 1]);
        assert!(shell.contains("/bin/kill -TERM 42337 42336 >/dev/null"));
        assert!(shell.contains("/bin/kill -KILL 42337 42336 >/dev/null"));
        assert!(!shell.contains("42336 1"));
        assert!(build_admin_kill_shell_command(&[0, 1]).is_empty());

        let script = build_admin_kill_applescript(&[42337], &["openfortivpn", "injected\"cmd"]);
        assert!(script.contains("with administrator privileges"));
        assert!(script.contains("openfortivpn"));
        assert!(!script.contains("injected"));

        assert!(is_osascript_user_canceled("execution error: User canceled. (-128)"));
        assert!(!is_osascript_user_canceled("execution error: command not found"));
    }
}
