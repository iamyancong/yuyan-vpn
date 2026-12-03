#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::resolve_macos_sidecar;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/** macOS `proc_pidpath` 缓冲区最大字节数（对应 `<sys/proc_info.h>` 的 `PROC_PIDPATHINFO_MAXSIZE`）。 */
#[cfg(target_os = "macos")]
const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

#[cfg(target_os = "macos")]
extern "C" {
    fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, buffersize: u32) -> i32;
}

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
    pub executable_path: Option<String>,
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

/** 通过 macOS 内核 `proc_pidpath` 读取指定 PID 的真实可执行路径（UTF-8）。 */
#[cfg(target_os = "macos")]
fn query_executable_path(pid: u32) -> Option<String> {
    let Ok(pid_i32) = i32::try_from(pid) else {
        return None;
    };
    if pid_i32 <= 0 {
        return None;
    }
    let mut buffer = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `buffer` 是已分配的 `PROC_PIDPATHINFO_MAXSIZE` 字节可写缓冲区，传入有效指针与长度调用 macOS `proc_pidpath`。
    let length = unsafe {
        proc_pidpath(
            pid_i32,
            buffer.as_mut_ptr().cast::<std::ffi::c_void>(),
            buffer.len() as u32,
        )
    };
    if length <= 0 {
        return None;
    }
    let valid_len = (length as usize).min(buffer.len());
    let path = String::from_utf8_lossy(&buffer[..valid_len]).into_owned();
    (!path.is_empty()).then_some(path)
}

/** 非 macOS 平台（含 Linux 单元测试构建）不查询内核 `proc_pidpath`。 */
#[cfg(not(target_os = "macos"))]
fn query_executable_path(_pid: u32) -> Option<String> {
    None
}

/** 判断 `ps` 的 `stat` 或 `args` 字段是否表示已退出的僵尸进程。 */
fn is_zombie_process(stat: Option<&str>, args: &str) -> bool {
    stat.is_some_and(|value| value.starts_with('Z')) || args == "<defunct>"
}

/** 读取当前系统所有存活进程的 `(pid, ppid, args, executable_path)` 快照；自动过滤僵尸进程。 */
pub(crate) async fn list_processes() -> Result<Vec<ProcessEntry>, String> {
    let output = tokio::process::Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,ppid=,stat=,args="])
        .env("LC_ALL", "en_US.UTF-8")
        .env("LANG", "en_US.UTF-8")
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

    let mut entries = parse_ps_with_stat_output(&String::from_utf8_lossy(&output.stdout));
    for entry in &mut entries {
        entry.executable_path = query_executable_path(entry.pid);
    }
    Ok(entries)
}

/** 解析 `/bin/ps` 输出，可选解析 `stat` 列过滤僵尸进程并完整保留含空格路径。 */
fn parse_ps_lines(output: &str, with_stat_column: bool) -> Vec<ProcessEntry> {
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
        let after_ppid = after_pid[ppid_end..].trim_start();
        let (stat, args) = if with_stat_column {
            let Some(stat_end) = after_ppid.find(char::is_whitespace) else {
                continue;
            };
            (
                Some(&after_ppid[..stat_end]),
                after_ppid[stat_end..].trim_start(),
            )
        } else {
            (None, after_ppid)
        };
        if args.is_empty() || is_zombie_process(stat, args) {
            continue;
        }
        entries.push(ProcessEntry {
            pid,
            ppid,
            args: args.to_string(),
            executable_path: None,
        });
    }
    entries
}

/** 解析 `/bin/ps -axww -o pid=,ppid=,stat=,args=` 输出，跳过僵尸进程并保留含空格路径。 */
pub(crate) fn parse_ps_with_stat_output(output: &str) -> Vec<ProcessEntry> {
    parse_ps_lines(output, true)
}

/** 解析 `/bin/ps -axww -o pid=,ppid=,args=` 输出，完整保留含空格的可执行路径并跳过 `<defunct>`。 */
#[cfg(test)]
pub(crate) fn parse_ps_output(output: &str) -> Vec<ProcessEntry> {
    parse_ps_lines(output, false)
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

/** 判断进程的可执行路径是否精确等于任一候选路径。 */
pub(crate) fn executable_path_matches(path: Option<&str>, candidate_paths: &[String]) -> bool {
    let Some(path) = path else {
        return false;
    };
    !path.is_empty()
        && candidate_paths
            .iter()
            .any(|candidate| !candidate.is_empty() && path == candidate)
}

/** 按连续非 ASCII 字符段切分候选路径，返回 ASCII 片段与每段对应的原始非 ASCII 子串。 */
fn split_ascii_segments(candidate: &str) -> (Vec<&str>, Vec<&str>) {
    let mut segments = Vec::new();
    let mut non_ascii_gaps = Vec::new();
    let mut seg_start = Some(0usize);
    let mut non_ascii_start: Option<usize> = None;

    for (idx, ch) in candidate.char_indices() {
        if ch.is_ascii() {
            if let Some(gap_start) = non_ascii_start.take() {
                non_ascii_gaps.push(&candidate[gap_start..idx]);
            }
            if seg_start.is_none() {
                seg_start = Some(idx);
            }
        } else {
            if let Some(start) = seg_start.take() {
                segments.push(&candidate[start..idx]);
            }
            if non_ascii_start.is_none() {
                non_ascii_start = Some(idx);
            }
        }
    }

    if let Some(start) = seg_start {
        segments.push(&candidate[start..]);
    } else {
        if let Some(gap_start) = non_ascii_start {
            non_ascii_gaps.push(&candidate[gap_start..]);
        }
        segments.push("");
    }
    (segments, non_ascii_gaps)
}

/** 按 macOS BSD `vis(3)` 在 C locale 下的规则编码非 ASCII 字节序列（兼容无反斜杠与带反斜杠变体）。 */
fn encode_bsd_vis_bytes(bytes: &[u8], with_leading_backslash: bool) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(4));
    for &b in bytes {
        let low = b & 0x7f;
        if low == 0x20 {
            out.push_str(&format!("\\{b:03o}"));
        } else if (0x21..=0x7e).contains(&low) {
            if with_leading_backslash {
                out.push('\\');
            }
            out.push_str("M-");
            out.push(low as char);
        } else if low == 0x7f {
            if with_leading_backslash {
                out.push('\\');
            }
            out.push_str("M^?");
        } else {
            if with_leading_backslash {
                out.push('\\');
            }
            out.push_str("M^");
            out.push((low + 0x40) as char);
        }
    }
    out
}

/** 按 `\ooo` 八进制字节转义格式编码非 ASCII 字节序列。 */
fn encode_octal_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(4));
    for &b in bytes {
        out.push_str(&format!("\\{b:03o}"));
    }
    out
}

/** 递归匹配单个非 ASCII 段的合法编码表示（精确 UTF-8、macOS BSD `vis(3)`、八进制 `\ooo`，以及可选的 `?` 占位符）及后续 ASCII 片段。 */
fn match_escaped_gaps(
    rest: &str,
    remaining_segments: &[&str],
    remaining_gaps: &[&str],
    allow_lossy_placeholders: bool,
) -> bool {
    let Some((&next_segment, tail_segments)) = remaining_segments.split_first() else {
        return rest.is_empty() || rest.starts_with(char::is_whitespace);
    };
    let Some((&orig_gap, tail_gaps)) = remaining_gaps.split_first() else {
        return false;
    };

    let continue_after = |after_gap: &str| -> bool {
        let Some(after) = after_gap.strip_prefix(next_segment) else {
            return false;
        };
        if tail_segments.is_empty() {
            after.is_empty() || after.starts_with(char::is_whitespace)
        } else {
            match_escaped_gaps(after, tail_segments, tail_gaps, allow_lossy_placeholders)
        }
    };

    if let Some(after_gap) = rest.strip_prefix(orig_gap) {
        if continue_after(after_gap) {
            return true;
        }
    }

    let bytes = orig_gap.as_bytes();
    for encoded in [
        encode_bsd_vis_bytes(bytes, false),
        encode_bsd_vis_bytes(bytes, true),
        encode_octal_bytes(bytes),
    ] {
        if let Some(after_gap) = rest.strip_prefix(encoded.as_str()) {
            if continue_after(after_gap) {
                return true;
            }
        }
    }

    if !allow_lossy_placeholders {
        return false;
    }

    let max_placeholder_chars = orig_gap.len().saturating_mul(4);
    let mut placeholder_count = 0usize;
    for (idx, ch) in rest.char_indices() {
        if ch != '?' && ch != '\u{FFFD}' {
            break;
        }
        placeholder_count += 1;
        if placeholder_count > max_placeholder_chars {
            break;
        }
        let end = idx + ch.len_utf8();
        if continue_after(&rest[end..]) {
            return true;
        }
    }

    false
}

/** 从文本开头按 C-locale 转义容忍规则匹配任一候选路径。 */
fn text_matches_escaped_candidate(
    text: &str,
    candidate_paths: &[String],
    allow_lossy_placeholders: bool,
) -> bool {
    candidate_paths.iter().any(|candidate| {
        if candidate.is_empty() {
            return false;
        }
        let (segments, non_ascii_gaps) = split_ascii_segments(candidate);
        let Some((&first, rest_segments)) = segments.split_first() else {
            return false;
        };
        let Some(rest) = text.strip_prefix(first) else {
            return false;
        };
        if rest_segments.is_empty() {
            rest.is_empty() || rest.starts_with(char::is_whitespace)
        } else {
            match_escaped_gaps(rest, rest_segments, &non_ascii_gaps, allow_lossy_placeholders)
        }
    })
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

/** 判断命令行是否匹配任一候选路径（容忍 C locale 下 `ps` 对非 ASCII 字符的转义）。 */
pub(crate) fn args_matches_escaped_candidate(args: &str, candidate_paths: &[String]) -> bool {
    text_matches_escaped_candidate(args.trim_start(), candidate_paths, true)
}

/**
 * 判断进程条目是否命中当前 App 的目标 sidecar。
 *
 * 优先核对内核 `proc_pidpath`；若因 firmlink、就地更新覆盖或路径形态差异未命中，
 * 仍允许通过无损命令行编码（精确 UTF-8、macOS BSD `vis(3)`、八进制 `\ooo`）兜底，
 * 仅在 `executable_path` 缺失时才启用有损 `?` 占位符，兼顾不漏杀与跨中文 App 隔离。
 */
pub(crate) fn entry_matches_sidecar(entry: &ProcessEntry, candidate_paths: &[String]) -> bool {
    if executable_path_matches(entry.executable_path.as_deref(), candidate_paths) {
        return true;
    }
    if args_matches_binary(&entry.args, candidate_paths)
        || text_matches_escaped_candidate(entry.args.trim_start(), candidate_paths, false)
    {
        return true;
    }
    entry.executable_path.is_none() && args_matches_escaped_candidate(&entry.args, candidate_paths)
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

/** 判断进程条目本身是否为 `sudo` 命令（命令行或真实可执行路径为 `/usr/bin/sudo`）。 */
fn entry_is_sudo_command(entry: &ProcessEntry) -> bool {
    args_is_sudo_command(&entry.args) || entry.executable_path.as_deref() == Some("/usr/bin/sudo")
}

/** 扫描参数中所有以空白开头的起点，检查是否包含精确候选路径。 */
fn args_contains_exact_candidate(args: &str, candidate_paths: &[String]) -> bool {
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

/** 扫描参数中所有以空白开头的起点，检查是否包含被转义的候选路径。 */
fn args_contains_escaped_candidate(args: &str, candidate_paths: &[String]) -> bool {
    let mut prev_was_whitespace = false;
    for (idx, ch) in args.char_indices() {
        if prev_was_whitespace
            && !ch.is_whitespace()
            && text_matches_escaped_candidate(&args[idx..], candidate_paths, true)
        {
            return true;
        }
        prev_was_whitespace = ch.is_whitespace();
    }
    false
}

/** 判断命令行是否为包裹了目标 sidecar 的 `sudo` 进程。 */
pub(crate) fn args_is_sudo_wrapper_for(args: &str, candidate_paths: &[String]) -> bool {
    args_is_sudo_command(args) && args_contains_exact_candidate(args, candidate_paths)
}

/** 判断进程条目是否为包裹目标 sidecar 的 `sudo` 进程（兼容转义路径与 `executable_path`）。 */
pub(crate) fn entry_is_sudo_wrapper_for(entry: &ProcessEntry, candidate_paths: &[String]) -> bool {
    args_is_sudo_wrapper_for(&entry.args, candidate_paths)
        || (entry_is_sudo_command(entry)
            && (args_contains_exact_candidate(&entry.args, candidate_paths)
                || args_contains_escaped_candidate(&entry.args, candidate_paths)))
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

    let push_sudo_ancestors = |start_ppid: u32,
                               ordered_candidates: &mut Vec<u32>,
                               seen: &mut HashSet<u32>| {
        let mut ancestor_pid = start_ppid;
        let mut depth = 0;
        while ancestor_pid > 1 && ancestor_pid != current_pid && depth < 6 {
            depth += 1;
            let Some(ancestor) = by_pid.get(&ancestor_pid) else {
                break;
            };
            if entry_is_sudo_command(ancestor) {
                if ancestor.pid > 1 && ancestor.pid != current_pid && seen.insert(ancestor.pid) {
                    ordered_candidates.push(ancestor.pid);
                }
                ancestor_pid = ancestor.ppid;
            } else {
                break;
            }
        }
    };

    if let Some(pid) = root_pid {
        for descendant_pid in collect_descendant_pids_post_order(entries, pid, current_pid) {
            if descendant_pid > 1 && descendant_pid != current_pid && seen.insert(descendant_pid) {
                ordered_candidates.push(descendant_pid);
            }
        }
    }

    if include_app_residuals && !candidate_paths.is_empty() {
        for entry in entries {
            if !entry_matches_sidecar(entry, candidate_paths) {
                continue;
            }
            for descendant_pid in collect_descendant_pids_post_order(entries, entry.pid, current_pid)
            {
                if descendant_pid > 1
                    && descendant_pid != current_pid
                    && seen.insert(descendant_pid)
                {
                    ordered_candidates.push(descendant_pid);
                }
            }
            push_sudo_ancestors(entry.ppid, &mut ordered_candidates, &mut seen);
        }

        // 兜底识别子进程已退出但仍滞留的孤立 `sudo` 包装进程。
        for entry in entries {
            if !entry_is_sudo_wrapper_for(entry, candidate_paths) {
                continue;
            }
            if entry.pid > 1 && entry.pid != current_pid && seen.insert(entry.pid) {
                ordered_candidates.push(entry.pid);
            }
            push_sudo_ancestors(entry.ppid, &mut ordered_candidates, &mut seen);
        }
    }

    let mut targets = CleanupTargets::default();
    for pid in ordered_candidates {
        let is_sudo_wrapper = by_pid
            .get(&pid)
            .is_some_and(|entry| entry_is_sudo_command(entry));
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
                && entry_matches_sidecar(entry, candidate_paths)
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

/** 使用已验证的 sudo 凭据向一组 PID 发送信号，失败时返回具体错误摘要。 */
async fn run_sudo_kill(sudo_password: &str, signal: &str, pids: &[u32]) -> Result<(), String> {
    if pids.is_empty() {
        return Ok(());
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
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|error| format!("启动 sudo /bin/kill 失败: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin
            .write_all(format!("{sudo_password}\n").as_bytes())
            .await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|error| format!("等待 sudo /bin/kill 退出失败: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.is_empty() {
            Err(format!("sudo /bin/kill {signal} 返回退出码 {:?}", output.status.code()))
        } else {
            Err(stderr)
        }
    }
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
        // 二次校验命令行或可执行路径归属，彻底避免极低概率 PID 复用误杀无关进程。
        let still_related = entry_matches_sidecar(entry, candidate_paths)
            || entry_is_sudo_wrapper_for(entry, candidate_paths);
        if !still_related {
            continue;
        }
        already_included.insert(entry.pid);
        if entry_is_sudo_command(entry) {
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
) -> Result<(), String> {
    let candidates = sidecar_candidate_paths(binary_name);
    let current_pid = std::process::id();

    let initial_targets = match list_processes().await {
        Ok(initial_entries) => collect_cleanup_targets(
            &initial_entries,
            root_pid,
            &candidates,
            include_app_residuals,
            current_pid,
        ),
        Err(error) => {
            eprintln!("[macos_process] 扫描进程列表失败，跳过额外残留枚举：{error}");
            match root_pid.filter(|&pid| pid > 1 && pid != current_pid) {
                Some(pid) => CleanupTargets {
                    engine_pids: Vec::new(),
                    wrapper_pids: vec![pid],
                },
                None => return Ok(()),
            }
        }
    };
    if initial_targets.is_empty() {
        return Ok(());
    }

    let mut last_known_remaining = initial_targets.all_pids_ordered();
    let mut tracked_pids: HashSet<u32> = last_known_remaining.iter().copied().collect();
    let mut last_kill_error: Option<String> = None;

    // 先优雅通知引擎本体，让外层 sudo 随子进程自然回收；若仅存在包装进程则直接通知包装进程。
    let graceful_pids = if !initial_targets.engine_pids.is_empty() {
        &initial_targets.engine_pids
    } else {
        &initial_targets.wrapper_pids
    };
    if let Err(error) = run_sudo_kill(sudo_password, "-TERM", graceful_pids).await {
        last_kill_error = Some(error);
    }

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
            return Ok(());
        }
        last_known_remaining = remaining.all_pids_ordered();
        tracked_pids.extend(last_known_remaining.iter().copied());
    }

    // 优雅退出超时后，先强杀剩余引擎本体，再清理仍滞留的 sudo 包装进程。
    let force_pids = match list_processes().await {
        Ok(entries) => {
            let remaining = collect_remaining_alive_pids(
                &entries,
                root_pid,
                &candidates,
                include_app_residuals,
                &tracked_pids,
                current_pid,
            );
            remaining.all_pids_ordered()
        }
        Err(error) => {
            eprintln!("[macos_process] 优雅退出后复查进程列表失败，按已知目标补发 SIGKILL：{error}");
            last_known_remaining
        }
    };
    if force_pids.is_empty() {
        return Ok(());
    }
    if let Err(error) = run_sudo_kill(sudo_password, "-KILL", &force_pids).await {
        last_kill_error = Some(error);
    }

    let mut confirmed_alive_after_force_kill = false;
    let mut last_still_alive = Vec::new();
    let max_force_checks = (FORCE_KILL_WAIT_TIMEOUT_MS / FORCE_KILL_POLL_INTERVAL_MS).max(1);
    for _ in 0..max_force_checks {
        tokio::time::sleep(Duration::from_millis(FORCE_KILL_POLL_INTERVAL_MS)).await;
        let Ok(check_entries) = list_processes().await else {
            continue;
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
            return Ok(());
        }
        confirmed_alive_after_force_kill = true;
        last_still_alive = still_alive.all_pids_ordered();
    }

    if !confirmed_alive_after_force_kill {
        eprintln!("[macos_process] SIGKILL 后无法复查进程列表，按降级放行处理");
        return Ok(());
    }

    let pid_summary = last_still_alive
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let detail = last_kill_error
        .as_deref()
        .filter(|error| !error.is_empty())
        .map(|error| format!("（{error}）"))
        .unwrap_or_default();
    Err(format!(
        "残留 {binary_name} 进程未能终止（PID: {pid_summary}）{detail}"
    ))
}

/** 仅清理当前 App 遗留的指定 sidecar 进程，若无残留则立即返回不产生多余等待。 */
pub(crate) async fn terminate_app_sidecar(
    sudo_password: &str,
    binary_name: &str,
) -> Result<(), String> {
    terminate_managed_sidecar(sudo_password, None, binary_name, true).await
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
                .is_some_and(|entry| entry_matches_sidecar(entry, &candidates))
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

    run_sudo_kill(sudo_password, signal, &target_pids)
        .await
        .is_ok()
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
        args_is_sudo_wrapper_for, args_matches_binary, args_matches_escaped_candidate,
        build_admin_kill_applescript, build_admin_kill_shell_command, collect_cleanup_targets,
        collect_descendant_pids_post_order, collect_remaining_alive_pids, entry_is_sudo_wrapper_for,
        entry_matches_sidecar, executable_path_matches, find_matching_sidecar_pids,
        is_osascript_user_canceled, parse_ps_output, parse_ps_with_stat_output, ProcessEntry,
    };
    use std::collections::HashSet;

    const PROD_FORTINET: &str = "/Applications/雨燕 SwiftVPN.app/Contents/MacOS/openfortivpn";
    const DEV_FORTINET: &str =
        "/Users/dev/yuyan-vpn/src-tauri/target/debug/openfortivpn";
    const PROD_ATRUST: &str = "/Applications/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect";
    const DEV_ATRUST: &str =
        "/Users/dev/yuyan-vpn/src-tauri/target/debug/zju-connect";

    /** 创建测试用进程快照条目。 */
    fn entry(
        pid: u32,
        ppid: u32,
        args: impl Into<String>,
        executable_path: Option<&str>,
    ) -> ProcessEntry {
        ProcessEntry {
            pid,
            ppid,
            args: args.into(),
            executable_path: executable_path.map(str::to_string),
        }
    }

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
        assert_eq!(parsed[2].executable_path, None);
    }

    /** 验证路径归属匹配仅命中当前 App 的 sidecar，隔离开发版与外部进程。 */
    #[test]
    fn isolates_app_sidecar_from_dev_and_unrelated_processes() {
        let candidates = vec![PROD_FORTINET.to_string()];
        let entries = vec![
            entry(
                42319,
                1,
                format!("sudo -S -p  /usr/bin/env {DEV_FORTINET} -c /tmp/dev.conf"),
                None,
            ),
            entry(
                42337,
                42336,
                format!("{DEV_FORTINET} -c /tmp/dev.conf --persistent=3"),
                None,
            ),
            entry(
                51001,
                51000,
                format!("{PROD_FORTINET} -c /tmp/prod.conf --persistent=3"),
                None,
            ),
            entry(
                51002,
                1,
                format!("{PROD_FORTINET}-helper --version"),
                None,
            ),
            entry(
                11901,
                7768,
                "Cursor Helper (Plugin): extension-host (user) openfortivpn",
                None,
            ),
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
            entry(
                42319,
                9000,
                format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf"),
                None,
            ),
            entry(
                42336,
                42319,
                format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/a.conf"),
                None,
            ),
            entry(
                42337,
                42336,
                format!("{PROD_FORTINET} -c /tmp/a.conf"),
                None,
            ),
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
            entry(
                42319,
                1,
                format!("sudo -S -p  /usr/bin/env {DEV_FORTINET} -c /tmp/dev.conf"),
                None,
            ),
            entry(
                42337,
                42319,
                format!("{DEV_FORTINET} -c /tmp/dev.conf"),
                None,
            ),
            entry(
                60001,
                1,
                format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/prod.conf"),
                None,
            ),
            entry(
                60002,
                60001,
                format!("sudo -S -p  /usr/bin/env {PROD_FORTINET} -c /tmp/prod.conf"),
                None,
            ),
            entry(
                60003,
                60002,
                format!("{PROD_FORTINET} -c /tmp/prod.conf"),
                None,
            ),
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
            entry(42337, 1, format!("{PROD_FORTINET} -c /tmp/prod.conf"), None),
            entry(42336, 1, "/bin/sleep 60", None),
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

    /** 验证 macOS 实测 4 组 C-locale 转义残留 + `proc_pidpath` 可完整回收 4 个引擎和 4 个 sudo，且引擎在前。 */
    #[test]
    fn collects_four_escaped_atrust_residual_groups_with_proc_pidpath() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let entries = vec![
            entry(
                56659,
                1,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-1",
                Some("/usr/bin/sudo"),
            ),
            entry(
                56660,
                56659,
                "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-1",
                Some(PROD_ATRUST),
            ),
            entry(
                59054,
                1,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/\\M-i\\M^[\\M-(\\M-g\\M^G\\M^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-2",
                Some("/usr/bin/sudo"),
            ),
            entry(
                59055,
                59054,
                "/Applications/\\M-i\\M^[\\M-(\\M-g\\M^G\\M^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-2",
                Some(PROD_ATRUST),
            ),
            entry(
                60829,
                500,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/\\351\\233\\250\\347\\207\\225 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-3",
                Some("/usr/bin/sudo"),
            ),
            entry(
                60830,
                60829,
                "/Applications/\\351\\233\\250\\347\\207\\225 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-3",
                Some(PROD_ATRUST),
            ),
            entry(
                62605,
                500,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-4",
                Some("/usr/bin/sudo"),
            ),
            entry(
                62606,
                62605,
                "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-4",
                Some(PROD_ATRUST),
            ),
        ];

        let targets = collect_cleanup_targets(&entries, None, &candidates, true, 99999);
        assert_eq!(targets.engine_pids, vec![56660, 59055, 60830, 62606]);
        assert_eq!(targets.wrapper_pids, vec![56659, 59054, 60829, 62605]);
        assert_eq!(
            targets.all_pids_ordered(),
            vec![56660, 59055, 60830, 62606, 56659, 59054, 60829, 62605]
        );
    }

    /** 验证无 `executable_path` 时仅靠三种转义 `args` 仍能命中目标进程树且不误杀无关进程。 */
    #[test]
    fn matches_escaped_args_without_executable_path_and_avoids_false_positives() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let entries = vec![
            entry(
                1001,
                1,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-1",
                None,
            ),
            entry(
                1002,
                1001,
                "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-1",
                None,
            ),
            entry(
                1003,
                1,
                "/Applications/\\M-i\\M^[\\M-(\\M-g\\M^G\\M^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-2",
                None,
            ),
            entry(
                1004,
                1,
                "/Applications/\\351\\233\\250\\347\\207\\225 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-3",
                None,
            ),
            // 不误杀样本
            entry(2001, 1, format!("{DEV_ATRUST} -config /tmp/dev"), Some(DEV_ATRUST)),
            entry(
                2002,
                1,
                "/Applications/Other.app/Contents/MacOS/zju-connect -config /tmp/other",
                Some("/Applications/Other.app/Contents/MacOS/zju-connect"),
            ),
            entry(
                2003,
                1,
                "/Applications/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect-helper --daemon",
                Some("/Applications/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect-helper"),
            ),
            entry(2004, 1, "sudo -S /bin/ls", Some("/usr/bin/sudo")),
            entry(
                2005,
                1,
                format!("sudo vim {PROD_ATRUST}.log"),
                Some("/usr/bin/sudo"),
            ),
            entry(
                2006,
                1,
                format!("grep {PROD_ATRUST}"),
                Some("/usr/bin/grep"),
            ),
        ];

        assert_eq!(
            find_matching_sidecar_pids(&entries, &candidates, 99999),
            vec![1002, 1003, 1004]
        );
        let targets = collect_cleanup_targets(&entries, None, &candidates, true, 99999);
        assert_eq!(targets.engine_pids, vec![1002, 1003, 1004]);
        assert_eq!(targets.wrapper_pids, vec![1001]);
    }

    /** 验证子进程已退出时，转义 `args` 的孤立 `sudo` 包装进程仍能被清理逻辑识别。 */
    #[test]
    fn collects_orphaned_sudo_wrapper_with_escaped_args() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let entries = vec![
            entry(
                7001,
                1,
                "sudo -S PATH=/Users/u/Library/Application Support/yuyan:/usr/bin /Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-9",
                None,
            ),
            entry(7002, 1, "sudo -S /bin/ls", Some("/usr/bin/sudo")),
        ];

        assert!(entry_is_sudo_wrapper_for(&entries[0], &candidates));
        assert!(!entry_is_sudo_wrapper_for(&entries[1], &candidates));

        let targets = collect_cleanup_targets(&entries, None, &candidates, true, 99999);
        assert!(targets.engine_pids.is_empty());
        assert_eq!(targets.wrapper_pids, vec![7001]);
    }

    /** 验证当 `sudo` 自身 `args` 被截断不可读时，只要子进程通过 `executable_path` 命中仍能向上识别父 `sudo`。 */
    #[test]
    fn collects_parent_sudo_via_child_executable_path_even_when_sudo_args_truncated() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let entries = vec![
            entry(8001, 1, "sudo -S PATH=??? ...", Some("/usr/bin/sudo")),
            entry(8002, 8001, "zju-connect -config /tmp/truncated", Some(PROD_ATRUST)),
        ];

        assert!(executable_path_matches(
            entries[1].executable_path.as_deref(),
            &candidates
        ));
        assert!(entry_matches_sidecar(&entries[1], &candidates));

        let targets = collect_cleanup_targets(&entries, None, &candidates, true, 99999);
        assert_eq!(targets.engine_pids, vec![8002]);
        assert_eq!(targets.wrapper_pids, vec![8001]);
    }

    /** 验证 `args_matches_escaped_candidate` 对后缀、空 gap、含空白 gap 等边界条件。 */
    #[test]
    fn validates_escaped_candidate_matching_boundaries() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let ascii_candidates = vec![DEV_ATRUST.to_string()];

        // 正常匹配（末尾为空或空白分隔参数）
        assert!(args_matches_escaped_candidate(
            "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect",
            &candidates
        ));
        // Linux procps 在 C locale 下逐字节输出 6 个 `?`（“雨燕”共 6 个 UTF-8 字节）
        assert!(args_matches_escaped_candidate(
            "/Applications/?????? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &candidates
        ));
        assert!(args_matches_escaped_candidate(
            "  /Applications/\\351\\233\\250\\347\\207\\225 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &candidates
        ));

        // 前缀相同但后缀多字符：不能误匹配
        assert!(!args_matches_escaped_candidate(
            "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect-helper",
            &candidates
        ));
        assert!(!args_matches_escaped_candidate(
            "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect.bak",
            &candidates
        ));

        // 空 gap：不能匹配
        assert!(!args_matches_escaped_candidate(
            "/Applications/ SwiftVPN.app/Contents/MacOS/zju-connect",
            &candidates
        ));

        // gap 含空白或路径分隔符 `/`：不能匹配
        assert!(!args_matches_escaped_candidate(
            "/Applications/?? extra SwiftVPN.app/Contents/MacOS/zju-connect",
            &candidates
        ));
        assert!(!args_matches_escaped_candidate(
            "/Applications/??\tSwiftVPN.app/Contents/MacOS/zju-connect",
            &candidates
        ));
        assert!(!args_matches_escaped_candidate(
            "/Applications/Foo/Bar SwiftVPN.app/Contents/MacOS/zju-connect",
            &candidates
        ));
        assert!(!entry_is_sudo_wrapper_for(
            &entry(
                9001,
                1,
                "sudo -S /Applications/Foo/Bar SwiftVPN.app/Contents/MacOS/zju-connect",
                None,
            ),
            &candidates
        ));

        // gap 超过对应非 ASCII 段 UTF-8 字节数 * 4（“雨燕”为 6 字节，上限 24，25 个 `?` 不命中）
        assert!(args_matches_escaped_candidate(
            &format!(
                "/Applications/{} SwiftVPN.app/Contents/MacOS/zju-connect",
                "?".repeat(24)
            ),
            &candidates
        ));
        assert!(!args_matches_escaped_candidate(
            &format!(
                "/Applications/{} SwiftVPN.app/Contents/MacOS/zju-connect",
                "?".repeat(25)
            ),
            &candidates
        ));

        // 纯 ASCII 退化语义与 args_matches_binary 一致
        assert!(args_matches_escaped_candidate(
            &format!("{DEV_ATRUST} -config /tmp/dev"),
            &ascii_candidates
        ));
        assert!(!args_matches_escaped_candidate(
            &format!("{DEV_ATRUST}-extra -config /tmp/dev"),
            &ascii_candidates
        ));
    }

    /** 验证二次存活复查对已复用 PID（如 `/usr/bin/vim`）不误杀，同时保留转义命令行与内核路径命中的引擎。 */
    #[test]
    fn collect_remaining_alive_pids_skips_reused_vim_pid_and_keeps_escaped_engine() {
        let candidates = vec![PROD_ATRUST.to_string()];
        let tracked = HashSet::from([56659, 56660]);
        let entries = vec![
            entry(
                56659,
                1,
                "vim /tmp/notes.txt",
                Some("/usr/bin/vim"),
            ),
            entry(
                56660,
                1,
                "/Applications/?????? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/atrust-config-1",
                Some(PROD_ATRUST),
            ),
        ];

        let remaining =
            collect_remaining_alive_pids(&entries, None, &candidates, false, &tracked, 99999);
        assert_eq!(remaining.engine_pids, vec![56660]);
        assert!(remaining.wrapper_pids.is_empty());
    }

    /** 验证带 `stat` 列的 `ps` 解析会跳过僵尸进程（`Z` / `Z+` / `<defunct>`），避免断开时无谓等待 2 秒。 */
    #[test]
    fn skips_zombie_processes_in_ps_output() {
        let sample = format!(
            "  56659 55712 Z+   <defunct>\n\
               56660 56659 Z    (zju-connect)\n\
               59054 55712 S    sudo -S {PROD_ATRUST} -config /tmp/a\n\
               59055 59054 SNs  {PROD_ATRUST} -config /tmp/a\n"
        );
        let parsed = parse_ps_with_stat_output(&sample);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].pid, 59054);
        assert_eq!(parsed[1].pid, 59055);

        let defunct_only = "  78898 78897 <defunct>\n  78899 1 /bin/sleep 1\n";
        let parsed_legacy = parse_ps_output(defunct_only);
        assert_eq!(parsed_legacy.len(), 1);
        assert_eq!(parsed_legacy[0].pid, 78899);
    }

    /** 验证真实 macOS BSD `vis(3)` 转义（含无反斜杠 `M-i` 与字节 `0xAF` 的 `M-/`）均可精确命中，同时继续拒绝跨目录误匹配。 */
    #[test]
    fn matches_real_macos_bsd_vis_escaped_paths_including_meta_slash() {
        let candidates = vec![PROD_ATRUST.to_string()];
        // 真实 macOS C locale 下 `/Applications/雨燕 SwiftVPN.app/...` 的 ps 输出
        assert!(args_matches_escaped_candidate(
            "/Applications/M-iM^[M-(M-gM^GM^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &candidates
        ));
        assert!(entry_is_sudo_wrapper_for(
            &entry(
                56659,
                55712,
                "sudo -S PATH=/tmp:/usr/bin /Applications/M-iM^[M-(M-gM^GM^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
                Some("/usr/bin/sudo"),
            ),
            &candidates
        ));

        // 含 UTF-8 字节 `0xAF`（如「试」`E8 AF 95` -> `M-hM-/M^U`）的真实 macOS C locale 输出
        let chinese_candidates = vec![
            "/Applications/测试加雨燕 SwiftVPN.app/Contents/MacOS/zju-connect".to_string(),
        ];
        assert!(args_matches_escaped_candidate(
            "/Applications/M-fM-5M^KM-hM-/M^UM-eM^J\\240M-iM^[M-(M-gM^GM^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &chinese_candidates
        ));
        assert!(!args_matches_escaped_candidate(
            "/Applications/Foo/Bar SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &chinese_candidates
        ));
        // 同目录下其他 ASCII 或其他中文命名的 App 绝不可误匹配（防止跨 App 误杀）
        assert!(!args_matches_escaped_candidate(
            "/Applications/Other SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &candidates
        ));
        assert!(!args_matches_escaped_candidate(
            "/Applications/张三 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
            &candidates
        ));
        assert!(!entry_is_sudo_wrapper_for(
            &entry(
                56699,
                1,
                "sudo -S /Applications/Other SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
                Some("/usr/bin/sudo"),
            ),
            &candidates
        ));

        // 即使 `proc_pidpath` 因 firmlink 或就地更新覆盖返回了不同路径形态，无损 args（UTF-8 / BSD vis）仍应命中不漏杀
        assert!(entry_matches_sidecar(
            &entry(
                56700,
                1,
                "/Applications/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
                Some("/System/Volumes/Data/Applications/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect"),
            ),
            &candidates
        ));
        assert!(entry_matches_sidecar(
            &entry(
                56701,
                1,
                "/Applications/M-iM^[M-(M-gM^GM^U SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/a",
                Some("/.Trash/雨燕 SwiftVPN.app/Contents/MacOS/zju-connect"),
            ),
            &candidates
        ));
        // 若 `proc_pidpath` 明确指向另一款同结构中文 App，即使 `args` 退化为有损 `??` 也绝不可误杀
        assert!(!entry_matches_sidecar(
            &entry(
                56702,
                1,
                "/Applications/?? SwiftVPN.app/Contents/MacOS/zju-connect -config /tmp/other",
                Some("/Applications/张三 SwiftVPN.app/Contents/MacOS/zju-connect"),
            ),
            &candidates
        ));
    }

    /** 在真实 macOS 内核上验证 `list_processes` 能通过 `proc_pidpath` 识别当前进程且自动过滤僵尸子进程。 */
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn live_list_processes_resolves_executable_path_and_skips_zombies() {
        let mut zombie = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("应能启动短暂测试子进程");
        let zombie_pid = zombie.id();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        let entries = super::list_processes()
            .await
            .expect("macOS list_processes 应成功返回");
        let _ = zombie.wait();

        let self_pid = std::process::id();
        let self_entry = entries
            .iter()
            .find(|item| item.pid == self_pid)
            .expect("应能查到当前测试进程");
        let expected_self_exe = std::env::current_exe()
            .expect("应能获取当前进程路径")
            .to_string_lossy()
            .into_owned();
        assert!(
            executable_path_matches(self_entry.executable_path.as_deref(), &[expected_self_exe]),
            "proc_pidpath 应返回当前测试进程真实路径: {:?}",
            self_entry.executable_path
        );
        assert!(
            !entries.iter().any(|item| item.pid == zombie_pid),
            "僵尸子进程 PID {zombie_pid} 不应被当作存活进程返回"
        );
    }

    /** 在真实 macOS 内核上以含中文（含 0xAF 字节）和空格的 `.app` 路径启动子进程，验证精确识别与跨目录隔离。 */
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn live_detects_chinese_app_bundle_sidecar_and_isolates_other_app() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!(
            "yuyan-macos-process-live-{}-{nonce}",
            std::process::id()
        ));
        let target_dir = base_dir
            .join("测试雨燕 SwiftVPN.app")
            .join("Contents")
            .join("MacOS");
        let other_dir = base_dir
            .join("Other SwiftVPN.app")
            .join("Contents")
            .join("MacOS");
        std::fs::create_dir_all(&target_dir).expect("应能创建目标中文 App 目录");
        std::fs::create_dir_all(&other_dir).expect("应能创建对照 App 目录");

        // 不能复制 `/bin/sleep`：它是 x86_64 + arm64e 的 Apple 平台二进制，复制并 ad-hoc 重签后
        // 在 Apple Silicon 上会被内核以 "preview arm64e ABI" 为由直接 SIGKILL（macos-15 aarch64 CI 上实测），
        // 进程立刻变僵尸被过滤，`list_processes` 自然找不到。这里用本机 `cc` 编译一个原生架构的休眠程序。
        let helper_src = base_dir.join("sleeper.c");
        let helper_bin = base_dir.join("sleeper");
        std::fs::write(
            &helper_src,
            "#include <unistd.h>\nint main(void) { sleep(30); return 0; }\n",
        )
        .expect("应能写入休眠测试程序源码");
        let compile_status = std::process::Command::new("/usr/bin/cc")
            .arg(&helper_src)
            .arg("-o")
            .arg(&helper_bin)
            .status()
            .expect("应能调用 /usr/bin/cc 编译原生休眠测试程序");
        assert!(compile_status.success(), "编译休眠测试程序失败");

        let target_bin = target_dir.join("zju-connect");
        let other_bin = other_dir.join("zju-connect");
        std::fs::copy(&helper_bin, &target_bin).expect("应能复制休眠程序作为目标测试进程");
        std::fs::copy(&helper_bin, &other_bin).expect("应能复制休眠程序作为对照测试进程");
        for bin in [&target_bin, &other_bin] {
            let sign_status = std::process::Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(bin)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("macOS 应能对复制的测试二进制执行 ad-hoc 签名");
            assert!(sign_status.success());
        }

        let mut target_child = std::process::Command::new(&target_bin)
            .spawn()
            .expect("应能拉起中文路径测试进程");
        let mut other_child = std::process::Command::new(&other_bin)
            .spawn()
            .expect("应能拉起对照路径测试进程");
        let target_pid = target_child.id();
        let other_pid = other_child.id();
        // 先计算候选路径（包含 `/var -> /private/var` 规范路径），再在结束后删除临时目录。
        let candidates = super::collect_candidate_paths(&target_bin);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        // 先确认测试进程仍存活，避免被内核（签名/ABI 校验）杀掉时只得到含糊的“找不到进程”。
        for (name, child) in [("目标", &mut target_child), ("对照", &mut other_child)] {
            let status = child.try_wait().expect("应能查询测试子进程状态");
            assert!(status.is_none(), "{name}测试进程已提前退出: {status:?}");
        }

        let entries = super::list_processes()
            .await
            .expect("macOS list_processes 应成功返回");

        let _ = target_child.kill();
        let _ = target_child.wait();
        let _ = other_child.kill();
        let _ = other_child.wait();
        let _ = std::fs::remove_dir_all(&base_dir);

        let target_entry = entries
            .iter()
            .find(|item| item.pid == target_pid)
            .expect("应能在进程列表中找到中文路径测试进程");
        assert!(
            executable_path_matches(target_entry.executable_path.as_deref(), &candidates),
            "proc_pidpath 应返回真实中文路径: {:?}",
            target_entry.executable_path
        );
        assert!(
            args_matches_binary(&target_entry.args, &candidates),
            "LC_ALL=en_US.UTF-8 下 ps args 应保留真实中文路径: {:?}",
            target_entry.args
        );
        let matched = find_matching_sidecar_pids(&entries, &candidates, std::process::id());
        assert_eq!(matched, vec![target_pid]);
        assert!(!matched.contains(&other_pid));

        let targets = collect_cleanup_targets(&entries, None, &candidates, true, std::process::id());
        assert_eq!(targets.engine_pids, vec![target_pid]);
        assert!(!targets.all_pids_ordered().contains(&other_pid));
    }
}
