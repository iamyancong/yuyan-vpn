#![cfg(target_os = "macos")]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;

/** macOS 路由报文头最小字节数（`rt_msghdr` 头部前 4 字节：msglen/version/type）。 */
const RTM_HEADER_PREFIX_LEN: usize = 4;
/** 认定发生真实系统休眠的硬件时钟差值阈值（秒）。 */
const SLEEP_GAP_THRESHOLD_SECS: u64 = 4;
/** 休眠时钟采样间隔；纯内存 syscall，几乎零开销。 */
const WAKE_POLL_INTERVAL: Duration = Duration::from_secs(2);

/** Darwin `net/route.h` 关键内核事件类型常量。 */
const RTM_ADD: u8 = 0x1;
const RTM_DELETE: u8 = 0x2;
const RTM_CHANGE: u8 = 0x4;
const RTM_NEWADDR: u8 = 0xc;
const RTM_DELADDR: u8 = 0xd;
const RTM_IFINFO: u8 = 0xe;

/** 由 macOS 内核事件驱动触发的系统网络与电源状态信号。 */
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemNetworkEvent {
    /** 内核路由表、接口状态或 IPv4 地址发生变更。 */
    RouteOrInterfaceChanged,
    /** 硬件时钟检测到系统刚从休眠/合盖中唤醒。 */
    SystemWokeFromSleep { sleep_secs: u64 },
}

/**
 * 读取 Darwin 双单调时钟快照（秒）：
 * - `CLOCK_MONOTONIC_RAW` 在系统休眠期间继续递增；
 * - `CLOCK_UPTIME_RAW` 在系统休眠期间暂停；
 * 两者差值的净增量即为精确硬件休眠时长，不受 NTP 校时或时区切换干扰。
 */
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DarwinClockSample {
    monotonic_secs: u64,
    uptime_secs: u64,
}

/** 采样当前 Darwin 硬件单调时钟与活跃运行时间。 */
fn sample_darwin_clocks() -> Option<DarwinClockSample> {
    let mut mono = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut uptime = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mono_ok = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut mono) == 0 };
    let uptime_ok = unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut uptime) == 0 };
    if mono_ok && uptime_ok && mono.tv_sec >= 0 && uptime.tv_sec >= 0 {
        Some(DarwinClockSample {
            monotonic_secs: mono.tv_sec as u64,
            uptime_secs: uptime.tv_sec as u64,
        })
    } else {
        None
    }
}

/** 计算相邻两次时钟采样之间新增的硬件休眠时长（秒）。 */
fn detect_sleep_gap_secs(previous: DarwinClockSample, current: DarwinClockSample) -> Option<u64> {
    let mono_delta = current.monotonic_secs.saturating_sub(previous.monotonic_secs);
    let uptime_delta = current.uptime_secs.saturating_sub(previous.uptime_secs);
    let sleep_delta = mono_delta.saturating_sub(uptime_delta);
    (sleep_delta >= SLEEP_GAP_THRESHOLD_SECS).then_some(sleep_delta)
}

/** 判断原始 `PF_ROUTE` 报文是否属于需要触发分流复核/切网检测的事件。 */
fn is_relevant_route_message(packet: &[u8]) -> bool {
    if packet.len() < RTM_HEADER_PREFIX_LEN {
        return false;
    }
    let msg_type = packet[3];
    matches!(
        msg_type,
        RTM_ADD | RTM_DELETE | RTM_CHANGE | RTM_NEWADDR | RTM_DELADDR | RTM_IFINFO
    )
}

/** 打开非阻塞 macOS `PF_ROUTE` 内核路由事件套接字。 */
fn open_pf_route_socket() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    Ok(owned)
}

/**
 * 启动事件驱动的 macOS 网络变更与休眠唤醒监听器。
 *
 * 返回接收端通道；调用方释放接收端后后台任务自动退出并关闭内核套接字，避免资源泄漏。
 */
pub fn spawn_network_event_watcher() -> mpsc::Receiver<SystemNetworkEvent> {
    let (tx, rx) = mpsc::channel(16);

    // 1. 硬件时钟休眠唤醒监听任务（0 外部进程，纯 syscall）
    let wake_tx = tx.clone();
    tokio::spawn(async move {
        let Some(mut last_sample) = sample_darwin_clocks() else {
            return;
        };
        let mut interval = tokio::time::interval(WAKE_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = wake_tx.closed() => return,
                _ = interval.tick() => {
                    if let Some(current) = sample_darwin_clocks() {
                        if let Some(sleep_secs) = detect_sleep_gap_secs(last_sample, current) {
                            let _ = wake_tx.try_send(SystemNetworkEvent::SystemWokeFromSleep { sleep_secs });
                        }
                        last_sample = current;
                    }
                }
            }
        }
    });

    // 2. 内核 PF_ROUTE 路由/网卡事件监听任务（毫秒级响应，空闲 0 CPU）
    tokio::spawn(async move {
        let Ok(fd) = open_pf_route_socket() else {
            return;
        };
        let Ok(async_fd) = AsyncFd::new(fd) else {
            return;
        };
        let mut buffer = [0u8; 4096];

        loop {
            let mut guard = tokio::select! {
                _ = tx.closed() => return,
                ready = async_fd.readable() => match ready {
                    Ok(guard) => guard,
                    Err(_) => return,
                }
            };

            let mut relevant = false;
            loop {
                let n = unsafe {
                    libc::read(
                        async_fd.as_raw_fd(),
                        buffer.as_mut_ptr() as *mut libc::c_void,
                        buffer.len(),
                    )
                };
                if n > 0 {
                    if is_relevant_route_message(&buffer[..n as usize]) {
                        relevant = true;
                    }
                    continue;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                }
                return;
            }

            if relevant {
                let _ = tx.try_send(SystemNetworkEvent::RouteOrInterfaceChanged);
            }
        }
    });

    rx
}

#[cfg(test)]
mod tests {
    use super::{
        detect_sleep_gap_secs, is_relevant_route_message, open_pf_route_socket,
        sample_darwin_clocks, DarwinClockSample, RTM_ADD, RTM_IFINFO, RTM_NEWADDR,
    };

    /** 验证硬件时钟差值只在真实休眠达到阈值时触发唤醒事件，普通运行不误报。 */
    #[test]
    fn detects_sleep_delta_without_false_positives() {
        let before = DarwinClockSample {
            monotonic_secs: 1000,
            uptime_secs: 500,
        };
        let normal = DarwinClockSample {
            monotonic_secs: 1002,
            uptime_secs: 502,
        };
        let minor_jitter = DarwinClockSample {
            monotonic_secs: 1003,
            uptime_secs: 502,
        };
        let slept = DarwinClockSample {
            monotonic_secs: 1045,
            uptime_secs: 502,
        };

        assert_eq!(detect_sleep_gap_secs(before, normal), None);
        assert_eq!(detect_sleep_gap_secs(before, minor_jitter), None);
        assert_eq!(detect_sleep_gap_secs(before, slept), Some(43));
    }

    /** 验证只关注路由、地址和接口状态变化报文，忽略过短或无关报文。 */
    #[test]
    fn classifies_rtm_message_types() {
        assert!(!is_relevant_route_message(&[0, 0, 5]));
        assert!(is_relevant_route_message(&[0, 64, 5, RTM_ADD]));
        assert!(is_relevant_route_message(&[0, 64, 5, RTM_NEWADDR]));
        assert!(is_relevant_route_message(&[0, 64, 5, RTM_IFINFO]));
        assert!(!is_relevant_route_message(&[0, 64, 5, 0x05]));
    }

    /** 验证普通权限下可在 macOS 采样双时钟并打开非阻塞 PF_ROUTE 套接字。 */
    #[test]
    fn opens_macos_pf_route_socket_and_samples_clocks() {
        let sample = sample_darwin_clocks().expect("macOS 应能读取双单调时钟");
        assert!(sample.monotonic_secs >= sample.uptime_secs);
        let fd = open_pf_route_socket().expect("普通权限应能打开非阻塞 PF_ROUTE 套接字");
        drop(fd);
    }
}
