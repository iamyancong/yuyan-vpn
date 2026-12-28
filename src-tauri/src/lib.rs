use std::process::Command;
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use tauri::image::Image;
use tauri::{Emitter, Manager};

mod app_update;
mod tray;
mod vpn;

/** Windows 主程序在创建 WebView 前尝试进入无界面的 UAC helper 模式。 */
#[cfg(target_os = "windows")]
pub fn run_windows_vpn_helper_if_requested() -> bool {
    vpn::windows::run_helper_if_requested()
}

/** 暗色主题下的 App Dock 图标字节（已更新为全新的 C4D 液态玻璃图标且优化尺寸边距） */
const DARK_ICON: &[u8] = include_bytes!("../resources/yuyan_dark_clean.png");
/** 亮色主题下的 App Dock 图标字节（已更新为全新的 C4D 液态玻璃图标且优化尺寸边距） */
const LIGHT_ICON: &[u8] = include_bytes!("../resources/yuyan_light_clean.png");

/** 尚未开始安全退出。 */
const EXIT_PHASE_IDLE: u8 = 0;
/** 正在清理 VPN 与网络资源。 */
const EXIT_PHASE_CLEANING: u8 = 1;
/** 清理已完成，下一次退出事件可真正结束进程。 */
const EXIT_PHASE_READY: u8 = 2;

/** 协调重复退出事件，保证清理只执行一次且清理完成前不会结束 App。 */
#[derive(Clone, Default)]
struct SafeExitCoordinator {
    phase: Arc<AtomicU8>,
}

impl SafeExitCoordinator {
    /** 尝试取得本次安全退出清理的执行权。 */
    fn try_begin(&self) -> bool {
        self.phase
            .compare_exchange(
                EXIT_PHASE_IDLE,
                EXIT_PHASE_CLEANING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /** 判断 VPN 清理是否已经通过最终验收。 */
    fn is_ready(&self) -> bool {
        self.phase.load(Ordering::SeqCst) == EXIT_PHASE_READY
    }

    /** 标记清理成功，允许随后触发的退出事件结束 App。 */
    fn mark_ready(&self) {
        self.phase.store(EXIT_PHASE_READY, Ordering::SeqCst);
    }

    /** 清理失败后恢复空闲态，允许用户处理问题并再次退出。 */
    fn reset(&self) {
        self.phase.store(EXIT_PHASE_IDLE, Ordering::SeqCst);
    }
}

#[tauri::command]
fn change_app_icon(app_handle: tauri::AppHandle, is_dark: bool) -> Result<(), String> {
    let icon_bytes = if is_dark { DARK_ICON } else { LIGHT_ICON };

    #[cfg(target_os = "macos")]
    {
        set_macos_dock_icon(icon_bytes);
    }

    let img = Image::from_bytes(icon_bytes).map_err(|e| e.to_string())?;
    for window in app_handle.webview_windows().values() {
        let _ = window.set_icon(img.clone());
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn set_macos_dock_icon(png_bytes: &[u8]) {
    use cocoa::base::id;
    use objc::{msg_send, sel, sel_impl};

    unsafe {
        let ns_data: id = msg_send![objc::class!(NSData), dataWithBytes: png_bytes.as_ptr() length: png_bytes.len()];
        let ns_image_alloc: id = msg_send![objc::class!(NSImage), alloc];
        let ns_image: id = msg_send![ns_image_alloc, initWithData: ns_data];
        let shared_app: id = msg_send![objc::class!(NSApplication), sharedApplication];
        let _: () = msg_send![shared_app, setApplicationIconImage: ns_image];
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemInfo {
    app_version: String,
    tauri_version: String,
    os_info: String,
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[allow(non_snake_case)]
struct RtlOsVersionInfoW {
    dwOSVersionInfoSize: u32,
    dwMajorVersion: u32,
    dwMinorVersion: u32,
    dwBuildNumber: u32,
    dwPlatformId: u32,
    szCSDVersion: [u16; 128],
}

#[cfg(target_os = "windows")]
#[link(name = "ntdll")]
extern "system" {
    fn RtlGetVersion(version_info: *mut RtlOsVersionInfoW) -> i32;
}

#[cfg(target_os = "windows")]
fn get_windows_version_label() -> String {
    let mut version_info = RtlOsVersionInfoW {
        dwOSVersionInfoSize: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
        dwMajorVersion: 0,
        dwMinorVersion: 0,
        dwBuildNumber: 0,
        dwPlatformId: 0,
        szCSDVersion: [0; 128],
    };

    let status = unsafe { RtlGetVersion(&mut version_info) };
    if status >= 0 {
        format!(
            "Windows {}.{}.{}",
            version_info.dwMajorVersion, version_info.dwMinorVersion, version_info.dwBuildNumber
        )
    } else {
        "Windows Unknown".to_string()
    }
}

#[tauri::command]
fn get_system_info(app_handle: tauri::AppHandle) -> SystemInfo {
    let app_version = app_handle.package_info().version.to_string();

    #[cfg(target_os = "macos")]
    let os_version = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "Unknown".to_string());

    #[cfg(target_os = "windows")]
    let os_version = get_windows_version_label();

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let os_version = "Unknown".to_string();

    let os_info = format!(
        "{} ({} {})",
        os_version,
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    SystemInfo {
        app_version,
        tauri_version: tauri::VERSION.to_string(),
        os_info,
    }
}

#[tauri::command]
fn exit_app(app: tauri::AppHandle) {
    println!("🛑 收到退出指令，开始执行 VPN 安全清理...");
    app.exit(0);
}

/** 显示并聚焦主窗口，供前端全局托盘事件复用。 */
#[tauri::command]
fn show_main_window(app: tauri::AppHandle) {
    tray::show_main_window(&app);
}

/**
 * 校验允许在系统文件管理器中定位的路径。
 *
 * 仅允许已存在的绝对路径，且经 `canonicalize` 解析符号链接和 `..` 后必须位于允许的目录之下。
 */
fn validate_reveal_path(
    raw_path: &str,
    allowed_roots: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, String> {
    if raw_path.is_empty() {
        return Err("目标路径不能为空".to_string());
    }
    let input_path = std::path::Path::new(raw_path);
    if !input_path.is_absolute() {
        return Err("仅允许定位绝对路径".to_string());
    }
    if !input_path.exists() {
        return Err("目标路径不存在".to_string());
    }
    let canonical_target = std::fs::canonicalize(input_path)
        .map_err(|error| format!("解析目标路径失败: {error}"))?;

    let is_allowed = allowed_roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|canonical_root| canonical_target.starts_with(&canonical_root))
            .unwrap_or(false)
    });
    if !is_allowed {
        return Err("拒绝定位应用允许目录之外的路径".to_string());
    }

    Ok(canonical_target)
}

/** 收集文件管理器定位命令允许访问的受限根目录列表。 */
fn allowed_reveal_roots(app_handle: &tauri::AppHandle) -> Vec<std::path::PathBuf> {
    let mut roots = Vec::with_capacity(4);
    if let Ok(dir) = app_handle.path().app_config_dir() {
        roots.push(dir);
    }
    if let Ok(dir) = app_handle.path().app_data_dir() {
        roots.push(dir);
    }
    if let Ok(dir) = app_handle.path().app_log_dir() {
        roots.push(dir);
    }
    roots.push(std::env::temp_dir());
    roots
}

#[tauri::command]
fn reveal_in_file_manager(app_handle: tauri::AppHandle, path: String) -> Result<(), String> {
    let allowed_roots = allowed_reveal_roots(&app_handle);
    let canonical_path = validate_reveal_path(&path, &allowed_roots)?;
    println!("🔍 正在打开文件管理器定位文件: {}", canonical_path.display());

    #[cfg(target_os = "windows")]
    {
        let display_path = canonical_path.to_string_lossy();
        let explorer_path = display_path.strip_prefix(r"\\?\").unwrap_or(&display_path);
        Command::new("explorer.exe")
            .arg("/select,")
            .arg(explorer_path)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("-R")
            .arg(&canonical_path)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(parent) = canonical_path.parent() {
            Command::new("xdg-open")
                .arg(parent)
                .spawn()
                .map(|_| ())
                .map_err(|e| e.to_string())
        } else {
            Err("无效路径".to_string())
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vpn_manager = vpn::VpnManager::new();
    let safe_exit_manager = vpn_manager.clone();
    let safe_exit_coordinator = SafeExitCoordinator::default();
    #[cfg(target_os = "macos")]
    let network_recovery_manager = vpn_manager.clone();

    tauri::Builder::default()
        .manage(vpn_manager.clone())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if args.iter().any(|argument| argument == "--hidden") {
                return;
            }
            tray::show_main_window(app);
            let _ = app.emit("tray-navigate", serde_json::json!({ "path": "/dashboard" }));
        }))
        .invoke_handler(tauri::generate_handler![
            change_app_icon,
            app_update::check_app_update,
            app_update::download_app_update,
            app_update::install_app_update,
            app_update::dispose_app_update,
            app_update::prepare_app_update_install,
            app_update::cancel_app_update_install_preparation,
            exit_app,
            show_main_window,
            reveal_in_file_manager,
            get_system_info,
            vpn::save_vpn_config,
            vpn::load_vpn_config,
            vpn::verify_sudo_password,
            vpn::has_sudo_credentials,
            vpn::get_vpn_state,
            vpn::atrust::connect_atrust,
            vpn::atrust::disconnect_atrust,
            vpn::fortinet::connect_fortinet,
            vpn::fortinet::disconnect_fortinet,
            vpn::submit_vpn_mfa
        ])
        .on_window_event(|_window, event| {
            if let tauri::WindowEvent::CloseRequested { api: _api, .. } = event {
                if _window.label() == "main" {
                    _api.prevent_close();
                    let _ = _window.hide();
                }
            }
        })
        .on_menu_event(|app_handle, event| {
            let event_id = event.id().as_ref();
            if tray::handle_menu_event(app_handle, event_id) {
                return;
            }
            if event_id == "check-update" {
                let _ = app_handle.emit("menu-check-update", ());
            } else if event_id == "about-yuyan" {
                let _ = app_handle.emit("menu-about", ());
            }
        })
        .setup(move |_app| {
            tray::setup(_app)?;

            #[cfg(target_os = "macos")]
            tauri::async_runtime::spawn(vpn::maintain_idle_network_state(network_recovery_manager));

            #[cfg(target_os = "macos")]
            {
                use tauri::menu::{Menu, MenuItemBuilder};
                let app_handle = _app.handle();
                if let Ok(menu) = Menu::default(app_handle) {
                    if let Ok(items) = menu.items() {
                        if let Some(first_item) = items.first() {
                            if let Some(app_submenu) = first_item.as_submenu() {
                                let _ = app_submenu.remove_at(0);
                                if let Ok(about_item) = MenuItemBuilder::new("关于雨燕 SwiftVPN")
                                    .id("about-yuyan")
                                    .build(app_handle)
                                {
                                    let _ = app_submenu.insert(&about_item, 0);
                                }

                                if let Ok(check_update_item) = MenuItemBuilder::new("检查更新")
                                    .id("check-update")
                                    .build(app_handle)
                                {
                                    let _ = app_submenu.insert(&check_update_item, 1);
                                }
                            }
                        }
                    }
                    let _ = _app.set_menu(menu);
                }
            }

            if !tray::should_start_hidden() {
                tray::show_main_window(_app.handle());
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(move |app_handle, event| match event {
            tauri::RunEvent::ExitRequested { api, code, .. } => {
                if safe_exit_coordinator.is_ready() {
                    return;
                }

                api.prevent_exit();
                if !safe_exit_coordinator.try_begin() {
                    return;
                }

                let cleanup_app = app_handle.clone();
                let cleanup_manager = safe_exit_manager.clone();
                let cleanup_coordinator = safe_exit_coordinator.clone();
                tauri::async_runtime::spawn(async move {
                    let cleanup_result = tokio::time::timeout(
                        std::time::Duration::from_secs(60),
                        vpn::shutdown::shutdown_all_vpns(&cleanup_app, &cleanup_manager),
                    )
                    .await;

                    match cleanup_result {
                        Ok(Ok(())) => {
                            cleanup_coordinator.mark_ready();
                            cleanup_app.exit(code.unwrap_or(0));
                        }
                        Ok(Err(error)) => {
                            eprintln!("安全退出清理失败，已阻止 App 退出：{error}");
                            let _ = cleanup_app.emit(
                                "app-exit-cleanup-status",
                                vpn::shutdown::ShutdownStatusPayload {
                                    success: false,
                                    message: error,
                                },
                            );
                            cleanup_manager.cancel_shutdown();
                            cleanup_coordinator.reset();
                            if let Some(window) = cleanup_app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        }
                        Err(_) => {
                            let message = "VPN 安全清理超过 60 秒，已阻止 App 退出";
                            eprintln!("{message}");
                            let _ = cleanup_app.emit(
                                "app-exit-cleanup-status",
                                vpn::shutdown::ShutdownStatusPayload {
                                    success: false,
                                    message: message.to_string(),
                                },
                            );
                            cleanup_manager.cancel_shutdown();
                            cleanup_coordinator.reset();
                            if let Some(window) = cleanup_app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.unminimize();
                                let _ = window.set_focus();
                            }
                        }
                    }
                });
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } => {
                if !has_visible_windows {
                    if let Some(window) = app_handle.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
            _ => {}
        });
}

#[cfg(test)]
mod tests {
    use super::validate_reveal_path;

    /** 验证文件管理器定位仅放行允许目录内已存在的绝对路径，并拦截遍历、前缀混淆与外部符号链接。 */
    #[test]
    fn validates_reveal_in_file_manager_paths() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!(
            "yuyan-reveal-path-test-{}-{nonce}",
            std::process::id()
        ));
        let allowed_dir = base_dir.join("allowed");
        let sibling_prefix_dir = base_dir.join("allowed-evil");
        let nested_dir = allowed_dir.join("logs");
        std::fs::create_dir_all(&nested_dir).expect("应创建允许子目录");
        std::fs::create_dir_all(&sibling_prefix_dir).expect("应创建外部目录");

        let allowed_file = nested_dir.join("vpn.log");
        let outside_file = sibling_prefix_dir.join("secret.txt");
        std::fs::write(&allowed_file, "ok").expect("应创建允许目录内文件");
        std::fs::write(&outside_file, "secret").expect("应创建外部目录内文件");

        let roots = vec![allowed_dir.clone(), base_dir.join("nonexistent-root")];

        // 1. 允许目录内的已有文件与目录通过并返回规范路径
        let validated_file = validate_reveal_path(&allowed_file.to_string_lossy(), &roots)
            .expect("允许目录内的已有文件应通过");
        assert_eq!(
            validated_file,
            std::fs::canonicalize(&allowed_file).expect("应规范化允许文件")
        );
        assert!(validate_reveal_path(&nested_dir.to_string_lossy(), &roots).is_ok());

        // 2. 拒绝空路径、相对路径与不存在路径
        assert!(validate_reveal_path("", &roots).is_err());
        assert!(validate_reveal_path("Cargo.toml", &roots).is_err());
        assert!(
            validate_reveal_path(&allowed_dir.join("missing.log").to_string_lossy(), &roots)
                .is_err()
        );

        // 3. 拒绝外部目录（含共享字符串前缀的兄弟目录）与 `..` 目录遍历
        assert!(validate_reveal_path(&outside_file.to_string_lossy(), &roots).is_err());
        let traversal_path = allowed_dir
            .join("..")
            .join("allowed-evil")
            .join("secret.txt");
        assert!(validate_reveal_path(&traversal_path.to_string_lossy(), &roots).is_err());

        // 4. Unix 上拒绝指向允许目录外部的符号链接
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let escape_link = allowed_dir.join("escape-link.txt");
            symlink(&outside_file, &escape_link).expect("应创建外部符号链接");
            assert!(validate_reveal_path(&escape_link.to_string_lossy(), &roots).is_err());
        }

        std::fs::remove_dir_all(&base_dir).expect("应清理测试目录");
    }
}
