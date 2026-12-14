//! Windows memory pressure and working-set management for the host and its main WebView.

#[cfg(target_os = "windows")]
struct VisibilityQueue {
    last: Option<bool>,
    pending: std::collections::VecDeque<bool>,
}

#[cfg(target_os = "windows")]
impl VisibilityQueue {
    const fn new() -> Self {
        Self {
            last: Some(true),
            pending: std::collections::VecDeque::new(),
        }
    }

    // Only the first transition schedules a drain. Later transitions share
    // that task, so runtime scheduling cannot reverse hide/restore events.
    fn enqueue(&mut self, visible: bool) -> bool {
        if self.last == Some(visible) {
            return false;
        }
        self.last = Some(visible);
        self.pending.push_back(visible);
        self.pending.len() == 1
    }
}

#[cfg(target_os = "windows")]
fn queue_main_visibility<R: tauri::Runtime>(app: tauri::AppHandle<R>, visible: bool) {
    use tauri::{Emitter, EventTarget};

    static QUEUE: std::sync::Mutex<VisibilityQueue> = std::sync::Mutex::new(VisibilityQueue::new());
    if !QUEUE.lock().unwrap().enqueue(visible) {
        return;
    }

    // Posting from a worker forces a new UI turn after Wry drops its lock.
    // Never hold the queue lock across a Tauri call.
    tauri::async_runtime::spawn(async move {
        let emitter = app.clone();
        if let Err(error) = app.run_on_main_thread(move || {
            let events = std::mem::take(&mut QUEUE.lock().unwrap().pending);
            for visible in events {
                if let Err(error) = emitter.emit_to(
                    EventTarget::webview_window("main"),
                    "main-window-content-visibility",
                    visible,
                ) {
                    super::logger::log_warn(&format!(
                        "[Memory] Failed to emit main window visibility ({visible}): {error}"
                    ));
                }
            }
        }) {
            let mut queue = QUEUE.lock().unwrap();
            queue.pending.clear();
            queue.last = None;
            drop(queue);
            super::logger::log_warn(&format!(
                "[Memory] Failed to schedule main window visibility: {error}"
            ));
        }
    });
}

/// Lower the WebView2 memory target while the window is hidden or minimized.
/// The controller remains active for frontend timers that refresh account quotas.
#[cfg(target_os = "windows")]
pub(crate) fn sync_main_webview_memory_target<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    use tauri::Manager;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows::Win32::{
        Foundation::HWND,
        UI::WindowsAndMessaging::{IsIconic, IsWindowVisible},
    };
    use windows_core::Interface;

    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let Ok(handle) = window.hwnd() else {
        return;
    };
    let handle = handle.0 as isize;
    let app = app.clone();
    let _ = window.with_webview(move |webview| {
        // Query the native window on the WebView thread. A queued resize can be
        // processed after the user has already restored or hidden the window.
        let hwnd = HWND(handle as _);
        // SAFETY: hwnd is the native handle of the main window on this UI thread.
        let visible = unsafe { !IsIconic(hwnd).as_bool() && IsWindowVisible(hwnd).as_bool() };
        queue_main_visibility(app, visible);
        // SAFETY: Wry provides the live controller on its owning UI thread.
        unsafe {
            let (target, label) = if visible {
                (COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL, "normal")
            } else {
                (COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, "low")
            };
            let Ok(webview) = webview.controller().CoreWebView2() else {
                return;
            };
            // Older installed WebView2 runtimes may not expose this interface.
            let Ok(webview) = webview.cast::<ICoreWebView2_19>() else {
                return;
            };
            let mut current = COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL;
            if webview.MemoryUsageTargetLevel(&mut current).is_ok() && current != target {
                match webview.SetMemoryUsageTargetLevel(target) {
                    Ok(()) => super::logger::log_info(&format!(
                        "[Memory] Main WebView2 memory target: {label}"
                    )),
                    Err(error) => super::logger::log_warn(&format!(
                        "[Memory] Failed to set the main WebView2 memory target: {error}"
                    )),
                }
            }
        }
    });
}

/// Defer optional work before Windows exhausts system-wide commit capacity.
#[cfg(target_os = "windows")]
pub(crate) fn background_work_allowed() -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};

    static PAUSED: AtomicBool = AtomicBool::new(false);
    let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    let mut info = PERFORMANCE_INFORMATION {
        cb: size,
        ..Default::default()
    };
    // SAFETY: info is writable and size is the exact size of the Win32 structure.
    if unsafe { GetPerformanceInfo(&mut info, size) }.is_err() || info.PageSize == 0 {
        return !PAUSED.load(Ordering::Relaxed);
    }
    let remaining = info
        .CommitLimit
        .saturating_sub(info.CommitTotal)
        .saturating_mul(info.PageSize);
    let changed = PAUSED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |paused| {
        let next = pause_for_commit(remaining, paused);
        (next != paused).then_some(next)
    });
    match changed {
        Ok(false) => {
            super::logger::log_warn(
                "[Memory] Windows commit pressure: pausing optional background work",
            );
            false
        }
        Ok(true) => {
            super::logger::log_info(
                "[Memory] Windows commit recovered: resuming optional background work",
            );
            true
        }
        Err(paused) => !paused,
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn background_work_allowed() -> bool {
    true
}

#[cfg(target_os = "windows")]
fn pause_for_commit(remaining: usize, paused: bool) -> bool {
    const MIB: usize = 1024 * 1024;
    remaining < if paused { 512 * MIB } else { 256 * MIB }
}

/// Trim process working set when possible. Safe no-op on unsupported platforms.
pub fn trim_idle_process_memory() {
    #[cfg(target_os = "windows")]
    {
        windows_trim_working_set();
    }
    #[cfg(target_os = "macos")]
    {
        // No stable public API equivalent to EmptyWorkingSet; leave as no-op.
    }
    #[cfg(target_os = "linux")]
    {
        // Hint only — malloc_trim is glibc-specific and optional.
        // SAFETY: malloc_trim is a best-effort glibc extension.
        #[cfg(target_env = "gnu")]
        unsafe {
            extern "C" {
                fn malloc_trim(pad: usize) -> i32;
            }
            let _ = malloc_trim(0);
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_trim_working_set() {
    use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
    use windows::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: EmptyWorkingSet on current process is a documented best-effort API.
    unsafe {
        let handle = GetCurrentProcess();
        let _ = EmptyWorkingSet(handle);
    }
}

#[cfg(test)]
mod tests {
    use super::trim_idle_process_memory;

    #[cfg(target_os = "windows")]
    #[test]
    fn visibility_ignores_initial_and_repeated_states() {
        let mut queue = super::VisibilityQueue::new();
        assert!(!queue.enqueue(true));
        assert!(queue.enqueue(false));
        assert!(!queue.enqueue(false));
        assert_eq!(queue.pending.pop_front(), Some(false));
        assert!(!queue.enqueue(false));
        assert!(queue.enqueue(true));
        assert_eq!(queue.pending.pop_front(), Some(true));
        assert!(queue.pending.is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn rapid_visibility_changes_share_one_ordered_drain() {
        let mut queue = super::VisibilityQueue::new();
        assert!(queue.enqueue(false));
        for visible in [true, false, false, true] {
            assert!(!queue.enqueue(visible));
        }
        let batch = std::mem::take(&mut queue.pending);
        assert_eq!(batch, [false, true, false, true]);
        assert!(!queue.enqueue(true));
        assert!(queue.enqueue(false));
    }

    #[test]
    fn trim_idle_process_memory_does_not_panic() {
        trim_idle_process_memory();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn commit_pressure_pauses_and_requires_headroom_to_resume() {
        use super::pause_for_commit;

        let mib = 1024 * 1024;
        assert!(pause_for_commit(0, false));
        assert!(pause_for_commit(255 * mib, false));
        assert!(!pause_for_commit(256 * mib, false));
        assert!(pause_for_commit(300 * mib, true));
        assert!(!pause_for_commit(512 * mib, true));
    }
}
