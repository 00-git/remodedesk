//! 电源管理：让被控端显示器保持唤醒。
//!
//! 显示器息屏（DPMS 关闭）后，DXGI Desktop Duplication 会返回 E_ACCESSDENIED，
//! 表现为"连上了但黑屏"。这不是锁屏导致的，仅仅是因为没有活动的显示输出。
//!
//! 处理办法两层：
//! 1. 进程运行期间持续声明 `ES_DISPLAY_REQUIRED`，系统不会关屏
//! 2. 如果启动时屏幕已经是关的，先模拟一次微小输入把屏唤醒，再重试采集

use windows::Win32::System::Power::EXECUTION_STATE;
use windows::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    mouse_event, MOUSEEVENTF_MOVE, MOUSEEVENTF_WHEEL,
};

/// 进程存活期间保持显示器和系统唤醒。返回是否成功。
pub fn keep_awake() -> bool {
    unsafe {
        let prev = SetThreadExecutionState(
            ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED,
        );
        prev != EXECUTION_STATE(0)
    }
}

/// 撤销上面的请求（退出时调用，让系统恢复正常节能行为）。
pub fn allow_sleep() {
    unsafe {
        let _ = SetThreadExecutionState(ES_CONTINUOUS);
    }
}

/// 把已经关闭的显示器踢醒。
///
/// Windows 没有"打开显示器"的公开 API，惯例做法是注入一次输入事件，
/// 让系统认为有用户活动。位移 0 的移动会被某些驱动忽略，所以走 1px 再回来。
pub fn wake_display() {
    unsafe {
        // 挪 1 像素再挪回来，位置不变但产生真实输入事件
        mouse_event(MOUSEEVENTF_MOVE, 1, 1, 0, 0);
        mouse_event(MOUSEEVENTF_MOVE, -1, -1, 0, 0);
        mouse_event(MOUSEEVENTF_WHEEL, 0, 0, 0, 0);
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
}

/// 强制桌面重绘一次。
///
/// 场景：被控端屏幕静止时，DXGI 一直不产生新帧，客户端连上后会一直黑屏
/// （我们为了规避首帧黑屏会丢掉第一帧，丢完就再也等不到帧）。
/// 用 RedrawWindow 让所有窗口重画一遍，制造一次真实的桌面更新。
pub fn force_redraw() {
    use windows::Win32::Graphics::Gdi::{RedrawWindow, RDW_ALLCHILDREN, RDW_INVALIDATE, RDW_UPDATENOW};
    unsafe {
        let _ = RedrawWindow(None, None, None, RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }
}