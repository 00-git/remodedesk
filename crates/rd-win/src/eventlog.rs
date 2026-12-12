//! Windows 事件日志（#40）。
//!
//! 本地 `security.log` 用户可以删；事件日志是完整性通道。
//! 事件源 `remodedesk` 需要安装时以管理员注册；没注册时写入会失败，
//! 调用方降级为只写本地日志。

/// 写一条警告事件；返回是否写成功
#[cfg(windows)]
pub fn report(message: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_WARNING_TYPE,
    };

    let source = wide("remodedesk");
    unsafe {
        let Ok(handle) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) else {
            return false;
        };
        let msg = wide(message);
        let strings = [PCWSTR(msg.as_ptr())];
        let ok = ReportEventW(
            handle,
            EVENTLOG_WARNING_TYPE,
            0,
            1,
            None,
            0,
            Some(&strings),
            None,
        )
        .is_ok();
        let _ = DeregisterEventSource(handle);
        ok
    }
}

#[cfg(not(windows))]
pub fn report(_message: &str) -> bool {
    false
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
