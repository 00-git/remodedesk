//! 设置页背后的两件系统操作（#34）：开机自启动、阻止休眠。

use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_SET_VALUE, REG_SZ,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "remodedesk";

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 开机自启动：写/删 HKCU 的 Run 项。
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    let path = wide(RUN_KEY);
    let name = wide(VALUE_NAME);
    let mut key = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(path.as_ptr()),
            Some(0),
            KEY_SET_VALUE,
            &mut key,
        )
    };
    if !opened.is_ok() {
        return Err(format!(
            "打开注册表 Run 项失败（错误码 {}）。标准用户身份下应可写；\
             若在受限令牌下运行（服务、沙箱），需要手工在 \
             HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 里加一项",
            opened.0
        ));
    }
    let result = unsafe {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| format!("取当前程序路径失败: {e}"))?;
            let quoted = wide(&format!("\"{}\"", exe.display()));
            let bytes = std::slice::from_raw_parts(
                quoted.as_ptr() as *const u8,
                quoted.len() * std::mem::size_of::<u16>(),
            );
            RegSetValueExW(key, PCWSTR(name.as_ptr()), Some(0), REG_SZ, Some(bytes))
        } else {
            RegDeleteValueW(key, PCWSTR(name.as_ptr()))
        }
    };
    unsafe {
        let _ = RegCloseKey(key);
    }
    if result.is_ok() {
        Ok(())
    } else {
        Err(format!("写入注册表失败（错误码 {}）", result.0))
    }
}

/// 防止电脑休眠：ES_CONTINUOUS + ES_SYSTEM_REQUIRED
pub fn prevent_sleep(enabled: bool) -> Result<(), String> {
    let flags = if enabled {
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    } else {
        ES_CONTINUOUS
    };
    let previous = unsafe { SetThreadExecutionState(flags) };
    if previous.0 == 0 {
        Err("设置休眠状态失败".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_flag_can_be_toggled() {
        // 只验证调用能成功；ES_CONTINUOUS 会立即复位，不影响系统
        assert!(prevent_sleep(true).is_ok());
        assert!(prevent_sleep(false).is_ok());
    }

    #[test]
    fn run_key_string_is_wide_and_terminated() {
        let w = wide("abc");
        assert_eq!(w.len(), 4);
        assert_eq!(w[3], 0);
    }
}
