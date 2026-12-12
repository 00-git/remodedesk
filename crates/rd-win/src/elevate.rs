//! UAC 提权相关的薄封装（#40）。
//!
//! 关键设计：**提权实例只回答"我是不是管理员"，不写任何业务文件**。
//! 这样 `access.json` 永远由普通权限进程写入，属主不变，
//! 不会出现"重设成功但之后改不动设置"的问题。

use std::path::PathBuf;

/// 当前进程是否已提权
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

pub fn self_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("取自身路径失败: {e}"))
}

/// 以管理员身份重新运行自己并等待退出码。
///
/// 用户取消 UAC 时返回 `Err("已取消")`，调用方据此提示"密码未重置"。
#[cfg(windows)]
pub fn runas_self_wait(args: &str) -> Result<i32, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

    let exe = self_exe()?;
    let file = wide(&exe.to_string_lossy());
    let params = wide(args);

    unsafe {
        let mut info = SHELLEXECUTEINFOW::default();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = PCWSTR(wide("runas").as_ptr());
        info.lpFile = PCWSTR(file.as_ptr());
        info.lpParameters = PCWSTR(params.as_ptr());
        info.nShow = 1; // SW_SHOWNORMAL

        if ShellExecuteExW(&mut info).is_err() {            let code = windows::Win32::Foundation::GetLastError();
            // 1223 = ERROR_CANCELLED：用户在 UAC 对话框点了"否"
            if code.0 == 1223 {
                return Err("已取消".into());
            }
            return Err(format!("提权失败: 错误码 {}", code.0));
        }
        if info.hProcess.is_invalid() {
            return Err("提权进程未启动".into());
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 0u32;
        GetExitCodeProcess(info.hProcess, &mut code).map_err(|e| format!("等待退出码失败: {e}"))?;
        let _ = CloseHandle(info.hProcess);
        Ok(code as i32)
    }
}

#[cfg(not(windows))]
pub fn runas_self_wait(_args: &str) -> Result<i32, String> {
    Err("只有 Windows 支持 UAC 提权".into())
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
