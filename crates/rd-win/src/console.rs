//! 控制台输入：读密码时关闭回显。
//!
//! 非交互环境（管道、重定向）没有 console handle，退回按行读取。

use std::io::{BufRead, Write};

/// 提示并读一个密码；读不到（EOF）返回 None
pub fn read_password(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let line = match read_hidden() {
        Some(l) => {
            println!();
            l
        }
        None => {
            // 没有控制台：直接按行读
            let mut s = String::new();
            std::io::stdin().lock().read_line(&mut s).ok()?;
            s
        }
    };
    let line = line.trim_end_matches(['\r', '\n']).to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

#[cfg(windows)]
fn read_hidden() -> Option<String> {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
        STD_INPUT_HANDLE,
    };
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE).ok()?;
        let mut mode = CONSOLE_MODE(0);
        if GetConsoleMode(handle, &mut mode).is_err() {
            return None;
        }
        let quiet = CONSOLE_MODE(mode.0 & !ENABLE_ECHO_INPUT.0);
        if SetConsoleMode(handle, quiet).is_err() {
            return None;
        }
        let mut s = String::new();
        let read = std::io::stdin().lock().read_line(&mut s).is_ok();
        let _ = SetConsoleMode(handle, mode);
        if read { Some(s) } else { None }
    }
}

#[cfg(not(windows))]
fn read_hidden() -> Option<String> {
    None
}
