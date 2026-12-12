//! 极简主窗口（原生 Win32，不引入 any GUI 框架）。
//!
//! 第一版只做"启动器"：显示本机识别码，输入对方地址和配对码，
//! 点按钮起一个子进程（被控端 `rd send` / 控制端 `rd play`）。
//! 视频仍然是独立窗口，由播放器自己创建——这样 UI 和串流互不阻塞。
//!
//! 为什么不用 egui/tauri：本项目要求单文件零依赖，原生控件最省心，
//! 也不需要额外几十个 crate 和 WebView2。

use windows::core::{w, Result, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
use windows::Win32::UI::WindowsAndMessaging::*;

/// 找到本进程的顶层窗口句柄（Slint 的界面窗口），喂给 `rd play --parent`（#30）。
///
/// 用枚举而不是问 GUI 框架要：Slint 的 `WindowHandle` 不直接给 Win32 句柄，
/// 而这里要的只是"本进程那个可见的、有标题的顶层窗口"。
pub fn find_own_window() -> Option<isize> {
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
        let found = &mut *(lparam.0 as *mut Option<HWND>);
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == std::process::id() && IsWindowVisible(hwnd).as_bool() {
            let mut buf = [0u16; 256];
            let n = GetWindowTextW(hwnd, &mut buf);
            if n > 0 && found.is_none() {
                *found = Some(hwnd);
            }
        }
        windows::core::BOOL(1)
    }
    let mut found: Option<HWND> = None;
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut found as *mut _ as isize));
    }
    found.map(|h| h.0 as isize)
}

const ID_ADDR: usize = 1001;
const ID_CODE: usize = 1002;
const ID_BTN_CONNECT: usize = 1003;
const ID_BTN_HOST: usize = 1004;
const ID_LOG: usize = 1005;
/// 视频区：播放器作为子窗口嵌进来
const ID_VIDEO: usize = 1007;
/// 最近设备列表框
const ID_DEVICES: usize = 1008;
const ID_IDCODE: usize = 1006;

struct Ctx {
    /// 只在创建时用到的信息，构造完即可丢弃
    _reserved: (),
}

static mut CTX: Option<Ctx> = None;
/// 视频子窗口句柄（传给 `rd play --parent`）
static mut VIDEO_HWND: isize = 0;

/// 最小化本进程的界面窗口（自绘标题栏用）
pub fn minimize_window(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let _ = ShowWindow(hwnd, SW_MINIMIZE);
    }
}

/// 最大化 / 还原
pub fn toggle_maximize(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let maximized = IsZoomed(hwnd).as_bool();
        let _ = ShowWindow(hwnd, if maximized { SW_RESTORE } else { SW_MAXIMIZE });
    }
}

/// 关窗
pub fn close_window(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
    }
}

/// 按住自绘标题栏拖动窗口：把这一下伪装成系统标题栏的拖动
pub fn drag_window(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let _ = ReleaseCapture();
        let _ = SendMessageW(
            hwnd,
            WM_NCLBUTTONDOWN,
            Some(WPARAM(HTCAPTION as usize)),
            Some(LPARAM(0)),
        );
    }
}

/// 打开主窗口，阻塞到用户关闭。
pub fn run(device_id: String) -> Result<()> {
    unsafe {
        let hinst = GetModuleHandleW(None)?;
        let class = w!("remodedesk_main");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            lpszClassName: class,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: windows::Win32::Graphics::Gdi::CreateSolidBrush(
                windows::Win32::Foundation::COLORREF(0x00F5F5F5),
            ),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            w!("remodedesk"),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            520,
            420,
            None,
            None,
            Some(hinst.into()),
            None,
        )?;

        CTX = Some(Ctx { _reserved: () });

        // ---- 控件 ----
        make_static(hwnd, 16, 16, 480, 22, &format!("本机识别码：{device_id}"), ID_IDCODE);
        make_static(hwnd, 16, 52, 80, 22, "对方地址：", 0);
        make_edit(hwnd, 100, 50, 380, 26, ID_ADDR, "127.0.0.1:9000");
        make_static(hwnd, 16, 88, 80, 22, "配对码：", 0);
        make_edit(hwnd, 100, 86, 120, 26, ID_CODE, "");

        make_button(hwnd, 16, 128, 140, 34, "等待连接（被控端）", ID_BTN_CONNECT);
        make_button(hwnd, 172, 128, 140, 34, "连接对方（控制端）", ID_BTN_HOST);

        // 视频区：播放器以子窗口形式嵌进来，占窗口下半部分
        let video = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("STATIC"),
            w!("（连接后这里显示对方画面）"),
            WS_CHILD | WS_VISIBLE,
            16,
            176,
            486,
            140,
            Some(hwnd),
            Some(HMENU(ID_VIDEO as *mut _)),
            Some(HINSTANCE(
                GetModuleHandleW(None)
                    .map(|m| m.0)
                    .unwrap_or(std::ptr::null_mut()),
            )),
            None,
        )
        .ok();
        VIDEO_HWND = video.map(|v| v.0 as isize).unwrap_or(0);

        // 最近设备列表：选中一条就把地址填进输入框，省得手打
        let list = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("LISTBOX"),
            w!(""),
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(0x0020) | WINDOW_STYLE(0x0100), // WS_VSCROLL | LBS_NOTIFY
            16,
            176,
            486,
            54,
            Some(hwnd),
            Some(HMENU(ID_DEVICES as *mut _)),
            Some(HINSTANCE(
                GetModuleHandleW(None)
                    .map(|m| m.0)
                    .unwrap_or(std::ptr::null_mut()),
            )),
            None,
        )
        .ok();
        if let Some(l) = list {
            fill_device_list(l);
            // 默认选中第一条
            unsafe {
                SendMessageW(l, 0x0186, Some(WPARAM(0)), Some(LPARAM(0)));
            }
        }

        make_log(hwnd, 16, 328, 486, 110);

        let _ = ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

unsafe fn make_static(parent: HWND, x: i32, y: i32, w: i32, h: i32, text: &str, id: usize) { unsafe {
    let wide = to_wide(text);
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        w!("STATIC"),
        PCWSTR(wide.as_ptr()),
        WS_CHILD | WS_VISIBLE,
        x,
        y,
        w,
        h,
        Some(parent),
        Some(HMENU(id as *mut _)),
        Some(HINSTANCE(
            GetModuleHandleW(None).map(|m| m.0).unwrap_or(std::ptr::null_mut()),
        )),
        None,
    )
    .ok();
}}

unsafe fn make_edit(parent: HWND, x: i32, y: i32, w: i32, h: i32, id: usize, text: &str) { unsafe {
    let wide = to_wide(text);
    CreateWindowExW(
        WS_EX_CLIENTEDGE,
        w!("EDIT"),
        PCWSTR(wide.as_ptr()),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(0x0004), // ES_AUTOHSCROLL
        x,
        y,
        w,
        h,
        Some(parent),
        Some(HMENU(id as *mut _)),
        Some(HINSTANCE(
            GetModuleHandleW(None).map(|m| m.0).unwrap_or(std::ptr::null_mut()),
        )),
        None,
    )
    .ok();
}}

unsafe fn make_log(parent: HWND, x: i32, y: i32, w: i32, h: i32) { unsafe {
    CreateWindowExW(
        WS_EX_CLIENTEDGE,
        w!("EDIT"),
        w!(""),
        WS_CHILD
            | WS_VISIBLE
            | WINDOW_STYLE(0x0004) // ES_MULTILINE
            | WINDOW_STYLE(0x0008) // ES_AUTOVSCROLL
            | WINDOW_STYLE(0x0800), // ES_READONLY
        x,
        y,
        w,
        h,
        Some(parent),
        Some(HMENU(ID_LOG as *mut _)),
        Some(HINSTANCE(
            GetModuleHandleW(None).map(|m| m.0).unwrap_or(std::ptr::null_mut()),
        )),
        None,
    )
    .ok();
}}

unsafe fn make_button(parent: HWND, x: i32, y: i32, w: i32, h: i32, text: &str, id: usize) { unsafe {
    let wide = to_wide(text);
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        w!("BUTTON"),
        PCWSTR(wide.as_ptr()),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(0x0000_0001), // BS_DEFPUSHBUTTON
        x,
        y,
        w,
        h,
        Some(parent),
        Some(HMENU(id as *mut _)),
        Some(HINSTANCE(
            GetModuleHandleW(None).map(|m| m.0).unwrap_or(std::ptr::null_mut()),
        )),
        None,
    )
    .ok();
}}

unsafe fn get_text(hwnd: HWND, id: usize) -> String { unsafe {
    let h = GetDlgItem(Some(hwnd), id as i32).unwrap_or_default();
    let mut buf = [0u16; 512];
    let n = GetWindowTextW(h, &mut buf);
    String::from_utf16_lossy(&buf[..n as usize])
}}

unsafe fn append_log(hwnd: HWND, line: &str) { unsafe {
    let h = match GetDlgItem(Some(hwnd), ID_LOG as i32) {
        Ok(h) => h,
        Err(_) => return,
    };
    let mut cur = [0u16; 8192];
    let n = GetWindowTextW(h, &mut cur);
    let mut text = String::from_utf16_lossy(&cur[..n as usize]);
    if !text.is_empty() {
        text.push_str("\r\n");
    }
    text.push_str(line);
    let wide = to_wide(&text);
    SetWindowTextW(h, PCWSTR(wide.as_ptr())).ok();
    // 滚到底
    SendMessageW(h, 0x0115, Some(WPARAM(0)), Some(LPARAM(-1)));
}}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT { unsafe {
    match msg {
        WM_COMMAND => {
            let id = wparam.0 & 0xffff;
            match id {
                ID_BTN_CONNECT => {
                    let addr = get_text(hwnd, ID_ADDR);
                    let code = get_text(hwnd, ID_CODE);
                    if addr.trim().is_empty() {
                        append_log(hwnd, "请先填对方地址，例如 192.168.1.10:9000");
                        return LRESULT(0);
                    }
// 没填配对码就自动生成一个，写回输入框方便对方看
                    let mut code_now = get_text(hwnd, ID_CODE);
                    if code_now.trim().is_empty() {
                        code_now = gen_code();
                        set_text(hwnd, ID_CODE, &code_now);
                        append_log(hwnd, &format!("配对码 {code_now}（请告诉对方）"));
                    }
                    // 被控端：监听模式，端口从地址栏末尾取（空则 9000）
                    let listen_port = if addr.contains(':') {
                        addr.rsplit(':').next().unwrap_or("9000").to_string()
                    } else if addr.trim().is_empty() {
                        "9000".to_string()
                    } else {
                        addr.trim().to_string()
                    };
                    let mut args = vec![
                        "send".to_string(),
                        addr.trim().to_string(),
                        "--secure".to_string(),
                        "--listen".to_string(),
                        listen_port,
                        "--audio".to_string(),
                    ];
                    if !code.trim().is_empty() {
                        args.push("--code".to_string());
                        args.push(code.trim().to_string());
                    }
                    spawn_self(&args, hwnd);
                }
                ID_BTN_HOST => {
                    let code = get_text(hwnd, ID_CODE);
                    let addr_text = get_text(hwnd, ID_ADDR);
                    let connect_to = addr_text.trim().to_string();
                    if connect_to.is_empty() {
                        append_log(hwnd, "请先填对方地址，例如 192.168.1.10:9000");
                        return LRESULT(0);
                    }
                    // 本机接收端口交给系统分配
                    let port = "0".to_string();
                    let mut args = vec![
                        "play".to_string(),
                        port,
                        "--secure".to_string(),
                        "--audio".to_string(),
                        "--connect".to_string(),
                        connect_to,
                    ];
                    // 把视频嵌到主窗口里
                    let embedded = VIDEO_HWND;
                    if embedded != 0 {
                        args.push("--parent".to_string());
                        args.push(embedded.to_string());
                    }
                    if !code.trim().is_empty() {
                        args.push("--code".to_string());
                        args.push(code.trim().to_string());
                    }
                    spawn_self(&args, hwnd);
                }
                ID_DEVICES => {
                    // LBN_SELCHANGE = 1：选中的设备直接填进地址栏
                    if (wparam.0 >> 16) == 1 {
                        if let Ok(l) = GetDlgItem(Some(hwnd), ID_DEVICES as i32) {
                            if let Some(addr) = selected_addr(l) {
                                set_text(hwnd, ID_ADDR, &addr);
                                append_log(hwnd, &format!("已选中设备：{addr}"));
                            }
                        }
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}}

unsafe fn spawn_self(args: &[String], hwnd: HWND) { unsafe {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rd.exe"));
    match std::process::Command::new(&exe).args(args).spawn() {
        Ok(child) => {
            append_log(hwnd, &format!("已启动：rd {} (pid {})", args.join(" "), child.id()));
        }
        Err(e) => {
            append_log(hwnd, &format!("启动失败：{e}"));
        }
    }
}}

/// 生成 6 位配对码（时间纳秒低位，仅用于一次配对）
pub fn gen_code() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{:06}", (nanos as u64 % 900_000) + 100_000)
}

unsafe fn set_text(hwnd: HWND, id: usize, text: &str) { unsafe {
    if let Ok(h) = GetDlgItem(Some(hwnd), id as i32) {
        let wide = to_wide(text);
        SetWindowTextW(h, PCWSTR(wide.as_ptr())).ok();
    }
}}

/// 本机弹窗确认一次配对。
///
/// 为什么必须走 GUI：如果授权能由命令行完成，任何拿到 SSH（或能远程执行命令）
/// 的人都能把设备加进白名单，"物理在场"这道门就形同虚设。
pub fn confirm_pairing(device_id: &str, peer: &str) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_YESNO, IDYES};
    let text = format!(
        "有一台设备请求控制本机：\n\n识别码：{device_id}\n来源：{peer}\n\n只在你确实知道这台设备时才点「是」。"
    );
    let text_w = to_wide(&text);
    let cap = to_wide("远程桌面 - 授权请求");
    unsafe {
        let r = MessageBoxW(
            None,
            PCWSTR(text_w.as_ptr()),
            PCWSTR(cap.as_ptr()),
            MB_YESNO | MB_ICONWARNING,
        );
        r == IDYES
    }
}

/// 把最近连接过的设备填进列表框
unsafe fn fill_device_list(list: HWND) {
    let store = rd_core::devices::DeviceList::load();
    for e in store.recent() {
        let text = format!("{}  {}  {}", e.id, e.addr, e.name);
        let w = to_wide(&text);
        SendMessageW(
            list,
            0x0180, // LB_ADDSTRING
            Some(WPARAM(0)),
            Some(LPARAM(w.as_ptr() as isize)),
        );
    }
}

/// 取列表框里选中项的地址（第二段）
unsafe fn selected_addr(list: HWND) -> Option<String> {
    let idx = SendMessageW(list, 0x0188, Some(WPARAM(0)), Some(LPARAM(0))).0; // LB_GETCURSEL
    if idx < 0 {
        return None;
    }
    let mut buf = [0u16; 256];
    let n = SendMessageW(
        list,
        0x0189, // LB_GETTEXT
        Some(WPARAM(idx as usize)),
        Some(LPARAM(buf.as_mut_ptr() as isize)),
    )
    .0;
    if n <= 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    let mut parts = s.split_whitespace();
    let _id = parts.next()?;
    parts.next().map(|v| v.to_string())
}
