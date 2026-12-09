//! 閺堚偓鐏忓繑鎸遍弨鎯ф珤閿涙瓗DP 閺€鑸电ウ 閳?openh264 鏉烆垵袙 閳?GDI 娑撳﹤鐫嗛妴?
//!
//! 閻╊喚娈戦弰顖氬帥閹跺鈧矁鍏橀惇瀣煂鏉╂粎顏悽濠氭桨閵嗗秷绻栨稉顏堟４閻滎垱澧﹂柅姘モ偓鍌濊拫鐟?+ CPU 鏉烆剛鐖滄稉宥嗘Ц閺堚偓缂佸牆鑸伴幀渚婄礉
//! 閸氬酣娼版导姘床閹?Media Foundation / D3D11VA 绾兛娆㈢憴锝囩垳 + flip model 閸涘牏骞囬妴?

use std::ffi::c_void;

use openh264::decoder::Decoder;
use openh264::formats::YUVSource;
use windows::core::w;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateSolidBrush, DIB_RGB_COLORS, GetDC, ReleaseDC,
    SRCCOPY, StretchDIBits,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW, DispatchMessageW, MSG, PM_REMOVE,
    PeekMessageW, RegisterClassW, SW_SHOW, ShowWindow, TranslateMessage, WM_KEYDOWN, WM_QUIT,
    WNDCLASSW, WS_OVERLAPPEDWINDOW, WINDOW_EX_STYLE,
};

use std::sync::Mutex;

use rd_core::input::InputEvent;

/// 缁愭褰涘☉鍫熶紖缁捐法鈻奸弨鍫曟肠鏉堟挸鍙嗛敍灞煎瘜瀵邦亞骞嗛崣鏍泲閸欐垿鈧降鈧?
static EVENTS: Mutex<Vec<InputEvent>> = Mutex::new(Vec::new());

fn push_mouse_abs(hwnd: HWND, lp: LPARAM) {
    let x = (lp.0 & 0xFFFF) as i64;
    let y = ((lp.0 >> 16) & 0xFFFF) as i64;
    let mut r = windows::Win32::Foundation::RECT::default();
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut r);
    }
    let w = ((r.right - r.left).max(1)) as i64;
    let h = ((r.bottom - r.top).max(1)) as i64;
    let nx = ((x * 65535) / w).clamp(0, 65535) as u16;
    let ny = ((y * 65535) / h).clamp(0, 65535) as u16;
    if let Ok(mut g) = EVENTS.lock() {
        g.push(InputEvent::MouseMoveAbs { x: nx, y: ny });
    }
}

fn push_ev(ev: InputEvent) {
    if let Ok(mut g) = EVENTS.lock() {
        g.push(ev);
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONDOWN: u32 = 0x0204;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_MBUTTONDOWN: u32 = 0x0207;
    const WM_MBUTTONUP: u32 = 0x0208;
    const WM_MOUSEWHEEL: u32 = 0x020A;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;

    match msg {
        WM_KEYDOWN if wp.0 == 0x1B => {
            unsafe { windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(0) };
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            push_mouse_abs(hwnd, lp);
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP => {
            push_ev(InputEvent::MouseButton {
                button: rd_core::input::MOUSE_LEFT,
                down: msg == WM_LBUTTONDOWN,
            });
            LRESULT(0)
        }
        WM_RBUTTONDOWN | WM_RBUTTONUP => {
            push_ev(InputEvent::MouseButton {
                button: rd_core::input::MOUSE_RIGHT,
                down: msg == WM_RBUTTONDOWN,
            });
            LRESULT(0)
        }
        WM_MBUTTONDOWN | WM_MBUTTONUP => {
            push_ev(InputEvent::MouseButton {
                button: rd_core::input::MOUSE_MIDDLE,
                down: msg == WM_MBUTTONDOWN,
            });
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wp.0 >> 16) & 0xFFFF) as u16 as i16;
            push_ev(InputEvent::Wheel { delta });
            LRESULT(0)
        }
        WM_KEYDOWN | WM_KEYUP => {
            push_ev(InputEvent::Key {
                vk: (wp.0 & 0xFFFF) as u16,
                down: msg == WM_KEYDOWN,
            });
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

pub struct Player {
    hwnd: HWND,
    decoder: Decoder,
    pub frames: u64,
    pub decode_errors: u64,
    pub none_count: u64,
    pub calls: u64,
    /// 娑撳銆嶉懓妤佹閿涘牆浜曠粔鎺炵礉缁鳖垵顓搁敍?
    pub t_decode_us: u64,
    pub t_convert_us: u64,
    pub t_paint_us: u64,
    pub width: usize,
    pub height: usize,
    bgra: Vec<u8>,
    rgb: Vec<u8>,
    /// 已经转成窗口尺寸的 BGRA，paint 时 1:1 拷上去
    present: Vec<u8>,
    pw: i32,
    ph: i32,
    /// 缩放用的中间缓冲和边界表（避免每帧重新分配和做除法）
    tmp: Vec<u8>,
    col_bounds: Vec<usize>,
    row_bounds: Vec<usize>,
    // 双缓冲：先画到后台位图再 BitBlt，避免闪烁
    back_dc: windows::Win32::Graphics::Gdi::HDC,
    back_bmp: windows::Win32::Graphics::Gdi::HBITMAP,
    back_w: i32,
    back_h: i32,
    stats: Vec<String>,
    paint_stride: u32,
    decoded: u64,
    /// GPU 呈现：可用时走 D3D11（YUV 上传 + shader 缩放），否则退回 GDI
    gpu: Option<crate::gpu::GpuPresenter>,
    /// GPU 模式下的统计浮层（独立分层窗口）
    overlay: Option<crate::overlay::Overlay>,
}

impl Player {
    pub fn open(title: &str) -> Result<Self, String> {
        Self::open_with_parent(title, None)
    }

    /// 打开播放器窗口；`parent` 非空时作为子窗口嵌进调用方的窗口里。
    pub fn open_with_parent(title: &str, parent_raw: Option<isize>) -> Result<Self, String> {
        let parent: Option<windows::Win32::Foundation::HWND> = parent_raw
            .map(|v| windows::Win32::Foundation::HWND(v as *mut core::ffi::c_void));
        let hinstance = unsafe { GetModuleHandleW(None) }.map_err(|e| e.to_string())?;
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            hInstance: hinstance.into(),
            hbrBackground: unsafe { CreateSolidBrush(COLORREF(0)) },
            lpszClassName: w!("remodedesk-player"),
            ..Default::default()
        };
        unsafe { RegisterClassW(&wc) };

        let title_w = windows::core::HSTRING::from(title);
        // 有父窗口时做成子窗口：跟着父窗口走，不抢焦点
        let style = if parent.is_some() {
            windows::Win32::UI::WindowsAndMessaging::WS_CHILD
                | windows::Win32::UI::WindowsAndMessaging::WS_VISIBLE
        } else {
            WS_OVERLAPPEDWINDOW
        };
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("remodedesk-player"),
                &title_w,
                style,
                0,
                0,
                1280,
                720,
                parent,
                None,
                Some(hinstance.into()),
                None,
            )
        }
        .map_err(|e| e.to_string())?;
        unsafe { ShowWindow(hwnd, SW_SHOW) };

        // 作为子窗口时铺满父窗口的客户区，否则固定 1280x720 会溢出或留白
        if let Some(p) = parent {
            unsafe {
                use windows::Win32::UI::WindowsAndMessaging::{
                    GetClientRect, SetWindowPos, SWP_NOZORDER,
                };
                let mut rc = windows::Win32::Foundation::RECT::default();
                if GetClientRect(p, &mut rc).is_ok() {
                    let cw = rc.right - rc.left;
                    let ch = rc.bottom - rc.top;
                    if cw > 0 && ch > 0 {
                        let _ = SetWindowPos(hwnd, None, 0, 0, cw, ch, SWP_NOZORDER);
                    }
                }
            }
        }

        let decoder = Decoder::new().map_err(|e| format!("decoder: {e}"))?;
        // GPU 呈现默认开启（性能优先）：处理从 12ms 降到 6.7ms。
        // 代价是浮层暂时没了（GDI 才能画在窗口上）——RD_GDI=1 可强制走 GDI 版。
        let gpu = if std::env::var("RD_GDI").is_ok() {
            None
        } else {
            match crate::gpu::GpuPresenter::new(hwnd, 1280, 720) {
                Ok(g) => {
                    eprintln!("[player] GPU 呈现已启用");
                    Some(g)
                }
                Err(e) => {
                    eprintln!("[player] GPU 呈现不可用（{e}），退回 GDI");
                    None
                }
            }
        };
        Ok(Self {
            hwnd,
            decoder,
            frames: 0,
            decode_errors: 0,
            none_count: 0,
            calls: 0,
            t_decode_us: 0,
            t_convert_us: 0,
            t_paint_us: 0,
            width: 0,
            height: 0,
            bgra: Vec::new(),
            rgb: Vec::new(),
            present: Vec::new(),
            pw: 0,
            ph: 0,
            tmp: Vec::new(),
            col_bounds: Vec::new(),
            row_bounds: Vec::new(),
            back_dc: windows::Win32::Graphics::Gdi::HDC::default(),
            back_bmp: windows::Win32::Graphics::Gdi::HBITMAP::default(),
            back_w: 0,
            back_h: 0,
            stats: Vec::new(),
            paint_stride: 1,
            gpu,
            overlay: None,
            decoded: 0,
        })
    }

    /// 閸欐牞铔嬬粣妤€褰涢弨鍫曟肠閸掓壆娈戞潏鎾冲弳娴滃娆㈤妴?
    pub fn drain_input(&self) -> Vec<InputEvent> {
        EVENTS.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
    }

    /// 婢跺嫮鎮婄粣妤€褰涘☉鍫熶紖閵嗗倽绻戦崶?false 鐞涖劎銇氱粣妤€褰涚拠銉ュ彠娴滃棎鈧?
    pub fn pump(&mut self) -> bool {
        let mut msg = MSG::default();
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == WM_QUIT {
                return false;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        true
    }

    /// 鐟欙絼绔寸敮褍鑻熼悽璁崇瑐閸樻眹鈧倽绻戦崶?true 鐞涖劎銇氱涵顔肩杽閻㈣绨℃稉鈧敮褋鈧?
    ///
    /// 濞夈劍鍓伴敍姝皃enh264 韫囧懘銆?*娑撯偓娑?NAL 娑撯偓娑?NAL 閸︽澘鏉?*閿涘本鏆ｅ▓?Annex-B 娑撯偓濞嗏€虫澓鏉╂稑骞撴导姘Г
    /// dsRefLost/dsNoParamSets閵?
    /// 窗口句柄（自检与嵌入验证用）
    pub fn hwnd_isize(&self) -> isize {
        self.hwnd.0 as isize
    }

    pub fn feed(&mut self, annexb: &[u8]) -> Result<bool, String> {
        let mut painted = false;

        for nal in openh264::nal_units(annexb) {
            let td = std::time::Instant::now();
            let decoded = self.decoder.decode(nal);
            let yuv = match decoded {
                Ok(Some(y)) => y,
                Ok(None) => {
                    self.none_count += 1;
                    self.calls += 1;
                    if self.calls % 200 == 0 {
                        eprintln!(
                            "[decode] calls={} some={} none={} err={}",
                            self.calls, self.frames, self.none_count, self.decode_errors
                        );
                    }
                    continue;
                }
                Err(e) => {
                    self.decode_errors += 1;
                    if self.decode_errors <= 3 {
                        let head: Vec<String> =
                            nal.iter().take(8).map(|b| format!("{b:02x}")).collect();
                        eprintln!("decode err ({}B, head={}): {e}", nal.len(), head.join(" "));
                    }
                    continue;
                }
            };

        let (w, h) = yuv.dimensions();
        if w == 0 || h == 0 {
            continue;
        }
        self.t_decode_us += td.elapsed().as_micros() as u64;

        if w != self.width || h != self.height {
            self.width = w;
            self.height = h;
            self.bgra = vec![0u8; w * h * 4];
            self.rgb = vec![0u8; w * h * 3];
        }

        let tc = std::time::Instant::now();
        self.decoded += 1;
        if self.paint_stride > 1 && self.decoded % self.paint_stride as u64 != 0 {
            // 閺堫剙鎶氶崣顏囆掗惍浣风瑝缂佹ê鍩楅敍姘棘閼板啫鎶氭穱婵囧瘮鏉╃偟鐢婚敍宀€绮崚璺虹磻闁库偓閸戝繐宕?
            self.t_decode_us += tc.elapsed().as_micros() as u64;
            continue;
        }
        {
            // 直接从 YUV 平面按目标尺寸采样，省掉 write_rgb8 那张全尺寸 RGB
            // （1080p 是 6MB 写入 + 2M 像素转换，占了 convert 的一半以上）
        // GPU 路径：YUV 上传 + shader 缩放 + Present（省掉 CPU 转换和缩放）
        if self.gpu.is_some() {
            let (fw, fh) = yuv.dimensions();
            let (sy, su, _sv) = yuv.strides();
            let res = {
                let yp = yuv.y();
                let up = yuv.u();
                let vp = yuv.v();
                let mut g = self.gpu.take();
                let r = g
                    .as_mut()
                    .unwrap()
                    .present_yuv(yp, sy, up, vp, su, fw as u32, fh as u32);
                match r {
                    Ok(()) => {
                        self.gpu = g;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            };
            match res {
                Ok(()) => {
                    self.t_convert_us += tc.elapsed().as_micros() as u64;
                    self.frames += 1;
                    painted = true;
                    continue;
                }
                Err(e) => {
                    eprintln!("[player] GPU present 失败：{e}，退回 GDI");
                    self.gpu = None;
                }
            }
        }

            let hwnd = self.hwnd;
            let (pw, ph, fw, fh) = build_scaled_yuv(hwnd, &yuv, &mut self.present);
            if pw > 0 && ph > 0 {
                self.pw = pw;
                self.ph = ph;
                self.width = fw;
                self.height = fh;
            }
        }
        self.t_convert_us += tc.elapsed().as_micros() as u64;

        let tp = std::time::Instant::now();
        self.paint();
        self.t_paint_us += tp.elapsed().as_micros() as u64;
        self.frames += 1;
        painted = true;
        }

        Ok(painted)
    }

    /// 濮?N 鐢勫閸嬫矮绔村▎陇娴嗛幑?缂佹ê鍩楅妴鍌澬掗惍浣哥箑妞ょ粯鐦＄敮褔鍏橀崑姘剧礄閸氾箑鍨崣鍌濃偓鍐ㄦ姎閺傤厺绨￠敍澶涚礉
    /// 缂佹ê鍩楅崚娆忓讲娴犮儰娑敍姘辩崶閸欙綀顫︾紓鈺佺毈閺?GDI 閻?HALFTONE 缂傗晜鏂佸鈧柨鈧鍫濄亣閿涘苯鍙忛悽璁崇窗缁夘垰甯囬妴?
    pub fn set_paint_stride(&mut self, n: u32) {
        self.paint_stride = n.max(1);
    }

    /// 闁插秶鏁鹃張鈧崥搴濈鐢佲偓鍌滅崶閸欙綀顫﹂弨鐟板綁婢堆冪毈閹存牠浼勯幐鈥虫倵娑撳秳绱伴懛顏勫З闁插秶绮敍?
    /// 鏉╂瑩鍣风拋鈺勭殶閻劍鏌熼幐澶婃祼鐎规岸顣堕悳鍥у煕娑撯偓濞嗏槄绱欐い杞扮┒鐠佲晝绮虹拋鈩冭癁鐏炲倸宓嗘担璺ㄦ暰闂堛垽娼ゅ顫瘍閸︺劌濮╅敍澶堚偓?
    pub fn repaint(&mut self) {
        if self.gpu.is_some() {
            // GPU 模式下窗口表面归 swapchain，浮层用独立分层窗口画
            self.update_overlay();
            return;
        }
        if !self.bgra.is_empty() {
            self.paint();
        }
    }

    /// 在独立的分层窗口上画统计浮层（GPU 模式专用）。
    fn update_overlay(&mut self) {
        if self.stats.is_empty() {
            return;
        }
        if self.overlay.is_none() {
            self.overlay = crate::overlay::Overlay::new(self.hwnd);
            if self.overlay.is_none() {
                return;
            }
        }
        let lines = self.stats.len() as i32;
        let surf_h = lines * 14 + 30;
        let surf_w = 158;
        let mut rc = windows::Win32::Foundation::RECT::default();
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(self.hwnd, &mut rc);
        }
        let cw = rc.right - rc.left;
        let ch = rc.bottom - rc.top;
        if cw < surf_w || ch < surf_h {
            return;
        }
        let mut ov = self.overlay.take().unwrap();
        let dc = ov.begin(surf_w, surf_h);
        ov.clear();
        self.draw_stats(dc, surf_w, surf_h);
        let mut pt = windows::Win32::Foundation::POINT { x: cw - surf_w, y: ch - surf_h };
        unsafe { let _ = windows::Win32::Graphics::Gdi::ClientToScreen(self.hwnd, &mut pt); }
        ov.commit(pt.x, pt.y);
        self.overlay = Some(ov);
    }

    /// 鐠佸墽鐤嗙憰浣规▔缁€鍝勬躬閻㈠娼伴崣鍏呯瑓鐟欐帞娈戠紒鐔活吀鐞涘被鈧?
    pub fn set_stats(&mut self, lines: Vec<String>) {
        self.stats = lines;
    }

    /// 閸﹀棜顫楅惌鈺佽埌閸愬懘鍎撮崚銈呯暰
    fn in_round(i: i32, j: i32, w: i32, h: i32, r: i32) -> bool {
        if i < 0 || j < 0 || i >= w || j >= h {
            return false;
        }
        let (cx, cy) = if i < r && j < r {
            (r, r)
        } else if i >= w - r && j < r {
            (w - r - 1, r)
        } else if i < r && j >= h - r {
            (r, h - r - 1)
        } else if i >= w - r && j >= h - r {
            (w - r - 1, h - r - 1)
        } else {
            return true;
        };
        let dx = (i - cx) as f32;
        let dy = (j - cy) as f32;
        dx * dx + dy * dy <= (r * r) as f32
    }

    fn draw_stats(&self, hdc: windows::Win32::Graphics::Gdi::HDC, cw: i32, ch: i32) {
        if self.stats.is_empty() {
            return;
        }
        let lh = 14;
        let pad = 6;
        let w = 132;
        let h = lh * self.stats.len() as i32 + pad * 2;
        let x = cw - w - 10;
        let y = ch - h - 10;
        let radius = 7;
        let alpha: u16 = 190;

        unsafe {
            use windows::core::w;
            use windows::Win32::Graphics::Gdi::{
                AlphaBlend, CreateCompatibleDC, CreateDIBSection, CreateFontW, CreateSolidBrush,
                DeleteDC, DeleteObject, GetTextExtentPoint32W, SelectObject, SetBkMode, SetTextColor,
                TextOutW, AC_SRC_ALPHA, AC_SRC_OVER, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
                BLENDFUNCTION, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
                DIB_RGB_COLORS, OUT_DEFAULT_PRECIS, TRANSPARENT,
            };
            use windows::Win32::Foundation::{COLORREF, SIZE};

            let bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let dib = match CreateDIBSection(Some(hdc), &bi, DIB_RGB_COLORS, &mut bits, None, 0) {
                Ok(d) => d,
                Err(_) => return,
            };
            if bits.is_null() {
                let _ = DeleteObject(dib.into());
                return;
            }
            let mem = CreateCompatibleDC(Some(hdc));
            let old = SelectObject(mem, dib.into());

            // 閼冲本娅欓敍姘磹闁繑妲戦崷鍡氼潡 + 1px 濞村懓绔熺痪鍖＄礄妫板嫪绠?alpha閿?
            let px = bits as *mut u8;
            for j in 0..h {
                for i in 0..w {
                    let idx = ((j * w + i) * 4) as usize;
                    if !Self::in_round(i, j, w, h, radius) {
                        continue;
                    }
                    let border = !Self::in_round(i - 1, j, w, h, radius)
                        || !Self::in_round(i + 1, j, w, h, radius)
                        || !Self::in_round(i, j - 1, w, h, radius)
                        || !Self::in_round(i, j + 1, w, h, radius);
                    let (c, a) = if border { (0x70u16, 210u16) } else { (0x0Cu16, alpha) };
                    let v = (c * a / 255) as u8;
                    *px.add(idx) = v;
                    *px.add(idx + 1) = v;
                    *px.add(idx + 2) = v;
                    *px.add(idx + 3) = a as u8;
                }
            }

            let font = CreateFontW(
                -lh, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, 0, w!("Segoe UI"),
            );
            let oldf = SelectObject(mem, font.into());
            let _ = SetBkMode(mem, TRANSPARENT);

            let mut ty = pad;
            let mut text_px: Vec<(i32, i32)> = Vec::new();
            for s in &self.stats {
                let bad = (s.contains("loss") && !s.starts_with("0.0"))
                    || (s.contains("fps") && s.starts_with('0'));
                let color = if bad {
                    COLORREF(0x003C_8CFF)
                } else {
                    COLORREF(0x00DC_DCDC)
                };
                let _ = SetTextColor(mem, color);

                let u: Vec<u16> = s.encode_utf16().collect();
                let mut sz = SIZE::default();
                if GetTextExtentPoint32W(mem, &u, &mut sz).as_bool() {
                    // 文字比面板宽时 tx 会变成负数，必须夹住，否则下面的
                    // 手动 alpha 修补会越界写内存（会直接崩进程）
                    let tx = (w - pad - sz.cx).max(1);
                    let _ = TextOutW(mem, tx, ty, &u);
                    // GDI 閸愭瑥鐡ф导姘Ω alpha 濞撳懏鍨?0閿涘矁顔囨稉瀣箹閸ф灏崺鐔衡棦閸氬氦藟閸ョ偞娼?
                    text_px.push((tx, ty));
                }
                ty += lh;
            }

            // 閹跺﹥鏋冪€涙灏崺鐔烘畱 alpha 鐞涖儱娲栭崢姹団偓渚碊I 閸愭瑥鐡ф导姘Ω alpha 濞撳懏鍨?0閿?
            // 閻╁瓨甯寸拋?255 娴兼碍濡搁幎妤呮暜姒昏儻绔熺紓妯哄綁閹存劒绗夐柅蹇旀閻ㄥ嫰绮﹂崸妤嬬礉閹碘偓娴犮儲瀵滄禍顔煎閸欏秵甯圭憰鍡欐磰閻滃洢鈧?
            for (tx, ty) in text_px {
                let y0 = ty.max(0);
                let y1 = (ty + lh).min(h);
                let x0 = tx.max(0);
                let x1 = (w - pad).min(w);
                if x0 >= x1 {
                    continue;
                }
                for j in y0..y1 {
                    for i in x0..x1 {
                        let idx = ((j * w + i) * 4) as usize;
                        let b = *px.add(idx) as u32;
                        let g = *px.add(idx + 1) as u32;
                        let r = *px.add(idx + 2) as u32;
                        let lum = (b + g + r) / 3;
                        if lum <= 14 {
                            continue;
                        }
                        let cov = (lum * 255 / 200).min(255) as u32;
                        *px.add(idx) = (b * cov / 255) as u8;
                        *px.add(idx + 1) = (g * cov / 255) as u8;
                        *px.add(idx + 2) = (r * cov / 255) as u8;
                        *px.add(idx + 3) = cov as u8;
                    }
                }
            }

            SelectObject(mem, oldf);
            let _ = DeleteObject(font.into());

            let bf = BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: AC_SRC_ALPHA as u8,
            };
            let _ = AlphaBlend(hdc, x, y, w, h, mem, 0, 0, w, h, bf);

            SelectObject(mem, old);
            let _ = DeleteObject(dib.into());
            let _ = DeleteDC(mem);
            let _ = CreateSolidBrush(COLORREF(0)); // 閸楃姳缍呴敍宀勪缉閸忓秵婀担璺ㄦ暏閸涘﹨顒?
        }
    }

    /// 閹跺﹨袙閻礁鍤惃?RGB 鏉烆剚鍨?缁愭褰涚亸鍝勵嚟"閻?BGRA閿涘矂銆庢笟鍨粵闂勫秹鍣伴弽鏋偓?
    ///
    /// 娑斿澧犻弰顖涘Ω 1080p 閸樼喐鐗辨禍銈囩舶 GDI 閻?HALFTONE 閸樿崵缂夐敍灞界杽濞?13ms閿?
    /// 閼奉亜绻侀崑?box filter 閸欘亣顩?4~6ms閿涘矁鈧奔绗?GDI 闁綀绔熼柅鈧崠鏍ㄥ灇 1:1 閹风柉绀夐敍鍨€2ms閿涘鈧?
    fn build_present(&mut self) {
        let mut rect = windows::Win32::Foundation::RECT::default();
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(self.hwnd, &mut rect);
        }
        let cw = (rect.right - rect.left).max(1);
        let chh = (rect.bottom - rect.top).max(1);
        let fw = self.width as i32;
        let fh = self.height as i32;
        if fw <= 0 || fh <= 0 {
            return;
        }

        self.present.resize((cw * chh * 4) as usize, 0);
        self.pw = cw;
        self.ph = chh;

        if cw == fw && chh == fh {
            for (src, dst) in self.rgb.chunks_exact(3).zip(self.present.chunks_exact_mut(4)) {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
            return;
        }

        // 两趟缩放：先水平缩到 cw，再垂直缩到 chh。
        // 边界表只算一次，内层循环里没有除法和越界检查，比逐像素重算快 3 倍左右。
        let fwu = fw as usize;
        let fhu = fh as usize;
        let cwu = cw as usize;
        let chhu = chh as usize;

        self.col_bounds.resize(cwu + 1, 0);
        for dx in 0..=cwu {
            self.col_bounds[dx] = ((dx as i64 * fwu as i64) / cwu as i64) as usize;
        }
        self.row_bounds.resize(chhu + 1, 0);
        for dy in 0..=chhu {
            self.row_bounds[dy] = ((dy as i64 * fhu as i64) / chhu as i64) as usize;
        }

        // 单趟 box filter：每个目标像素直接对源区域求均值。
        // 两趟（先水平后垂直）要额外写读一张全尺寸中间图，实测反而慢 3 倍。
        for dy in 0..chhu {
            let y0 = self.row_bounds[dy].min(fhu - 1);
            let y1 = self.row_bounds[dy + 1].max(y0 + 1).min(fhu);
            let out_row = dy * cwu;
            for dx in 0..cwu {
                let x0 = self.col_bounds[dx].min(fwu - 1);
                let x1 = self.col_bounds[dx + 1].max(x0 + 1).min(fwu);
                let (mut r, mut g, mut b, mut n) = (0u32, 0u32, 0u32, 0u32);
                // 内层是热点：用 unchecked 去掉每像素的边界检查。
                // 索引范围由 y0/y1/x0/x1 保证在帧内，构造上不会越界。
                unsafe {
                    let src = self.rgb.as_ptr();
                    for sy in y0..y1 {
                        let base = sy * fwu;
                        for sx in x0..x1 {
                            let p = (base + sx) * 3;
                            r += *src.add(p) as u32;
                            g += *src.add(p + 1) as u32;
                            b += *src.add(p + 2) as u32;
                            n += 1;
                        }
                    }
                }
                // 除以 n 改成乘倒数：三个通道各做一次整数除法的话，
                // 50 万个输出像素就是 150 万次 idiv，光这一步就占了大半时间。
                let n = n.max(1);
                let inv = 65536u32 / n;
                let i = (out_row + dx) * 4;
                self.present[i] = ((b * inv) >> 16) as u8;
                self.present[i + 1] = ((g * inv) >> 16) as u8;
                self.present[i + 2] = ((r * inv) >> 16) as u8;
                self.present[i + 3] = 255;
            }
        }
    }
    fn paint(&mut self) {
        if self.present.is_empty() || self.pw <= 0 || self.ph <= 0 {
            return;
        }
        let mut rect = windows::Win32::Foundation::RECT::default();
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(self.hwnd, &mut rect);
        }
        let cw = rect.right - rect.left;
        let ch = rect.bottom - rect.top;
        if cw <= 0 || ch <= 0 {
            return;
        }

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: self.pw,
                biHeight: -self.ph,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        unsafe {
            let hdc = GetDC(Some(self.hwnd));
            // 双缓冲：先画到后台位图再一次性 BitBlt，
            // 直接画窗口会在两次绘制之间露出背景，表现为画面和浮层闪烁
            if self.back_dc.0.is_null() || self.back_w != cw || self.back_h != ch {
                if !self.back_bmp.0.is_null() {
                    let _ = windows::Win32::Graphics::Gdi::DeleteObject(self.back_bmp.into());
                }
                if !self.back_dc.0.is_null() {
                    let _ = windows::Win32::Graphics::Gdi::DeleteDC(self.back_dc);
                }
                self.back_dc = windows::Win32::Graphics::Gdi::CreateCompatibleDC(Some(hdc));
                self.back_bmp =
                    windows::Win32::Graphics::Gdi::CreateCompatibleBitmap(hdc, cw, ch);
                self.back_w = cw;
                self.back_h = ch;
            }
            let old = windows::Win32::Graphics::Gdi::SelectObject(
                self.back_dc,
                self.back_bmp.into(),
            );
            let _ = windows::Win32::Graphics::Gdi::SetStretchBltMode(
                self.back_dc,
                windows::Win32::Graphics::Gdi::COLORONCOLOR,
            );
            StretchDIBits(
                self.back_dc,
                0,
                0,
                self.pw,
                self.ph,
                0,
                0,
                self.pw,
                self.ph,
                Some(self.present.as_ptr() as *const core::ffi::c_void),
                &bmi,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
            self.draw_stats(self.back_dc, cw, ch);
            let _ = windows::Win32::Graphics::Gdi::BitBlt(
                hdc, 0, 0, cw, ch, Some(self.back_dc), 0, 0, SRCCOPY,
            );
            windows::Win32::Graphics::Gdi::SelectObject(self.back_dc, old);
            ReleaseDC(Some(self.hwnd), hdc);
        }
    }
}

/// 直接把 YUV 帧缩放到窗口尺寸并转 BGRA。
///
/// 相比"先 write_rgb8 出全尺寸 RGB 再缩放"，省掉 6MB 中间缓冲和
/// 两百万像素的冗余转换；只对目标像素做计算。
fn build_scaled_yuv<T: YUVSource>(
    hwnd: windows::Win32::Foundation::HWND,
    yuv: &T,
    out: &mut Vec<u8>,
) -> (i32, i32, usize, usize) {
    let mut rect = windows::Win32::Foundation::RECT::default();
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut rect);
    }
    let cw = (rect.right - rect.left).max(1) as usize;
    let chh = (rect.bottom - rect.top).max(1) as usize;
    let (fw, fh) = yuv.dimensions();
    if fw == 0 || fh == 0 {
        return (0, 0, fw, fh);
    }
    out.resize(cw * chh * 4, 0);

    let (sy, su, sv) = yuv.strides();
    let yp = yuv.y();
    let up = yuv.u();
    let vp = yuv.v();
    let uv_rows = vp.len() / sv.max(1);

    let mut cb = vec![0usize; cw + 1];
    for dx in 0..=cw {
        cb[dx] = (dx * fw / cw).min(fw);
    }
    let mut rb = vec![0usize; chh + 1];
    for dy in 0..=chh {
        rb[dy] = (dy * fh / chh).min(fh);
    }

    unsafe {
        let ysrc = yp.as_ptr();
        let usrc = up.as_ptr();
        let vsrc = vp.as_ptr();
        let dst = out.as_mut_ptr();

        for dy in 0..chh {
            let y0 = rb[dy].min(fh - 1);
            let y1 = rb[dy + 1].max(y0 + 1).min(fh);
            let cy = (y0 / 2).min(uv_rows.saturating_sub(1));
            let out_row = dy * cw;
            for dx in 0..cw {
                let x0 = cb[dx].min(fw - 1);
                let x1 = cb[dx + 1].max(x0 + 1).min(fw);

                // Y 取区域内平均，保留文字边缘
                let mut ysum = 0u32;
                let mut n = 0u32;
                for yy in y0..y1 {
                    let base = yy * sy;
                    for xx in x0..x1 {
                        ysum += *ysrc.add(base + xx) as u32;
                        n += 1;
                    }
                }
                let inv = 65536u32 / n.max(1);
                let yv = ((ysum * inv) >> 16) as i32;
                let cx = (x0 / 2).min(su.saturating_sub(1));
                let uv = *usrc.add(cy * su + cx) as i32;
                let vv = *vsrc.add(cy * sv + cx) as i32;

                // BT.601 limited range
                let c = (yv - 16).max(0);
                let d = uv - 128;
                let e = vv - 128;
                let r = ((298 * c + 409 * e + 128) >> 8).clamp(0, 255) as u8;
                let g = ((298 * c - 100 * d - 208 * e + 128) >> 8).clamp(0, 255) as u8;
                let b = ((298 * c + 516 * d + 128) >> 8).clamp(0, 255) as u8;

                let i = (out_row + dx) * 4;
                *dst.add(i) = b;
                *dst.add(i + 1) = g;
                *dst.add(i + 2) = r;
                *dst.add(i + 3) = 255;
            }
        }
    }
    (cw as i32, chh as i32, fw, fh)
}
/// 自检：验证播放器能以子窗口形式嵌入，并且真的可见。
///
/// 之前只能用外部脚本验证，两次把脚本挂死（消息循环/子进程），
/// 所以把它做成程序内的检查，随时可跑。
pub fn selftest_embed() -> Result<String, String> {
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GetClientRect, GetParent, IsWindowVisible, ShowWindow,
        CS_HREDRAW, CS_VREDRAW, IDC_ARROW, SW_SHOW, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    unsafe {
        let hinst = GetModuleHandleW(None).map_err(|e| e.to_string())?;
        let class = w!("remodedesk-host-test");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(def_wndproc),
            hInstance: hinst.into(),
            hCursor: windows::Win32::UI::WindowsAndMessaging::LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);

        let host = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("remodedesk selftest host"),
            WS_OVERLAPPEDWINDOW,
            100,
            100,
            640,
            480,
            None,
            None,
            Some(hinst.into()),
            None,
        )
        .map_err(|e| format!("创建宿主窗口失败: {e}"))?;
        ShowWindow(host, SW_SHOW);

        let player = Player::open_with_parent("remodedesk selftest", Some(host.0 as isize))?;
        let child = player.hwnd_isize();
        let child_hwnd = windows::Win32::Foundation::HWND(child as *mut core::ffi::c_void);

        let parent_ok = GetParent(child_hwnd).map(|p| p == host).unwrap_or(false);
        let visible = IsWindowVisible(child_hwnd).as_bool();

        let mut rc = windows::Win32::Foundation::RECT::default();
        let size_ok = GetClientRect(host, &mut rc).is_ok()
            && {
                let mut cr = windows::Win32::Foundation::RECT::default();
                windows::Win32::UI::WindowsAndMessaging::GetWindowRect(child_hwnd, &mut cr).is_ok()
                    && (cr.right - cr.left) <= (rc.right - rc.left)
            };

        let _ = DestroyWindow(host);

        Ok(format!(
            "宿主={:?} 子窗口={:#x} 父关系={} 可见={} 尺寸不溢出={}",
            host, child, parent_ok, visible, size_ok
        ))
    }
}
/// 自检宿主窗口用的默认窗口过程（DefWindowProcW 需要 extern "system" 签名）
unsafe extern "system" fn def_wndproc(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wp: windows::Win32::Foundation::WPARAM,
    lp: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    windows::Win32::UI::WindowsAndMessaging::DefWindowProcW(hwnd, msg, wp, lp)
}