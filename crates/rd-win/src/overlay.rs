//! 浮层：独立的分层窗口。
//!
//! GPU 模式下 swapchain 接管了播放器窗口表面，GDI 画不上去。
//! 这里用一个 WS_EX_LAYERED 的子窗口承载浮层，用 UpdateLayeredWindow 逐像素合成，
//! 好处是浮层内容仍然用 GDI 画（沿用原来的代码），不增加 GPU 负担。

use windows::core::w;
use windows::Win32::Foundation::{COLORREF, HWND, POINT, SIZE};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC, HGDIOBJ,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, ShowWindow, UpdateLayeredWindow, WS_CHILD, WS_EX_LAYERED, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT,
};

pub struct Overlay {
    hwnd: HWND,
    mem_dc: HDC,
    bmp: windows::Win32::Graphics::Gdi::HBITMAP,
    old: HGDIOBJ,
    bits: *mut u8,
    w: i32,
    h: i32,
}

impl Overlay {
    pub fn new(_parent: HWND) -> Option<Self> {
        unsafe {
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | windows::Win32::UI::WindowsAndMessaging::WS_EX_TOPMOST,
                w!("STATIC"),
                w!(""),
                windows::Win32::UI::WindowsAndMessaging::WS_POPUP,
                0,
                0,
                10,
                10,
                None,
                None,
                None,
                None,
            )
            .ok()?;
            ShowWindow(hwnd, windows::Win32::UI::WindowsAndMessaging::SW_SHOW);
            let mem_dc = CreateCompatibleDC(None);
            Some(Self {
                hwnd,
                mem_dc,
                bmp: Default::default(),
                old: Default::default(),
                bits: std::ptr::null_mut(),
                w: 0,
                h: 0,
            })
        }
    }

    /// 保证后台位图是 w×h 的 32 位 DIB，返回 DC 供调用方绘制。
    pub fn begin(&mut self, w: i32, h: i32) -> HDC {
        unsafe {
            if self.w != w || self.h != h || self.bmp.0.is_null() {
                if !self.bmp.0.is_null() {
                    SelectObject(self.mem_dc, self.old);
                    let _ = DeleteObject(self.bmp.into());
                }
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
                let bmp = CreateDIBSection(Some(self.mem_dc), &bi, DIB_RGB_COLORS, &mut bits, None, 0)
                    .unwrap_or_default();
                if !bmp.0.is_null() {
                    self.bmp = bmp;
                    self.bits = bits as *mut u8;
                    self.old = SelectObject(self.mem_dc, bmp.into());
                    self.w = w;
                    self.h = h;
                }
            }
            self.mem_dc
        }
    }

    /// 把画好的内容贴到窗口上（预乘 alpha）。
    pub fn commit(&self, x: i32, y: i32) {
        if self.bmp.0.is_null() {
            return;
        }
        unsafe {
            let pt_dst = POINT { x, y };
            let size = SIZE {
                cx: self.w,
                cy: self.h,
            };
            let pt_src = POINT { x: 0, y: 0 };
            let blend = windows::Win32::Graphics::Gdi::BLENDFUNCTION {
                BlendOp: 0,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: 1, // AC_SRC_ALPHA
            };
            let _ = UpdateLayeredWindow(
                self.hwnd,
                None,
                Some(&pt_dst),
                Some(&size),
                Some(self.mem_dc),
                Some(&pt_src),
                COLORREF(0),
                Some(&blend),
                windows::Win32::UI::WindowsAndMessaging::ULW_ALPHA,
            );
        }
    }

    /// 清成全透明（每帧重画前调用）
    pub fn clear(&self) {
        if !self.bits.is_null() && self.w > 0 && self.h > 0 {
            let n = (self.w * self.h * 4) as usize;
            unsafe { std::ptr::write_bytes(self.bits, 0, n) };
        }
    }

    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }
}
