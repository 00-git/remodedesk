//! Windows 端实现。

pub mod dxgi;
pub mod input;
pub mod nvenc;
pub mod player;
#[cfg(windows)]
pub mod mfenc;
pub mod nv12;
#[cfg(windows)]
pub mod audio;
#[cfg(windows)]
pub mod gui;
#[cfg(windows)]
pub mod drivers;
#[cfg(windows)]
pub mod vconv;
#[cfg(windows)]
pub mod benchenc;
#[cfg(windows)]
pub mod overlay;
#[cfg(windows)]
pub mod gpu;
#[cfg(windows)]
pub mod power;
pub mod softenc;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod elevate;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
pub mod dpapi;
pub mod gamepad;
pub mod clipboard;
pub mod system_settings;
pub mod audio_codec;
pub mod hwdec;

use rd_core::caps::Capabilities;
use rd_core::frame::Frame;
use rd_core::traits::{Capturer, Error, Result};

pub fn platform_name() -> &'static str {
    "windows"
}

/// 采集器占位。真实实现见 docs/07-impl-path.md 的 L2。
#[derive(Debug, Default)]
pub struct WindowsCapturer;

impl WindowsCapturer {
    pub fn new() -> Self {
        Self
    }
}

impl Capturer for WindowsCapturer {
    fn capabilities(&self) -> Capabilities {
        // 占位值。真实值要来自 DXGI 适配器枚举 + NVENC/AMF/QSV 能力探测，
        // 不能写死（见 docs/00-uu-teardown.md 的 GPU 白名单教训）。
        Capabilities {
            h264: true,
            h265: true,
            chroma_444: false,
            ten_bit: false,
            hdr: false,
            max_fps: 60,
            max_width: 1920,
            max_height: 1080,
            can_inject_keyboard: true,
            can_inject_mouse: true,
            can_inject_gamepad: false,
        }
    }

    fn next_frame(&mut self, _timeout_ms: u32) -> Result<Option<Frame>> {
        Err(Error::NotSupported("DXGI Desktop Duplication 尚未接入"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_sane() {
        let caps = WindowsCapturer::new().capabilities();
        assert!(caps.h264);
        assert!(caps.max_width >= 1920);
        assert!(!caps.summary().is_empty());
    }

    #[test]
    fn capture_not_implemented_yet() {
        let mut c = WindowsCapturer::new();
        assert!(matches!(c.next_frame(0), Err(Error::NotSupported(_))));
    }
}
