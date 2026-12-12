//! remodedesk 核心：平台无关的串流管线抽象。
pub const CRATE_NAME: &str = "rd-core";

pub mod identity;
pub mod codec;
pub mod access;
pub mod security;
pub mod group;
pub mod announce;
pub mod portable;
pub mod trust;
pub mod handshake;
pub mod devices;
pub mod jitter;
pub mod settings;

pub mod frame {
    /// GPU 帧句柄——跨平台抽象的唯一合法形态。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GpuHandle {
        /// Windows：`ID3D11Texture2D`
        D3D11Texture(*mut core::ffi::c_void),
        /// Linux：DMA-BUF
        DmaBuf { fd: i32 },
        /// Android：`AHardwareBuffer` / `Surface`
        AndroidHardwareBuffer(*mut core::ffi::c_void),
        /// 无（软管线 / 单测）
        None,
    }

    // 句柄本身由外层保证生命周期，这里只做传递。
    unsafe impl Send for GpuHandle {}
    unsafe impl Sync for GpuHandle {}

    impl GpuHandle {
        pub fn kind(&self) -> &'static str {
            match self {
                GpuHandle::D3D11Texture(_) => "d3d11-texture",
                GpuHandle::DmaBuf { .. } => "dma-buf",
                GpuHandle::AndroidHardwareBuffer(_) => "ahardwarebuffer",
                GpuHandle::None => "none",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PixelFormat {
        Bgra8,
        Nv12,
        P010,
        Rgba16F,
    }

    /// 一帧。`capture_ts_us` 用单调时钟（QPC / CLOCK_MONOTONIC）。
    #[derive(Debug, Clone, Copy)]
    pub struct Frame {
        pub handle: GpuHandle,
        pub width: u32,
        pub height: u32,
        pub format: PixelFormat,
        pub seq: u64,
        pub capture_ts_us: u64,
    }
}

pub mod caps {
    /// 平台能力。UI 按能力渲染，不做"假装支持"。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Capabilities {
        pub h264: bool,
        pub h265: bool,
        pub chroma_444: bool,
        pub ten_bit: bool,
        pub hdr: bool,
        pub max_fps: u32,
        pub max_width: u32,
        pub max_height: u32,
        pub can_inject_keyboard: bool,
        pub can_inject_mouse: bool,
        pub can_inject_gamepad: bool,
    }

    impl Default for Capabilities {
        fn default() -> Self {
            Self::none()
        }
    }

    impl Capabilities {
        pub const fn none() -> Self {
            Self {
                h264: false,
                h265: false,
                chroma_444: false,
                ten_bit: false,
                hdr: false,
                max_fps: 0,
                max_width: 0,
                max_height: 0,
                can_inject_keyboard: false,
                can_inject_mouse: false,
                can_inject_gamepad: false,
            }
        }

        pub const fn baseline_1080p60() -> Self {
            Self {
                h264: true,
                h265: false,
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

        pub fn summary(&self) -> String {
            let codec = match (self.h264, self.h265) {
                (true, true) => "H.264/H.265",
                (true, false) => "H.264",
                (false, true) => "H.265",
                (false, false) => "-",
            };
            format!(
                "codec={codec} chroma444={} 10bit={} hdr={} max={}x{}@{} keyboard={} mouse={} gamepad={}",
                self.chroma_444,
                self.ten_bit,
                self.hdr,
                self.max_width,
                self.max_height,
                self.max_fps,
                self.can_inject_keyboard,
                self.can_inject_mouse,
                self.can_inject_gamepad,
            )
        }
    }
}

pub mod traits {
    use crate::caps::Capabilities;
    use crate::frame::Frame;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        Timeout,
        NotSupported(&'static str),
        Closed,
        Io(String),
    }

    impl core::fmt::Display for Error {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Error::Timeout => write!(f, "timeout"),
                Error::NotSupported(what) => write!(f, "not supported: {what}"),
                Error::Closed => write!(f, "closed"),
                Error::Io(msg) => write!(f, "io: {msg}"),
            }
        }
    }

    impl std::error::Error for Error {}

    pub type Result<T> = core::result::Result<T, Error>;

    /// 一个已编码的包。`keyframe` 用于客户端判断能否直接解码。
    #[derive(Debug, Clone)]
    pub struct EncodedPacket {
        pub data: Vec<u8>,
        pub keyframe: bool,
        pub capture_ts_us: u64,
    }

    pub trait Capturer {
        fn capabilities(&self) -> Capabilities;
        /// 取下一帧。`Ok(None)` 表示超时无新帧（桌面没变化，正常）。
        fn next_frame(&mut self, timeout_ms: u32) -> Result<Option<Frame>>;
    }

    pub trait VideoEncoder {
        fn encode(&mut self, frame: &Frame, out: &mut Vec<EncodedPacket>) -> Result<()>;
    }

    pub trait Transport {
        fn send(&mut self, packet: &[u8]) -> Result<()>;
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>>;
    }
}

pub mod input {
    //! 观看端 → 被控端的输入事件。12 字节定长，走控制通道。

    pub const MAGIC: [u8; 4] = *b"RDI1";
    pub const LEN: usize = 20;

    pub const MOUSE_LEFT: u8 = 0;
    pub const MOUSE_RIGHT: u8 = 1;
    pub const MOUSE_MIDDLE: u8 = 2;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InputEvent {
        /// 归一化到 0..=65535（和 SendInput 的绝对坐标一致）
        MouseMoveAbs { x: u16, y: u16 },
        /// 游戏手柄（#5）：XInput 状态直传，被控端用 ViGEmBus 注入
        Gamepad {
            buttons: u16,
            lt: u8,
            rt: u8,
            lx: i16,
            ly: i16,
            rx: i16,
            ry: i16,
        },
        MouseButton { button: u8, down: bool },
        Wheel { delta: i16 },
        Key { vk: u16, down: bool },
    }

    impl InputEvent {
        pub fn encode(&self) -> [u8; LEN] {
            let mut b = [0u8; LEN];
            b[0..4].copy_from_slice(&MAGIC);
            match *self {
                Self::MouseMoveAbs { x, y } => {
                    b[4] = 1;
                    b[5..7].copy_from_slice(&x.to_be_bytes());
                    b[7..9].copy_from_slice(&y.to_be_bytes());
                }
                Self::MouseButton { button, down } => {
                    b[4] = 2;
                    b[5] = button;
                    b[6] = down as u8;
                }
                Self::Wheel { delta } => {
                    b[4] = 3;
                    b[5..7].copy_from_slice(&delta.to_be_bytes());
                }
                Self::Key { vk, down } => {
                    b[4] = 4;
                    b[5..7].copy_from_slice(&vk.to_be_bytes());
                    b[7] = down as u8;
                }
                Self::Gamepad {
                    buttons,
                    lt,
                    rt,
                    lx,
                    ly,
                    rx,
                    ry,
                } => {
                    b[4] = 5;
                    b[5..7].copy_from_slice(&buttons.to_be_bytes());
                    b[7] = lt;
                    b[8] = rt;
                    b[9..11].copy_from_slice(&lx.to_be_bytes());
                    b[11..13].copy_from_slice(&ly.to_be_bytes());
                    b[13..15].copy_from_slice(&rx.to_be_bytes());
                    b[15..17].copy_from_slice(&ry.to_be_bytes());
                }
            }
            b
        }

        pub fn decode(b: &[u8]) -> Option<Self> {
            if b.len() < LEN || b[0..4] != MAGIC {
                return None;
            }
            Some(match b[4] {
                1 => Self::MouseMoveAbs {
                    x: u16::from_be_bytes([b[5], b[6]]),
                    y: u16::from_be_bytes([b[7], b[8]]),
                },
                2 => Self::MouseButton {
                    button: b[5],
                    down: b[6] != 0,
                },
                3 => Self::Wheel {
                    delta: i16::from_be_bytes([b[5], b[6]]),
                },
                4 => Self::Key {
                    vk: u16::from_be_bytes([b[5], b[6]]),
                    down: b[7] != 0,
                },
                5 => Self::Gamepad {
                    buttons: u16::from_be_bytes([b[5], b[6]]),
                    lt: b[7],
                    rt: b[8],
                    lx: i16::from_be_bytes([b[9], b[10]]),
                    ly: i16::from_be_bytes([b[11], b[12]]),
                    rx: i16::from_be_bytes([b[13], b[14]]),
                    ry: i16::from_be_bytes([b[15], b[16]]),
                },
                _ => return None,
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn roundtrip_all() {
            let cases = [
                InputEvent::MouseMoveAbs { x: 1234, y: 65535 },
                InputEvent::MouseButton { button: MOUSE_LEFT, down: true },
                InputEvent::Wheel { delta: -120 },
                InputEvent::Key { vk: 0x41, down: false },
                InputEvent::Gamepad {
                    buttons: 0x1000,
                    lt: 10,
                    rt: 20,
                    lx: -3000,
                    ly: 4000,
                    rx: 0,
                    ry: 32767,
                },
            ];
            for c in cases {
                assert_eq!(InputEvent::decode(&c.encode()), Some(c));
            }
        }
    }
}

pub mod proto {
    //! 最小控制面帧格式。数据面走 WebRTC（RTP），这里只管信令与统计。

    pub const MAGIC: [u8; 4] = *b"RDMD";
    pub const VERSION: u16 = 1;
    pub const HEADER_LEN: usize = 8;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum MsgKind {
        Hello = 1,
        Start = 2,
        KeyframeRequest = 3,
        Stats = 4,
        Bye = 5,
    }

    impl MsgKind {
        pub fn from_u8(v: u8) -> Option<Self> {
            match v {
                1 => Some(MsgKind::Hello),
                2 => Some(MsgKind::Start),
                3 => Some(MsgKind::KeyframeRequest),
                4 => Some(MsgKind::Stats),
                5 => Some(MsgKind::Bye),
                _ => None,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Header {
        pub kind: MsgKind,
        pub payload_len: u16,
    }

    impl Header {
        pub fn new(kind: MsgKind, payload_len: u16) -> Self {
            Self { kind, payload_len }
        }

        pub fn to_bytes(self) -> [u8; HEADER_LEN] {
            let mut b = [0u8; HEADER_LEN];
            b[0..4].copy_from_slice(&MAGIC);
            b[4] = VERSION as u8;
            b[5] = self.kind as u8;
            b[6..8].copy_from_slice(&self.payload_len.to_be_bytes());
            b
        }

        pub fn parse(b: &[u8]) -> Option<Self> {
            if b.len() < HEADER_LEN || b[0..4] != MAGIC || b[4] as u16 != VERSION {
                return None;
            }
            let kind = MsgKind::from_u8(b[5])?;
            let payload_len = u16::from_be_bytes([b[6], b[7]]);
            Some(Self { kind, payload_len })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn header_roundtrip() {
            let h = Header::new(MsgKind::KeyframeRequest, 0);
            let b = h.to_bytes();
            assert_eq!(Header::parse(&b), Some(h));
        }

        #[test]
        fn rejects_bad_magic() {
            let mut b = Header::new(MsgKind::Hello, 3).to_bytes();
            b[0] = b'X';
            assert_eq!(Header::parse(&b), None);
        }
    }
}

/// 安全事件日志路径
pub fn security_log_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(base.join("remodedesk").join("security.log"))
}

/// 设置文件路径（#34）
pub fn settings_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(base.join("remodedesk").join("settings.json"))
}
/// 授权配置路径
pub fn access_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(base.join("remodedesk").join("access.json"))
}

/// 已授权设备列表文件路径
pub fn trust_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(base.join("remodedesk").join("trusted.txt"))
}
/// 最近连接设备列表文件路径
pub fn devices_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))?;
    Some(base.join("remodedesk").join("devices.txt"))
}