//! 游戏手柄：读本机 XInput，经 ViGEmBus 注入到被控端（#5）。
//!
//! XInput 与 ViGEmClient 都用 `LoadLibrary` 动态加载：
//! 没接手柄、没装 ViGEmBus、缺 ViGEmClient.dll 时都只降级提示，不做硬依赖。
//!
//! ViGEmClient.dll 不随驱动提供，需放到 rd.exe 同目录或系统 PATH。

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use rd_core::input::InputEvent;

/// XInput 手柄状态（与 XINPUT_GAMEPAD 布局一致）
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PadState {
    pub buttons: u16,
    pub lt: u8,
    pub rt: u8,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
}

impl PadState {
    pub fn is_idle(&self) -> bool {
        *self == PadState::default()
    }

    pub fn to_event(self) -> InputEvent {
        InputEvent::Gamepad {
            buttons: self.buttons,
            lt: self.lt,
            rt: self.rt,
            lx: self.lx,
            ly: self.ly,
            rx: self.rx,
            ry: self.ry,
        }
    }
}

/// 从 XINPUT_STATE 的 Gamepad 部分解析（纯函数，便于测试）
pub fn parse_gamepad(bytes: &[u8; 12]) -> PadState {
    PadState {
        buttons: u16::from_le_bytes([bytes[0], bytes[1]]),
        lt: bytes[2],
        rt: bytes[3],
        lx: i16::from_le_bytes([bytes[4], bytes[5]]),
        ly: i16::from_le_bytes([bytes[6], bytes[7]]),
        rx: i16::from_le_bytes([bytes[8], bytes[9]]),
        ry: i16::from_le_bytes([bytes[10], bytes[11]]),
    }
}

type XInputGetStateFn = unsafe extern "system" fn(u32, *mut XInputState) -> u32;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct XInputGamepad {
    buttons: u16,
    lt: u8,
    rt: u8,
    lx: i16,
    ly: i16,
    rx: i16,
    ry: i16,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct XInputState {
    packet: u32,
    pad: XInputGamepad,
}

static XINPUT: OnceLock<Option<usize>> = OnceLock::new();

fn xinput() -> Option<XInputGetStateFn> {
    let ptr = *XINPUT.get_or_init(|| unsafe {
        for dll in ["xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll"] {
            let name = to_wide(dll);
            if let Ok(h) = windows::Win32::System::LibraryLoader::LoadLibraryW(windows::core::PCWSTR(name.as_ptr()))
            {
                if let Some(f) = windows::Win32::System::LibraryLoader::GetProcAddress(h, windows::core::s!("XInputGetState")) {
                    return Some(f as usize);
                }
            }
        }
        None
    });
    ptr.map(|p| unsafe { std::mem::transmute::<usize, XInputGetStateFn>(p) })
}

/// 读第一个已连接的手柄；没有就返回 None
pub fn poll() -> Option<PadState> {
    let f = xinput()?;
    let mut st = XInputState::default();
    let rc = unsafe { f(0, &mut st) };
    if rc != 0 {
        return None;
    }
    Some(PadState {
        buttons: st.pad.buttons,
        lt: st.pad.lt,
        rt: st.pad.rt,
        lx: st.pad.lx,
        ly: st.pad.ly,
        rx: st.pad.rx,
        ry: st.pad.ry,
    })
}

/// 状态变化才产生事件，避免每帧刷包
static LAST: Mutex<Option<PadState>> = Mutex::new(None);

pub fn poll_changed() -> Option<PadState> {
    let now = poll()?;
    let mut last = LAST.lock().ok()?;
    if *last == Some(now) {
        return None;
    }
    *last = Some(now);
    Some(now)
}

// ---------------------------------------------------------------- ViGEm 注入

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct XusbReport {
    buttons: u16,
    lt: u8,
    rt: u8,
    lx: i16,
    ly: i16,
    rx: i16,
    ry: i16,
}

type VigemAlloc = unsafe extern "system" fn() -> *mut c_void;
type VigemFree = unsafe extern "system" fn(*mut c_void);
type VigemConnect = unsafe extern "system" fn(*mut c_void) -> u32;
type VigemDisconnect = unsafe extern "system" fn(*mut c_void);
type TargetX360Alloc = unsafe extern "system" fn() -> *mut c_void;
type TargetAdd = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
type TargetRemove = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
type TargetFree = unsafe extern "system" fn(*mut c_void);
type X360Update = unsafe extern "system" fn(*mut c_void, *mut c_void, XusbReport) -> u32;

struct Vigem {
    client: *mut c_void,
    target: *mut c_void,
    free: VigemFree,
    disconnect: VigemDisconnect,
    target_remove: TargetRemove,
    target_free: TargetFree,
    update: X360Update,
}

unsafe impl Send for Vigem {}

static VIGEM: OnceLock<Mutex<Option<Vigem>>> = OnceLock::new();

fn vigem_slot() -> &'static Mutex<Option<Vigem>> {
    VIGEM.get_or_init(|| Mutex::new(None))
}

/// 建立虚拟手柄；失败时返回可读原因（缺 DLL / 驱动未运行 / 目标添加失败）
pub fn ensure_vigem() -> Result<(), String> {
    let mut slot = vigem_slot().lock().map_err(|_| "锁失败")?;
    if slot.is_some() {
        return Ok(());
    }
    unsafe {
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        let Ok(lib) = LoadLibraryA(windows::core::PCSTR(b"ViGEmClient.dll\0".as_ptr())) else {
            return Err("找不到 ViGEmClient.dll：请放到 rd.exe 同目录（ViGEmBus 驱动本身不含它）".into());
        };
        let sym = |n: &[u8]| -> Option<usize> {
            GetProcAddress(lib, windows::core::PCSTR(n.as_ptr())).map(|f| f as usize)
        };
        let alloc = sym(b"vigem_alloc\0").ok_or("ViGEmClient.dll 缺少 vigem_alloc")?;
        let connect = sym(b"vigem_connect\0").ok_or("缺少 vigem_connect")?;
        let disconnect = sym(b"vigem_disconnect\0").ok_or("缺少 vigem_disconnect")?;
        let free = sym(b"vigem_free\0").ok_or("缺少 vigem_free")?;
        let t_alloc = sym(b"vigem_target_x360_alloc\0").ok_or("缺少 vigem_target_x360_alloc")?;
        let t_add = sym(b"vigem_target_add\0").ok_or("缺少 vigem_target_add")?;
        let t_remove = sym(b"vigem_target_remove\0").ok_or("缺少 vigem_target_remove")?;
        let t_free = sym(b"vigem_target_x360_free\0").ok_or("缺少 vigem_target_x360_free")?;
        let upd = sym(b"vigem_target_x360_update\0").ok_or("缺少 vigem_target_x360_update")?;

        let alloc: VigemAlloc = std::mem::transmute(alloc);
        let connect: VigemConnect = std::mem::transmute(connect);
        let client = alloc();
        if client.is_null() {
            return Err("vigem_alloc 失败".into());
        }
        let rc = connect(client);
        if rc != 0 {
            return Err(format!("vigem_connect 失败（{rc}）：ViGEmBus 驱动没运行？"));
        }
        let t_alloc: TargetX360Alloc = std::mem::transmute(t_alloc);
        let target = t_alloc();
        let t_add: TargetAdd = std::mem::transmute(t_add);
        let rc = t_add(client, target);
        if rc != 0 {
            return Err(format!("添加虚拟手柄失败（{rc}）"));
        }
        *slot = Some(Vigem {
            client,
            target,
            free: std::mem::transmute(free),
            disconnect: std::mem::transmute(disconnect),
            target_remove: std::mem::transmute(t_remove),
            target_free: std::mem::transmute(t_free),
            update: std::mem::transmute(upd),
        });
        Ok(())
    }
}

/// 把一次手柄状态推给虚拟手柄
pub fn apply(state: &PadState) -> Result<(), String> {
    ensure_vigem()?;
    let slot = vigem_slot().lock().map_err(|_| "锁失败")?;
    let Some(v) = slot.as_ref() else {
        return Err("虚拟手柄未建立".into());
    };
    let report = XusbReport {
        buttons: state.buttons,
        lt: state.lt,
        rt: state.rt,
        lx: state.lx,
        ly: state.ly,
        rx: state.rx,
        ry: state.ry,
    };
    let rc = unsafe { (v.update)(v.client, v.target, report) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("更新虚拟手柄失败（{rc}）"))
    }
}

impl Drop for Vigem {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.target_remove)(self.client, self.target);
            (self.target_free)(self.target);
            (self.disconnect)(self.client);
            (self.free)(self.client);
        }
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xinput_layout() {
        let mut b = [0u8; 12];
        b[0..2].copy_from_slice(&0x1000u16.to_le_bytes());
        b[2] = 30;
        b[3] = 40;
        b[4..6].copy_from_slice(&(-1234i16).to_le_bytes());
        b[6..8].copy_from_slice(&5678i16.to_le_bytes());
        let p = parse_gamepad(&b);
        assert_eq!(p.buttons, 0x1000);
        assert_eq!((p.lt, p.rt), (30, 40));
        assert_eq!((p.lx, p.ly), (-1234, 5678));
    }

    #[test]
    fn idle_pad_becomes_zero_event() {
        let p = PadState::default();
        assert!(p.is_idle());
        matches!(p.to_event(), InputEvent::Gamepad { buttons: 0, .. });
    }
}
