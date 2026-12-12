//! Media Foundation 编码器相关。
//!
//! 目前只保留枚举功能：Intel QSV 和 AMD VCE 都由驱动注册成 H.264 编码器 MFT，
//! 用 MFTEnumEx 就能看到，选中后配一个 NV12 输入即可工作。
//!
//! 编码器本体（异步 MFT 事件循环）还没打通，这里先留一个明确的占位，
//! 而不是一个半成品实现。

/// 枚举系统里可用的 H.264 编码器 MFT。
pub fn list_encoders() -> Vec<(String, String)> {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::Media::MediaFoundation::*;

        let mut out = Vec::new();
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_MULTITHREADED,
        );
        let _ = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

        for (flags, tag) in [
            (MFT_ENUM_FLAG_HARDWARE, "hardware"),
            (MFT_ENUM_FLAG_ALL, "any"),
        ] {
            let out_type = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut count = 0u32;
            let rc = MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                None,
                Some(&out_type),
                &mut activates,
                &mut count,
            );
            if rc.is_err() || activates.is_null() {
                continue;
            }
            let list = std::slice::from_raw_parts(activates, count as usize);
            for a in list.iter().flatten() {
                match describe(a) {
                    Some(s) => out.push((tag.to_string(), s)),
                    None => out.push((tag.to_string(), "(unnamed)".to_string())),
                }
            }
        }
        out
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[cfg(windows)]
unsafe fn describe(act: &windows::Win32::Media::MediaFoundation::IMFActivate) -> Option<String> { unsafe {
    use windows::Win32::Media::MediaFoundation::*;

    let attrs: IMFAttributes = windows::core::Interface::cast(act).ok()?;

    let mut buf = [0u16; 512];
    let mut len = 0u32;
    attrs
        .GetString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, Some(&mut len))
        .ok()?;
    let n = (len as usize).min(buf.len());
    let mut name = String::from_utf16_lossy(&buf[..n]).trim_end_matches('\0').to_string();

    // 硬件后端会带 vendor id 和 hardware URL，软件编码器两个都没有
    if let Ok(v) = attrs.GetUINT32(&MFT_ENUM_HARDWARE_VENDOR_ID_Attribute) {
        name.push_str(&format!(" vendor=0x{v:04X}"));
    }
    let mut ub = [0u16; 256];
    let mut ul = 0u32;
    if attrs
        .GetString(&MFT_ENUM_HARDWARE_URL_Attribute, &mut ub, Some(&mut ul))
        .is_ok()
    {
        let m = (ul as usize).min(ub.len());
        let url = String::from_utf16_lossy(&ub[..m]);
        name.push_str(&format!(" hwurl={}", url.trim_end_matches('\0')));
    }
    Some(name)
}}

/// 编码器占位：实现完整之前明确报错，避免静默失败。
pub struct MfEncoder;

impl MfEncoder {
    pub fn new(_w: usize, _h: usize, _fps: u32, _bitrate: u32) -> Result<Self, String> {
        Err("MF 编码器还没实现完（异步 MFT 事件循环待补）".into())
    }

    pub fn encode(&mut self, _rgb: &[u8], _key: bool) -> Result<Vec<Vec<u8>>, String> {
        Err("MF 编码器还没实现完".into())
    }
}

/// 枚举系统里的 H.264 硬件解码器 MFT。
///
/// 解码器和编码器相反：**输入**是 H.264 码流，输出通常是 NV12。
/// 这一步只做能力侦察，用来判断硬件解码走哪条路。
pub fn list_decoders() -> Vec<(String, String)> {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::Media::MediaFoundation::*;

        let mut out = Vec::new();
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_MULTITHREADED,
        );
        let _ = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

        for (flags, tag) in [
            (MFT_ENUM_FLAG_HARDWARE, "hardware"),
            (MFT_ENUM_FLAG_ALL, "any"),
        ] {
            let in_type = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let mut activates: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut count = 0u32;
            let rc = MFTEnumEx(
                MFT_CATEGORY_VIDEO_DECODER,
                flags,
                Some(&in_type),
                None,
                &mut activates,
                &mut count,
            );
            if rc.is_err() || activates.is_null() {
                continue;
            }
            let list = std::slice::from_raw_parts(activates, count as usize);
            for a in list.iter().flatten() {
                match describe(a) {
                    Some(s) => out.push((tag.to_string(), s)),
                    None => out.push((tag.to_string(), "(unnamed)".to_string())),
                }
            }
        }
        out
    }
    #[cfg(not(windows))]
    Vec::new()
}