//! NVENC 绑定：通过 C shim 调用，结构体布局由 `nvEncodeAPI.h` 保证。
//!
//! 只做同步编码（`enableEncodeAsync = 0`）。流水线化是后面的事。

use std::ffi::{c_char, c_void, CStr};
use std::ptr;

unsafe extern "C" {
    fn nvenc_open(
        device: *mut c_void,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        codec: i32,
        gop: u32,
        out_ctx: *mut *mut c_void,
    ) -> i32;
    fn nvenc_encode(
        ctx: *mut c_void,
        texture: *mut c_void,
        out: *mut u8,
        cap: u32,
        out_len: *mut u32,
        force_key: i32,
        is_key: *mut i32,
    ) -> i32;
    fn nvenc_close(ctx: *mut c_void);
    fn nvenc_error(ctx: *mut c_void) -> *const c_char;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    H264 = 0,
    Hevc = 1,
}

#[derive(Debug)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub keyframe: bool,
}

pub struct NvencEncoder {
    ctx: *mut c_void,
    buf: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl NvencEncoder {
    pub fn open(
        d3d_device: *mut c_void,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        codec: Codec,
        gop: u32,
    ) -> Result<Self, String> {
        let mut ctx: *mut c_void = ptr::null_mut();
        let rc = unsafe {
            nvenc_open(
                d3d_device,
                width,
                height,
                fps,
                bitrate_bps,
                codec as i32,
                gop,
                &mut ctx,
            )
        };
        if rc != 0 {
            let msg = err_string(ctx);
            if !ctx.is_null() {
                unsafe { nvenc_close(ctx) };
            }
            return Err(format!("nvenc_open rc={rc}: {msg}"));
        }
        Ok(Self {
            ctx,
            buf: vec![0u8; 8 * 1024 * 1024],
            width,
            height,
        })
    }

    /// 编一帧。`texture` 是 BGRA8 的 `ID3D11Texture2D`。
    /// 切换输入格式为 NV12（省掉编码器内部的 RGB→YUV 转换）
    pub fn set_nv12_input(&mut self, on: bool) {
        unsafe extern "C" {
            fn nvenc_set_input_nv12(ctx: *mut c_void, on: i32);
        }
        unsafe { nvenc_set_input_nv12(self.ctx, if on { 1 } else { 0 }) };
    }

    pub fn encode(&mut self, texture: *mut c_void, force_key: bool) -> Result<EncodedFrame, String> {
        let mut len = 0u32;
        let mut is_key = 0i32;
        let rc = unsafe {
            nvenc_encode(
                self.ctx,
                texture,
                self.buf.as_mut_ptr(),
                self.buf.len() as u32,
                &mut len,
                force_key as i32,
                &mut is_key,
            )
        };
        if rc != 0 {
            return Err(format!("nvenc_encode rc={rc}: {}", err_string(self.ctx)));
        }
        Ok(EncodedFrame {
            data: self.buf[..len as usize].to_vec(),
            keyframe: is_key != 0,
        })
    }
}

impl Drop for NvencEncoder {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { nvenc_close(self.ctx) };
            self.ctx = ptr::null_mut();
        }
    }
}

fn err_string(ctx: *mut c_void) -> String {
    unsafe {
        let p = nvenc_error(ctx);
        if p.is_null() {
            "unknown".to_string()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}
