//! 软件 H.264 编码器（openh264）。
//!
//! 用来兜底：没有 NVENC、MF 硬件 MFT 也不可用时，至少还能出画面。
//! 1080p 下大约 30~60ms/帧，只能算"能看见"，不是能打游戏的水平。

use openh264::encoder::Encoder;
use openh264::formats::YUVSource;

struct Planes<'a> {
    w: usize,
    h: usize,
    y: &'a [u8],
    u: &'a [u8],
    v: &'a [u8],
}

impl YUVSource for Planes<'_> {
    fn dimensions(&self) -> (usize, usize) {
        (self.w, self.h)
    }
    fn strides(&self) -> (usize, usize, usize) {
        (self.w, self.w / 2, self.w / 2)
    }
    fn y(&self) -> &[u8] {
        self.y
    }
    fn u(&self) -> &[u8] {
        self.u
    }
    fn v(&self) -> &[u8] {
        self.v
    }
}

pub struct SoftEncoder {
    enc: Encoder,
    w: usize,
    h: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
    buf: Vec<u8>,
}

impl SoftEncoder {
    pub fn new(width: usize, height: usize) -> Result<Self, String> {
        // openh264 要求宽高为偶数
        let w = width & !1;
        let h = height & !1;
        let enc = Encoder::new().map_err(|e| format!("openh264 Encoder::new: {e}"))?;
        Ok(Self {
            enc,
            w,
            h,
            y: vec![0u8; w * h],
            u: vec![128u8; w * h / 4],
            v: vec![128u8; w * h / 4],
            buf: Vec::new(),
        })
    }

    /// 输入 BGRA（DXGI grab 出来的格式），输出 Annex-B。
    pub fn encode_bgra(&mut self, bgra: &[u8], key: bool) -> Result<Vec<u8>, String> {
        let (w, h) = (self.w, self.h);
        let stride = self.w * 4;
        if bgra.len() < stride * h {
            return Err(format!("帧太小: {} < {}", bgra.len(), stride * h));
        }

        for row in 0..h {
            let src = &bgra[row * stride..row * stride + w * 4];
            let dst = &mut self.y[row * w..(row + 1) * w];
            for (i, px) in src.chunks_exact(4).enumerate() {
                let b = px[0] as i32;
                let g = px[1] as i32;
                let r = px[2] as i32;
                let yv = (66 * r + 129 * g + 25 * b + 128) / 256 + 16;
                dst[i] = yv.clamp(0, 255) as u8;
            }
        }

        // 4:2:0 色度，2x2 平均
        let cw = w / 2;
        for cy in 0..h / 2 {
            for cx in 0..cw {
                let mut rsum = 0i32;
                let mut gsum = 0i32;
                let mut bsum = 0i32;
                for dy in 0..2 {
                    let y = cy * 2 + dy;
                    let row = y * stride;
                    for dx in 0..2 {
                        let x = (cx * 2 + dx) * 4;
                        bsum += bgra[row + x] as i32;
                        gsum += bgra[row + x + 1] as i32;
                        rsum += bgra[row + x + 2] as i32;
                    }
                }
                let r = rsum / 4;
                let g = gsum / 4;
                let b = bsum / 4;
                let uu = (-38 * r - 74 * g + 112 * b + 128) / 256 + 128;
                let vv = (112 * r - 94 * g - 18 * b + 128) / 256 + 128;
                self.u[cy * cw + cx] = uu.clamp(0, 255) as u8;
                self.v[cy * cw + cx] = vv.clamp(0, 255) as u8;
            }
        }

        if key {
            self.enc.force_intra_frame();
        }

        let planes = Planes {
            w,
            h,
            y: &self.y,
            u: &self.u,
            v: &self.v,
        };
        let stream = self
            .enc
            .encode(&planes)
            .map_err(|e| format!("openh264 encode: {e}"))?;
        self.buf.clear();
        stream.write_vec(&mut self.buf);
        Ok(self.buf.clone())
    }
}
