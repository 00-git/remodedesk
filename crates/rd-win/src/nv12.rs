//! RGB → NV12 转换。
//!
//! Media Foundation 的硬件编码器（Intel QSV / AMD）基本只接受 NV12 输入，
//! NVENC 那边是直接吃 ARGB 的，所以只有 MF 这条路需要转换。
//!
//! 用 BT.601 limited range（和 H.264 默认的 color primaries 对齐），
//! 整段用整数运算，1080p 大约 4~6ms。

/// 把 RGB24 转成 NV12：先是 h 行 Y 平面，然后是 h/2 行交错 UV 平面。
pub fn rgb_to_nv12(rgb: &[u8], w: usize, h: usize, out: &mut Vec<u8>) {
    let y_size = w * h;
    out.clear();
    out.resize(y_size + y_size / 2, 128);

    let (y_plane, uv_plane) = out.split_at_mut(y_size);

    // Y 平面
    for row in 0..h {
        let src = &rgb[row * w * 3..(row + 1) * w * 3];
        let dst = &mut y_plane[row * w..(row + 1) * w];
        for (i, px) in src.chunks_exact(3).enumerate() {
            let r = px[0] as i32;
            let g = px[1] as i32;
            let b = px[2] as i32;
            // Y = 0.257R + 0.504G + 0.098B + 16
            let y = (66 * r + 129 * g + 25 * b + 128) / 256 + 16;
            dst[i] = y.clamp(0, 255) as u8;
        }
    }

    // UV 平面：2x2 取一个色度块
    for row in (0..h).step_by(2) {
        let uv_row = &mut uv_plane[(row / 2) * w..(row / 2) * w + w];
        for col in (0..w).step_by(2) {
            let mut rsum = 0i32;
            let mut gsum = 0i32;
            let mut bsum = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let x = (col + dx).min(w - 1);
                    let y = (row + dy).min(h - 1);
                    let p = (y * w + x) * 3;
                    rsum += rgb[p] as i32;
                    gsum += rgb[p + 1] as i32;
                    bsum += rgb[p + 2] as i32;
                }
            }
            let r = rsum / 4;
            let g = gsum / 4;
            let b = bsum / 4;
            // U = -0.148R - 0.291G + 0.439B + 128
            let u = (-38 * r - 74 * g + 112 * b + 128) / 256 + 128;
            // V = 0.439R - 0.368G - 0.071B + 128
            let v = (112 * r - 94 * g - 18 * b + 128) / 256 + 128;
            uv_row[col] = u.clamp(0, 255) as u8;
            uv_row[col + 1] = v.clamp(0, 255) as u8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn black_and_white() {
        let w = 4;
        let h = 2;
        // 上半黑、下半白
        let mut rgb = vec![0u8; w * h * 3];
        for p in rgb.iter_mut().skip(w * 3) {
            *p = 255;
        }
        let mut out = Vec::new();
        rgb_to_nv12(&rgb, w, h, &mut out);
        assert_eq!(out.len(), w * h + w * h / 2);
        // 黑 Y≈16，白 Y≈235（第二行从索引 w 开始）
        assert!(out[0] <= 20);
        assert!(out[w] >= 230);
    }

    #[test]
    fn size_is_exact() {
        let mut out = Vec::new();
        rgb_to_nv12(&vec![0u8; 1920 * 1080 * 3], 1920, 1080, &mut out);
        assert_eq!(out.len(), 1920 * 1080 * 3 / 2);
    }
}
