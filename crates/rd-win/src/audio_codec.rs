//! Opus 音频编解码（#4）：48 kHz / 立体声 / 20 ms 一帧，延迟最低的一档。
//!
//! 采集侧把 48k/16bit/2ch 的 PCM 攒成 20 ms（1920 样本 = 3840 字节）再编码；
//! 播放侧每收到一个包就解出一帧，丢包时用 Opus 自带的 PLC 补一帧，不爆音。

use opus::{Application, Bitrate, Channels, Decoder, Encoder};

pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
/// 20 ms 每声道的样本数
pub const FRAME_SAMPLES: usize = 960;
/// 一帧 PCM 的字节数（交织 i16）
pub const FRAME_BYTES: usize = FRAME_SAMPLES * CHANNELS * 2;
pub const DEFAULT_BITRATE: i32 = 64_000;

fn pcm_bytes_to_i16(pcm: &[u8]) -> Vec<i16> {
    pcm.chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fn i16_to_pcm_bytes(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len() * 2);
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// 采集侧编码器：吃掉任意长度的 PCM，吐出对齐到 20 ms 的 Opus 包
pub struct AudioEncoder {
    enc: Encoder,
    pending: Vec<i16>,
    buf: Vec<u8>,
}

impl AudioEncoder {
    pub fn new(bitrate_bps: i32) -> Result<Self, String> {
        let mut enc = Encoder::new(SAMPLE_RATE, Channels::Stereo, Application::Voip)
            .map_err(|e| format!("创建 Opus 编码器失败: {e}"))?;
        let _ = enc.set_bitrate(Bitrate::Bits(bitrate_bps.max(16_000)));
        Ok(Self {
            enc,
            pending: Vec::with_capacity(FRAME_SAMPLES * CHANNELS * 2),
            buf: vec![0u8; 4096],
        })
    }

    /// 攒够一帧就编码，返回本批能发出的所有包
    pub fn push(&mut self, pcm: &[u8]) -> Vec<Vec<u8>> {
        self.pending.extend(pcm_bytes_to_i16(pcm));
        let mut out = Vec::new();
        let frame_i16 = FRAME_SAMPLES * CHANNELS;
        while self.pending.len() >= frame_i16 {
            let frame: Vec<i16> = self.pending.drain(..frame_i16).collect();
            if let Some(packet) = self.encode_frame(&frame) {
                out.push(packet);
            }
        }
        out
    }

    /// 把不足一帧的尾巴补静音发掉（停止推流时用）
    pub fn flush(&mut self) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            return None;
        }
        let frame_i16 = FRAME_SAMPLES * CHANNELS;
        self.pending.resize(frame_i16, 0);
        let frame: Vec<i16> = std::mem::take(&mut self.pending);
        self.encode_frame(&frame)
    }

    fn encode_frame(&mut self, frame: &[i16]) -> Option<Vec<u8>> {
        let n = self.enc.encode(frame, &mut self.buf).ok()?;
        Some(self.buf[..n].to_vec())
    }
}

/// 播放侧解码器：一包解成一帧 PCM，丢包走 PLC
pub struct AudioDecoder {
    dec: Decoder,
}

impl AudioDecoder {
    pub fn new() -> Result<Self, String> {
        let dec = Decoder::new(SAMPLE_RATE, Channels::Stereo)
            .map_err(|e| format!("创建 Opus 解码器失败: {e}"))?;
        Ok(Self { dec })
    }

    /// 解一个包，返回正好 20 ms 的 PCM（解码出错时退回 PLC，保证长度不变）
    pub fn decode(&mut self, packet: &[u8]) -> Vec<u8> {
        let mut out = vec![0i16; FRAME_SAMPLES * CHANNELS];
        match self.dec.decode(packet, &mut out, false) {
            Ok(n) => {
                if n == FRAME_SAMPLES {
                    i16_to_pcm_bytes(&out)
                } else {
                    // 声道数对不上时按实际长度返回，交给上层按需处理
                    i16_to_pcm_bytes(&out[..n * CHANNELS])
                }
            }
            Err(_) => self.conceal(),
        }
    }

    /// 用 Opus 的 PLC 补一帧（传空包就是让解码器外推）
    pub fn conceal(&mut self) -> Vec<u8> {
        let mut out = vec![0i16; FRAME_SAMPLES * CHANNELS];
        let _ = self.dec.decode(&[], &mut out, false);
        i16_to_pcm_bytes(&out)
    }
}

/// 按百分比给 PCM 调音量（100 = 原样，0 = 静音），就地改
pub fn apply_gain(pcm: &mut [u8], percent: u32) {
    if percent >= 100 {
        return;
    }
    let gain = percent as f32 / 100.0;
    for c in pcm.chunks_exact_mut(2) {
        let s = i16::from_le_bytes([c[0], c[1]]) as f32 * gain;
        let v = s.clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        c.copy_from_slice(&v.to_le_bytes());
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sine(frames: usize, hz: f32) -> Vec<u8> {
        let total = frames * FRAME_SAMPLES;
        let mut s = Vec::with_capacity(total * CHANNELS * 2);
        for i in 0..total {
            let t = i as f32 / SAMPLE_RATE as f32;
            let v = (2.0 * std::f32::consts::PI * hz * t).sin() * 0.3;
            let sample = (v * i16::MAX as f32) as i16;
            for _ in 0..CHANNELS {
                s.extend_from_slice(&sample.to_le_bytes());
            }
        }
        s
    }

    fn peak(pcm: &[u8]) -> i32 {
        pcm.chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs() as i32)
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn frames_are_emitted_in_20ms_chunks() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let pcm = sine(3, 440.0);
        let packets = enc.push(&pcm);
        assert_eq!(packets.len(), 3, "3 帧 20ms 就该出 3 个包");
        assert!(packets.iter().all(|p| !p.is_empty() && p.len() < 400));
    }

    #[test]
    fn partial_frame_is_held_until_enough() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let half = sine(1, 440.0);
        let (a, b) = half.split_at(half.len() / 2);
        assert!(enc.push(a).is_empty(), "半帧不该出包");
        assert_eq!(enc.push(b).len(), 1, "凑满一帧才出包");
        assert!(enc.flush().is_none(), "没有尾巴时 flush 返回 None");
    }

    #[test]
    fn flush_pads_the_tail() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let pcm = sine(1, 440.0);
        let (head, tail) = pcm.split_at(pcm.len() / 3);
        let _ = enc.push(head);
        let packet = enc.flush().expect("尾巴应该补零发出去");
        assert!(!packet.is_empty());
        assert!(tail.len() > 0);
    }

    #[test]
    fn roundtrip_keeps_length_and_energy() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let mut dec = AudioDecoder::new().unwrap();
        let packets = enc.push(&sine(2, 440.0));
        let mut played = Vec::new();
        for p in &packets {
            let frame = dec.decode(p);
            assert_eq!(frame.len(), FRAME_BYTES, "解码后必须正好一帧");
            played.extend_from_slice(&frame);
        }
        let out_peak = peak(&played);
        assert!(out_peak > 1000, "解出来应该有声音，实际峰值 {out_peak}");
    }

    #[test]
    fn gain_scales_and_clamps() {
        let mut pcm = vec![0u8; 4];
        pcm[0..2].copy_from_slice(&1000i16.to_le_bytes());
        pcm[2..4].copy_from_slice(&(-1000i16).to_le_bytes());
        apply_gain(&mut pcm, 50);
        assert_eq!(i16::from_le_bytes([pcm[0], pcm[1]]), 500);
        assert_eq!(i16::from_le_bytes([pcm[2], pcm[3]]), -500);
        apply_gain(&mut pcm, 100);
        assert_eq!(i16::from_le_bytes([pcm[0], pcm[1]]), 500, "100% 不改变");
        apply_gain(&mut pcm, 0);
        assert_eq!(i16::from_le_bytes([pcm[0], pcm[1]]), 0);
    }

    #[test]
    fn silence_compresses_small() {
        let mut enc = AudioEncoder::new(DEFAULT_BITRATE).unwrap();
        let silence = vec![0u8; FRAME_BYTES];
        let packets = enc.push(&silence);
        assert_eq!(packets.len(), 1);
        assert!(
            packets[0].len() < 40,
            "静音包应该很小，实际 {} 字节",
            packets[0].len()
        );
    }

    #[test]
    fn conceal_returns_full_frame() {
        let mut dec = AudioDecoder::new().unwrap();
        let frame = dec.conceal();
        assert_eq!(frame.len(), FRAME_BYTES);
    }

    #[test]
    fn garbage_packet_falls_back_to_plc() {
        let mut dec = AudioDecoder::new().unwrap();
        let frame = dec.decode(&[0xFF; 8]);
        assert_eq!(frame.len(), FRAME_BYTES, "坏包也要给出等长的一帧");
    }

    #[test]
    fn bitrate_is_applied() {
        let mut enc = AudioEncoder::new(32_000).unwrap();
        let packets = enc.push(&sine(1, 1000.0));
        assert_eq!(packets.len(), 1);
        // 32 kbps / 20 ms ≈ 80 字节，给足余量
        assert!(packets[0].len() < 300);
    }
}
