//! 系统声音采集（WASAPI loopback）。
//!
//! 采集"扬声器在放什么"，不需要虚拟声卡、不需要驱动。
//! 对应 issue #4 的第一步：先把音频拿到手，再谈编码和传输。

use windows::Win32::Media::Audio::*;
use windows::Win32::System::Com::*;
use windows::core::Interface;

pub struct AudioFormat {
    pub sample_rate: u32,
    pub channels: u16,
    pub bits: u16,
    pub block_align: u16,
}

impl AudioFormat {
    pub fn describe(&self) -> String {
        format!(
            "{} Hz / {} 声道 / {} bit",
            self.sample_rate, self.channels, self.bits
        )
    }
}

/// loopback 采集器
pub struct LoopbackCapture {
    client: IAudioClient,
    capture: IAudioCaptureClient,
    pub format: AudioFormat,
    started: bool,
}

impl LoopbackCapture {
    /// 打开默认播放设备的 loopback 采集
    pub fn open() -> Result<Self, String> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED)
                .ok()
                .map_err(|e| format!("CoInitializeEx: {e}"))?;

            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                    .map_err(|e| format!("创建设备枚举器失败: {e}"))?;

            // loopback 抓的是"渲染设备在播放什么"
            let device = enumerator
                .GetDefaultAudioEndpoint(eRender, eConsole)
                .map_err(|e| format!("没有默认播放设备: {e}"))?;

            let client: IAudioClient = device
                .Activate(CLSCTX_ALL, None)
                .map_err(|e| format!("激活音频客户端失败: {e}"))?;

            let pwfx = client
                .GetMixFormat()
                .map_err(|e| format!("读取混音格式失败: {e}"))?;
            let wfx = &*pwfx;
            let format = AudioFormat {
                sample_rate: wfx.nSamplesPerSec,
                channels: wfx.nChannels,
                bits: wfx.wBitsPerSample,
                block_align: wfx.nBlockAlign,
            };

            // 100ms 缓冲：太短会丢包，太长会增加延迟
            let hns = 1_000_000; // 100ms in 100ns units
            client
                .Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    hns,
                    0,
                    pwfx,
                    None,
                )
                .map_err(|e| format!("初始化音频客户端失败: {e}"))?;
            CoTaskMemFree(Some(pwfx as *const _));

            let capture: IAudioCaptureClient = client
                .GetService()
                .map_err(|e| format!("获取采集接口失败: {e}"))?;

            Ok(Self {
                client,
                capture,
                format,
                started: false,
            })
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        if !self.started {
            unsafe { self.client.Start() }.map_err(|e| format!("启动采集失败: {e}"))?;
            self.started = true;
        }
        Ok(())
    }

    /// 取一批数据（PCM，格式见 self.format），没有数据时返回空。
    pub fn read(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        unsafe {
            loop {
                let packet = self
                    .capture
                    .GetNextPacketSize()
                    .map_err(|e| format!("查询包大小失败: {e}"))?;
                if packet == 0 {
                    break;
                }
                let mut data: *mut u8 = std::ptr::null_mut();
                let mut frames = 0u32;
                let mut flags = 0u32;
                self.capture
                    .GetBuffer(&mut data, &mut frames, &mut flags, None, None)
                    .map_err(|e| format!("取数据失败: {e}"))?;

                if frames > 0 && !data.is_null() {
                    let bytes = frames as usize * self.format.block_align as usize;
                    let silence = flags & (AUDCLNT_BUFFERFLAGS_SILENT.0 as u32) != 0;
                    if silence {
                        out.extend(std::iter::repeat(0u8).take(bytes));
                    } else {
                        out.extend_from_slice(std::slice::from_raw_parts(data, bytes));
                    }
                }
                self.capture
                    .ReleaseBuffer(frames)
                    .map_err(|e| format!("释放缓冲失败: {e}"))?;
            }
        }
        Ok(out)
    }

    pub fn stop(&mut self) {
        if self.started {
            unsafe { self.client.Stop() }.ok();
            self.started = false;
        }
    }
}

impl Drop for LoopbackCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 把 PCM 块转成 (峰值, RMS)，用于快速判断有没有声音
pub fn levels(pcm: &[u8], bits: u16) -> (f32, f32) {
    // 混音格式常见是 32 位浮点（WAVE_FORMAT_EXTENSIBLE），也可能是 16 位整数
    match bits {
        16 => {
            if pcm.len() < 2 {
                return (0.0, 0.0);
            }
            let mut peak = 0i32;
            let mut sum: f64 = 0.0;
            let n = pcm.len() / 2;
            for i in 0..n {
                let v = i16::from_le_bytes([pcm[i * 2], pcm[i * 2 + 1]]) as i32;
                peak = peak.max(v.abs());
                sum += (v as f64) * (v as f64);
            }
            (peak as f32 / 32768.0, ((sum / n as f64).sqrt() / 32768.0) as f32)
        }
        32 => {
            if pcm.len() < 4 {
                return (0.0, 0.0);
            }
            let mut peak = 0f32;
            let mut sum: f64 = 0.0;
            let n = pcm.len() / 4;
            for i in 0..n {
                let v = f32::from_le_bytes([
                    pcm[i * 4],
                    pcm[i * 4 + 1],
                    pcm[i * 4 + 2],
                    pcm[i * 4 + 3],
                ]);
                if !v.is_finite() {
                    continue;
                }
                peak = peak.max(v.abs());
                sum += (v as f64) * (v as f64);
            }
            (peak.min(1.0), ((sum / n as f64).sqrt() as f32).min(1.0))
        }
        _ => (0.0, 0.0),
    }
}

/// 32 位浮点 → 16 位整数 + 降采样（box 滤波），把混音格式转成能传输的格式。
///
/// 默认设备常见 192kHz/32bit/2ch（约 10.7 Mbps），转成 48kHz/16bit/2ch
/// 只有 1.5 Mbps，局域网直接就能传，不压缩也不心疼。
pub struct Downsampler {
    in_rate: u32,
    out_rate: u32,
    channels: usize,
    acc: Vec<f64>,
    count: u32,
    phase: u32,
    /// 转换后累计输出样本帧数（用来算实际输出速率）
    pub out_frames: u64,
}

impl Downsampler {
    pub fn new(in_rate: u32, out_rate: u32, channels: u16) -> Self {
        Self {
            in_rate: in_rate.max(1),
            out_rate: out_rate.max(1),
            channels: channels.max(1) as usize,
            acc: vec![0.0; channels.max(1) as usize],
            count: 0,
            phase: 0,
            out_frames: 0,
        }
    }

    pub fn output_rate(&self) -> u32 {
        self.out_rate
    }

    pub fn channels(&self) -> usize {
        self.channels
    }

    /// 输入一段 32 位浮点交织 PCM，输出 16 位整数的交织 PCM
    pub fn push_f32(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() / 8);
        let ch = self.channels;
        let frame_bytes = ch * 4;
        let frames = input.len() / frame_bytes;
        for i in 0..frames {
            let base = i * frame_bytes;
            for c in 0..ch {
                let off = base + c * 4;
                let v = f32::from_le_bytes([
                    input[off],
                    input[off + 1],
                    input[off + 2],
                    input[off + 3],
                ]);
                self.acc[c] += if v.is_finite() { v as f64 } else { 0.0 };
            }
            self.count += 1;
            self.phase += self.out_rate;
            if self.phase >= self.in_rate {
                self.phase -= self.in_rate;
                // box 平均：简单但足以抗混叠（192k→48k 是 4:1）
                let n = self.count as f64;
                for c in 0..ch {
                    let avg = self.acc[c] / n;
                    let s = (avg.clamp(-1.0, 1.0) * 32767.0) as i16;
                    out.extend_from_slice(&s.to_le_bytes());
                }
                for c in 0..ch {
                    self.acc[c] = 0.0;
                }
                self.count = 0;
                self.out_frames += 1;
            }
        }
        out
    }
}
/// 播放器：把收到的 48kHz/16bit PCM 送到默认播放设备。
pub struct Renderer {
    client: IAudioClient,
    render: IAudioRenderClient,
    buffer_frames: u32,
    pub format: AudioFormat,
    started: bool,
}

impl Renderer {
    /// 打开默认播放设备（共享模式，16 位 PCM）
    pub fn open(sample_rate: u32, channels: u16) -> Result<Self, String> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED)
                .ok()
                .map_err(|e| format!("CoInitializeEx: {e}"))?;

            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                    .map_err(|e| format!("创建设备枚举器失败: {e}"))?;
            let device = enumerator
                .GetDefaultAudioEndpoint(eRender, eConsole)
                .map_err(|e| format!("没有默认播放设备: {e}"))?;
            let client: IAudioClient = device
                .Activate(CLSCTX_ALL, None)
                .map_err(|e| format!("激活播放客户端失败: {e}"))?;

            let block_align = channels * 2;
            let wfx = WAVEFORMATEX {
                wFormatTag: 1, // WAVE_FORMAT_PCM
                nChannels: channels,
                nSamplesPerSec: sample_rate,
                nAvgBytesPerSec: sample_rate * block_align as u32,
                nBlockAlign: block_align,
                wBitsPerSample: 16,
                cbSize: 0,
            };
            let format = AudioFormat {
                sample_rate,
                channels,
                bits: 16,
                block_align,
            };

            // 200ms 缓冲：给网络抖动留余量，同时不至于延迟太高
            // 共享模式下设备可能只接受它自己的混音格式（实测是 192k/32bit 浮点）。
            // 打开 AUTOCONVERTPCM 让 WASAPI 帮我们转，省得自己做重采样。
            const AUTOCONVERTPCM: u32 = 0x8000_0000;
            const SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
            client
                .Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    AUTOCONVERTPCM | SRC_DEFAULT_QUALITY,
                    2_000_000,
                    0,
                    &wfx,
                    None,
                )
                .map_err(|e| format!("初始化播放失败: {e}"))?;
            let buffer_frames = client
                .GetBufferSize()
                .map_err(|e| format!("取缓冲大小失败: {e}"))?;
            let render: IAudioRenderClient = client
                .GetService()
                .map_err(|e| format!("获取渲染接口失败: {e}"))?;

            Ok(Self {
                client,
                render,
                buffer_frames,
                format,
                started: false,
            })
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        if !self.started {
            unsafe { self.client.Start() }.map_err(|e| format!("启动播放失败: {e}"))?;
            self.started = true;
        }
        Ok(())
    }

    /// 当前缓冲里还有多少帧没播
    pub fn padding(&self) -> u32 {
        unsafe { self.client.GetCurrentPadding() }.unwrap_or(0)
    }

    /// 写入 PCM（16 位交织），返回实际写入的字节数
    pub fn write(&self, pcm: &[u8]) -> usize {
        let ba = self.format.block_align as usize;
        let padding = self.padding();
        let avail_frames = self.buffer_frames.saturating_sub(padding) as usize;
        if avail_frames == 0 {
            return 0;
        }
        let want_frames = (pcm.len() / ba).min(avail_frames);
        if want_frames == 0 {
            return 0;
        }
        unsafe {
            let ptr = match self.render.GetBuffer(want_frames as u32) {
                Ok(p) => p,
                Err(_) => return 0,
            };
            std::ptr::copy_nonoverlapping(pcm.as_ptr(), ptr, want_frames * ba);
            if let Err(_e) = self.render.ReleaseBuffer(want_frames as u32, 0) {
                return 0;
            }
        }
        want_frames * ba
    }

    pub fn stop(&mut self) {
        if self.started {
            unsafe { self.client.Stop() }.ok();
            self.started = false;
        }
    }
}

impl Drop for Renderer {
    fn drop(&mut self) {
        self.stop();
    }
}