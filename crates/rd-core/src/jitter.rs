//! 音频抖动缓冲。
//!
//! 网络音频包到达不均匀：有时一串同时到，有时隔一大截。直接播放会卡顿、
//! 又会因为积压越听越延迟。这个缓冲做两件事：
//!
//! 1. **预缓冲**：攒够 `target_ms` 才允许开始播，避免一开始就断
//! 2. **稳态控制**：积压超过上限就丢最旧的（宁可断一下，也不能越听越慢）
//!
//! 数据单位是"20ms 一块的 PCM"（48kHz/16bit/2ch = 3840 字节），
//! 但这里不关心格式，只按块数计时。

use std::collections::VecDeque;

/// 每块的时长（毫秒）。目前固定 20ms，和采集端一致。
pub const BLOCK_MS: u32 = 20;

#[derive(Debug, Default, Clone, Copy)]
pub struct JitterStats {
    /// 因为积压超限被丢掉的块数
    pub dropped: u64,
    /// 缓冲见底（需要补静音）的次数
    pub underruns: u64,
    /// 实际播出去的块数
    pub played: u64,
}

pub struct JitterBuffer {
    q: VecDeque<Vec<u8>>,
    /// 攒够这么多块才开始播
    target_blocks: usize,
    /// 最多攒这么多块，超了丢最旧
    max_blocks: usize,
    started: bool,
    pub stats: JitterStats,
}

impl JitterBuffer {
    /// `target_ms` 是预缓冲目标（常见 60~100ms），`max_ms` 是积压上限。
    pub fn new(target_ms: u32, max_ms: u32) -> Self {
        let target_blocks = (target_ms / BLOCK_MS).max(1) as usize;
        let max_blocks = (max_ms / BLOCK_MS).max(target_blocks as u32) as usize;
        Self {
            q: VecDeque::with_capacity(max_blocks + 1),
            target_blocks,
            max_blocks,
            started: false,
            stats: JitterStats::default(),
        }
    }

    pub fn target_blocks(&self) -> usize {
        self.target_blocks
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// 是否已经进入稳定播放状态
    pub fn started(&self) -> bool {
        self.started
    }

    /// 收到一块数据
    pub fn push(&mut self, block: Vec<u8>) {
        if self.q.len() >= self.max_blocks {
            self.q.pop_front();
            self.stats.dropped += 1;
        }
        self.q.push_back(block);
        if !self.started && self.q.len() >= self.target_blocks {
            self.started = true;
        }
    }

    /// 取一块来播。返回 None 表示"现在没得播"（调用方补静音或跳过本轮）。
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        if !self.started {
            return None;
        }
        match self.q.pop_front() {
            Some(b) => {
                self.stats.played += 1;
                Some(b)
            }
            None => {
                // 缓冲见底：退回预缓冲状态，等下一次攒够再播，避免持续爆音
                self.started = false;
                self.stats.underruns += 1;
                None
            }
        }
    }

    /// 当前积压的毫秒数
    pub fn buffered_ms(&self) -> u32 {
        self.q.len() as u32 * BLOCK_MS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(n: u8) -> Vec<u8> {
        vec![n; 4]
    }

    #[test]
    fn does_not_play_before_target_is_reached() {
        let mut jb = JitterBuffer::new(60, 200); // 目标 3 块
        assert!(jb.pop().is_none());
        jb.push(block(1));
        jb.push(block(2));
        assert!(!jb.started());
        assert!(jb.pop().is_none(), "没攒够之前不应该出数据");
        jb.push(block(3));
        assert!(jb.started());
        assert_eq!(jb.pop().unwrap(), block(1), "先进先出");
    }

    #[test]
    fn drops_oldest_when_backlog_exceeds_max() {
        let mut jb = JitterBuffer::new(20, 60); // 目标 1 块，上限 3 块
        for i in 0..6u8 {
            jb.push(block(i));
        }
        assert_eq!(jb.len(), 3, "超过上限要丢最旧的");
        assert!(jb.stats.dropped >= 3);
        // 留下的是最新的三块
        assert_eq!(jb.pop().unwrap(), block(3));
        assert_eq!(jb.pop().unwrap(), block(4));
        assert_eq!(jb.pop().unwrap(), block(5));
    }

    #[test]
    fn underrun_resets_to_prebuffering() {
        let mut jb = JitterBuffer::new(40, 200); // 目标 2 块
        jb.push(block(1));
        jb.push(block(2));
        assert!(jb.started());
        assert_eq!(jb.pop().unwrap(), block(1));
        assert_eq!(jb.pop().unwrap(), block(2));
        assert!(jb.pop().is_none(), "空了应该返回 None");
        assert_eq!(jb.stats.underruns, 1);
        assert!(!jb.started(), "见底后退回预缓冲状态");
    }

    #[test]
    fn buffered_ms_is_blocks_times_block_ms() {
        let mut jb = JitterBuffer::new(20, 200);
        jb.push(block(1));
        jb.push(block(2));
        assert_eq!(jb.buffered_ms(), 2 * BLOCK_MS);
    }

    #[test]
    fn zero_target_still_works() {
        // 目标 0 会被夹到 1 块，不会 panic
        let mut jb = JitterBuffer::new(0, 0);
        jb.push(block(9));
        assert_eq!(jb.pop().unwrap(), block(9));
    }
}
