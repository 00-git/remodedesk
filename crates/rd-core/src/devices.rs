//! 最近连接的设备列表。


use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    /// 九位识别码（不带空格）
    pub id: String,
    /// 最后一次成功连接的地址
    pub addr: String,
    /// Unix 秒
    pub last_seen: u64,
    pub name: String,
    /// IPv6 成功次数（#42 的优先级依据）
    pub v6_ok: u32,
    /// IPv6 连续失败次数
    pub v6_fail: u32,
    /// 最近一次成功连接的 RTT（毫秒，0 = 未知）
    pub rtt_ms: u32,
}

#[derive(Debug, Default)]
pub struct DeviceList {
    map: BTreeMap<String, DeviceEntry>,
    /// 最多保留多少台，超了淘汰最久没连的
    pub capacity: usize,
}

impl DeviceList {
    pub fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            capacity: 32,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 记录一次连接（已存在就更新地址和时间）
    pub fn touch(&mut self, id: &str, addr: &str, name: &str, now: u64) -> bool {
        let id = normalize_id(id);
        if id.len() != 9 {
            return false;
        }
        let entry = self.map.entry(id.clone()).or_insert_with(|| DeviceEntry {
            id: id.clone(),
            addr: addr.to_string(),
            last_seen: now,
            name: if name.is_empty() {
                "未命名设备".into()
            } else {
                name.to_string()
            },
            v6_ok: 0,
            v6_fail: 0,
            rtt_ms: 0,
        });
        entry.addr = addr.to_string();
        entry.last_seen = now;
        if !name.is_empty() {
            entry.name = name.to_string();
        }
        self.trim();
        true
    }

    /// 记录一次连接结果（IPv6 计数与 RTT，供 #42 的候选排序使用）
    pub fn note_outcome(&mut self, id: &str, is_v6: bool, ok: bool, rtt_ms: u32) -> bool {
        let Some(e) = self.map.get_mut(&normalize_id(id)) else {
            return false;
        };
        if is_v6 {
            if ok {
                e.v6_ok = e.v6_ok.saturating_add(1);
                e.v6_fail = 0;
            } else {
                e.v6_fail = e.v6_fail.saturating_add(1);
            }
        }
        if ok && rtt_ms > 0 {
            e.rtt_ms = rtt_ms;
        }
        true
    }

    pub fn find(&self, id: &str) -> Option<&DeviceEntry> {
        self.map.get(&normalize_id(id))
    }

    pub fn remove(&mut self, id: &str) -> bool {
        self.map.remove(&normalize_id(id)).is_some()
    }

    /// 按最后连接时间倒序
    pub fn recent(&self) -> Vec<&DeviceEntry> {
        let mut v: Vec<&DeviceEntry> = self.map.values().collect();
        v.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        v
    }

    fn trim(&mut self) {
        let cap = self.capacity.max(1);
        while self.map.len() > cap {
            let oldest = self
                .map
                .values()
                .min_by_key(|e| e.last_seen)
                .map(|e| e.id.clone());
            match oldest {
                Some(id) => {
                    self.map.remove(&id);
                }
                None => break,
            }
        }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::from("# remodedesk 最近连接的设备（删掉某行 = 忘记它）\n");
        s.push_str("# 识别码\t地址\t最后连接时间\t备注名\tv6成功\tv6失败\trtt_ms\n");
        for e in self.recent() {
            let name = e.name.replace(['\t', '\n', '\r'], " ");
            s.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.id, e.addr, e.last_seen, name, e.v6_ok, e.v6_fail, e.rtt_ms
            ));
        }
        s
    }

    pub fn parse(text: &str) -> Self {
        let mut list = Self::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split('\t');
            let (Some(id), Some(addr), Some(ts)) = (it.next(), it.next(), it.next()) else {
                continue;
            };
            let name = it.next().unwrap_or("未命名设备").trim();
            // 后三列是 #42 加的，旧文件缺列按 0 处理
            let v6_ok = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let v6_fail = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let rtt_ms = it.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let Ok(last_seen) = ts.trim().parse::<u64>() else {
                continue;
            };
            let id = normalize_id(id);
            if id.len() != 9 {
                continue;
            }
            list.map.insert(
                id.clone(),
                DeviceEntry {
                    id,
                    addr: addr.trim().to_string(),
                    last_seen,
                    name: name.to_string(),
                    v6_ok,
                    v6_fail,
                    rtt_ms,
                },
            );
        }
        list
    }

    pub fn load() -> Self {
        match crate::devices_path() {
            Some(p) if p.exists() => std::fs::read_to_string(&p)
                .map(|t| Self::parse(&t))
                .unwrap_or_default(),
            _ => Self::new(),
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let path = crate::devices_path().ok_or("找不到用户目录")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, self.to_text()).map_err(|e| format!("写入失败: {e}"))
    }
}

/// 去掉空格和其它字符，只留九位数字
fn normalize_id(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_then_find() {
        let mut d = DeviceList::new();
        assert!(d.touch("151 837 696", "192.168.1.10:9000", "办公室", 100));
        let e = d.find("151837696").expect("should find");
        assert_eq!(e.addr, "192.168.1.10:9000");
        assert_eq!(e.name, "办公室");
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn touch_updates_existing() {
        let mut d = DeviceList::new();
        d.touch("151837696", "1.1.1.1:9000", "旧的", 100);
        d.touch("151837696", "2.2.2.2:9000", "", 200);
        assert_eq!(d.len(), 1);
        let e = d.find("151837696").unwrap();
        assert_eq!(e.addr, "2.2.2.2:9000");
        assert_eq!(e.last_seen, 200);
        assert_eq!(e.name, "旧的", "没给新名字就保留原来的");
    }

    #[test]
    fn rejects_bad_id() {
        let mut d = DeviceList::new();
        assert!(!d.touch("12345", "x", "", 1));
        assert!(d.is_empty());
    }

    #[test]
    fn recent_is_sorted_by_time() {
        let mut d = DeviceList::new();
        d.touch("111111111", "a", "", 100);
        d.touch("222222222", "b", "", 300);
        d.touch("333333333", "c", "", 200);
        let ids: Vec<&str> = d.recent().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["222222222", "333333333", "111111111"]);
    }

    #[test]
    fn capacity_drops_oldest() {
        let mut d = DeviceList::new();
        d.capacity = 2;
        d.touch("111111111", "a", "", 100);
        d.touch("222222222", "b", "", 200);
        d.touch("333333333", "c", "", 300);
        assert_eq!(d.len(), 2);
        assert!(d.find("111111111").is_none(), "最旧的应被淘汰");
        assert!(d.find("333333333").is_some());
    }

    #[test]
    fn text_roundtrip() {
        let mut d = DeviceList::new();
        d.touch("151837696", "192.168.1.10:9000", "办公室 PC", 1700000000);
        let text = d.to_text();
        let back = DeviceList::parse(&text);
        assert_eq!(back.len(), 1);
        let e = back.find("151837696").unwrap();
        assert_eq!(e.name, "办公室 PC");
        assert_eq!(e.addr, "192.168.1.10:9000");
        assert_eq!(e.last_seen, 1700000000);
    }

    #[test]
    fn bad_lines_are_skipped() {
        let text = "垃圾\n#注释\n\n123\taddr\t100\tx\nabc\tdef\tghi\tjkl\n";
        let d = DeviceList::parse(text);
        assert!(d.is_empty());
    }

    #[test]
    fn remove_works() {
        let mut d = DeviceList::new();
        d.touch("151837696", "a", "", 1);
        assert!(d.remove("151 837 696"));
        assert!(!d.remove("151837696"));
        assert!(d.is_empty());
    }

    #[test]
    fn old_four_column_lines_still_parse() {
        // #42 之前只有 4 列，读到旧文件不能丢设备
        let text = "# 头\n123456782\t127.0.0.1:9000\t100\t老设备\n";
        let d = DeviceList::parse(text);
        assert_eq!(d.len(), 1);
        let e = d.find("123456782").unwrap();
        assert_eq!(e.name, "老设备");
        assert_eq!((e.v6_ok, e.v6_fail, e.rtt_ms), (0, 0, 0));
    }

    #[test]
    fn note_outcome_tracks_ipv6_failures() {
        let mut d = DeviceList::new();
        d.touch("123456782", "127.0.0.1:9000", "", 1);
        assert!(d.note_outcome("123456782", true, false, 0));
        assert!(d.note_outcome("123456782", true, false, 0));
        assert_eq!(d.find("123456782").unwrap().v6_fail, 2);
        assert!(d.note_outcome("123456782", true, true, 30));
        let e = d.find("123456782").unwrap();
        assert_eq!((e.v6_ok, e.v6_fail, e.rtt_ms), (1, 0, 30));
    }
}
