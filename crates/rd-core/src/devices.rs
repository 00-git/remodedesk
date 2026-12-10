//! 最近连接的设备列表。
//!
//! 目的：不用每次手打 IP。连过一次的机器记下来，下次从列表里点。
//!
//! 存成纯文本，一行一台，用户可以直接看、直接删：
//!
//! ```text
//! 九位识别码	最后一次地址	最后连接时间	备注名
//! ```
//!
//! 识别码由公钥派生（见 identity 模块），所以改设备名、换 IP 都不会认错机器。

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
        });
        entry.addr = addr.to_string();
        entry.last_seen = now;
        if !name.is_empty() {
            entry.name = name.to_string();
        }
        self.trim();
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
        s.push_str("# 识别码\t地址\t最后连接时间\t备注名\n");
        for e in self.recent() {
            let name = e.name.replace(['\t', '\n', '\r'], " ");
            s.push_str(&format!("{}\t{}\t{}\t{}\n", e.id, e.addr, e.last_seen, name));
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
}
