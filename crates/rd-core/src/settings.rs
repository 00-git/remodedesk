//! 界面设置（#34）：常规 / 安全 / 键盘 / 网络四页里能改的开关。
//!
//! 安全页那三个开关（允许控制、允许协助、验证码方式）不在这里 —— 它们是授权配置，
//! 存在 `access.json` 里。这里只放界面自己的偏好。

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_port() -> u16 {
    9000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// 开机自动启动（注册表 Run）
    #[serde(default)]
    pub autostart: bool,
    /// 防止电脑休眠（SetThreadExecutionState）
    #[serde(default)]
    pub prevent_sleep: bool,
    /// 被控时保持唤醒
    #[serde(default = "default_true")]
    pub keep_awake_while_controlled: bool,
    /// 最小化到托盘
    #[serde(default)]
    pub minimize_to_tray: bool,
    /// 把系统快捷键（Alt+Tab 之类）透传给被控端
    #[serde(default = "default_true")]
    pub send_system_keys: bool,
    /// 被控端监听端口
    #[serde(default = "default_port")]
    pub listen_port: u16,
    /// 打洞开关
    #[serde(default = "default_true")]
    pub punch_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            autostart: false,
            prevent_sleep: false,
            keep_awake_while_controlled: true,
            minimize_to_tray: false,
            send_system_keys: true,
            listen_port: 9000,
            punch_enabled: true,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        Self::load_from(crate::settings_path().as_deref())
    }

    pub fn load_from(path: Option<&std::path::Path>) -> Self {
        let Some(path) = path else {
            return Self::default();
        };
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(crate::settings_path().as_deref())
    }

    pub fn save_to(&self, path: Option<&std::path::Path>) -> Result<(), String> {
        let Some(path) = path else {
            return Err("找不到配置目录".into());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| format!("序列化失败: {e}"))?;
        // 先写临时文件再改名，避免断电留下半截
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| format!("写入失败: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("替换失败: {e}"))
    }

    /// 按名字改一个布尔开关（界面只传名字，不传字段名）
    pub fn set_flag(&mut self, key: &str, on: bool) -> bool {
        match key {
            "autostart" => self.autostart = on,
            "prevent_sleep" => self.prevent_sleep = on,
            "keep_awake_while_controlled" => self.keep_awake_while_controlled = on,
            "minimize_to_tray" => self.minimize_to_tray = on,
            "send_system_keys" => self.send_system_keys = on,
            "punch" => self.punch_enabled = on,
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("rd-settings-{tag}-{}.json", std::process::id()));
        p
    }

    #[test]
    fn defaults_are_sane() {
        let s = Settings::default();
        assert!(!s.autostart);
        assert!(s.keep_awake_while_controlled);
        assert_eq!(s.listen_port, 9000);
        assert!(s.send_system_keys);
    }

    #[test]
    fn save_then_load_roundtrip() {
        let path = temp_path("roundtrip");
        let mut s = Settings::default();
        assert!(s.set_flag("autostart", true));
        assert!(s.set_flag("punch", false));
        s.listen_port = 9100;
        s.save_to(Some(&path)).unwrap();
        let back = Settings::load_from(Some(&path));
        assert_eq!(back, s);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_file_gives_defaults() {
        let missing = temp_path("missing");
        let _ = std::fs::remove_file(&missing);
        assert_eq!(Settings::load_from(Some(&missing)), Settings::default());
    }

    #[test]
    fn broken_file_gives_defaults() {
        let path = temp_path("broken");
        std::fs::write(&path, b"{ not json").unwrap();
        assert_eq!(Settings::load_from(Some(&path)), Settings::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unknown_flag_is_rejected() {
        let mut s = Settings::default();
        assert!(!s.set_flag("nope", true));
    }

    #[test]
    fn partial_file_keeps_other_defaults() {
        let path = temp_path("partial");
        std::fs::write(&path, br#"{"autostart": true}"#).unwrap();
        let s = Settings::load_from(Some(&path));
        assert!(s.autostart);
        assert_eq!(s.listen_port, 9000, "缺字段回落到默认值");
        let _ = std::fs::remove_file(&path);
    }
}
