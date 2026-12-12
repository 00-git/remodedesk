//! 身份文件读写：用 DPAPI 加密种子（#43）。
//!
//! 文件格式：`RDID2` + DPAPI 密文（明文是原来的 `RDID1` 文本）。
//! 旧明文文件读到时加密写回，并改名 `.bak` 保留一次，不静默删除。
//!
//! 解密失败**不会**重建身份：识别码由公钥派生，重建会让所有已配对设备失效。

use std::path::{Path, PathBuf};

use rd_core::identity::Identity;

const MAGIC_ENC: &[u8] = b"RDID2";
const MAGIC_PLAIN: &[u8] = b"RDID1";

pub fn load_or_create() -> Result<Identity, String> {
    let path = rd_core::identity::identity_path().map_err(|e| e.to_string())?;
    load_or_create_at(&path)
}

pub fn load_or_create_at(path: &Path) -> Result<Identity, String> {
    if !path.exists() {
        let id = Identity::generate().map_err(|e| e.to_string())?;
        save(&id, path)?;
        return Ok(id);
    }
    let raw = std::fs::read(path).map_err(|e| format!("读取身份文件失败: {e}"))?;

    if raw.starts_with(MAGIC_PLAIN) {
        let text = String::from_utf8(raw).map_err(|e| format!("身份文件损坏: {e}"))?;
        let id = Identity::from_file_text(&text).map_err(|e| e.to_string())?;
        // 迁移：先把明文改名 .bak，再写密文；写失败就把明文放回去
        let bak = bak_path(path);
        std::fs::rename(path, &bak).map_err(|e| format!("备份旧身份失败: {e}"))?;
        if let Err(e) = save(&id, path) {
            let _ = std::fs::rename(&bak, path);
            return Err(e);
        }
        eprintln!("身份文件已启用 DPAPI 加密（旧明文备份：{}）", bak.display());
        return Ok(id);
    }

    if !raw.starts_with(MAGIC_ENC) {
        return Err("身份文件格式无法识别".into());
    }
    let plain = rd_win::dpapi::unprotect(&raw[MAGIC_ENC.len()..]).map_err(|e| {
        format!(
            "{e}\n为避免识别码变化，不会自动生成新身份。\
             身份文件只能由创建它的 Windows 账户解密：换账户或换机器时请重新配对。"
        )
    })?;
    let text = String::from_utf8(plain).map_err(|e| format!("身份内容损坏: {e}"))?;
    Identity::from_file_text(&text).map_err(|e| e.to_string())
}

pub fn save(id: &Identity, path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let enc = rd_win::dpapi::protect(id.to_file_text().as_bytes())
        .map_err(|e| format!("加密身份失败: {e}"))?;
    let mut out = Vec::with_capacity(MAGIC_ENC.len() + enc.len());
    out.extend_from_slice(MAGIC_ENC);
    out.extend_from_slice(&enc);
    std::fs::write(path, out).map_err(|e| format!("写入身份失败: {e}"))?;
    Ok(())
}

fn bak_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    path.with_file_name(name)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "rd-ident-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn create_then_load_keeps_device_id() {
        let dir = tmp("roundtrip");
        let path = dir.join("identity.key");
        let first = load_or_create_at(&path).unwrap();
        let again = load_or_create_at(&path).unwrap();
        assert_eq!(first.device_id(), again.device_id());
        let raw = std::fs::read(&path).unwrap();
        assert!(raw.starts_with(MAGIC_ENC), "落盘必须是密文");
        assert!(
            !raw.windows(5).any(|w| w == MAGIC_PLAIN),
            "密文里不应出现明文头"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn migrates_legacy_plaintext() {
        let dir = tmp("migrate");
        let path = dir.join("identity.key");
        let id = Identity::from_seed(&[9u8; 32]);
        std::fs::write(&path, id.to_file_text()).unwrap();

        let loaded = load_or_create_at(&path).unwrap();
        assert_eq!(loaded.device_id(), id.device_id(), "迁移不能改变识别码");
        let raw = std::fs::read(&path).unwrap();
        assert!(raw.starts_with(MAGIC_ENC));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn garbage_file_is_an_error_not_a_new_identity() {
        let dir = tmp("garbage");
        let path = dir.join("identity.key");
        std::fs::write(&path, b"RDID2not-a-dpapi-blob").unwrap();
        assert!(load_or_create_at(&path).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
