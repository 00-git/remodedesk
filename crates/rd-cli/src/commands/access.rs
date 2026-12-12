//! `rd init` 与 `rd access ...`：授权配置的命令行入口（#39）。

use rd_core::access::{AccessConfig, CodeMode};
use rd_core::security::{self, EventKind, EventLog, Lockout, PasswordCheck};
use rd_core::trust::Permission;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn say(s: &str) {
    println!("{s}");
}

/// 首次设置安全密码
pub fn init() -> Result<(), String> {
    let mut cfg = AccessConfig::load();
    if cfg.password.is_some() {
        return Err("已经设置过安全密码，改密码用 rd access passwd".into());
    }
    let first = read_new_password("设置安全密码（至少 6 位）: ")?;
    let again = read_new_password("再输入一次: ")?;
    if first != again {
        return Err("两次输入不一致".into());
    }
    security::set_password(&mut cfg, &first)?;
    if cfg.temp_code.is_none() {
        cfg.rotate_temp()?;
    }
    cfg.save()?;
    EventLog::load().append(EventKind::PasswordSet, "", now())?;
    say("安全密码已设置");
    if let Some(p) = rd_core::access_path() {
        say(&format!("配置：{}", p.display()));
    }
    Ok(())
}

fn read_new_password(prompt: &str) -> Result<String, String> {
    let p = rd_win::console::read_password(prompt).ok_or("没有输入密码")?;
    if p.chars().count() < 6 {
        return Err("密码至少 6 位".into());
    }
    Ok(p)
}

/// 子命令分发
pub fn run() -> Result<(), String> {
    let sub = std::env::args().nth(2).unwrap_or_else(|| "show".into());
    match sub.as_str() {
        "show" => show(),
        "allow-control" => set_switch(Switch::AllowControl),
        "allow-assist" => set_switch(Switch::AllowAssist),
        "assist-permission" => set_assist_permission(),
        "code" => code_cmd(),
        "pair" => pair_cmd(),
        "passwd" => passwd(),        "events" => events_cmd(),
        other => Err(format!(
            "未知子命令: {other}\n可用: show / allow-control / allow-assist / assist-permission / code rotate / pair rm / passwd / events"
        )),
    }
}

fn show() -> Result<(), String> {
    let cfg = AccessConfig::load();
    if let Some(p) = rd_core::access_path() {
        say(&format!("配置文件      {}", p.display()));
    }
    say(&format!(
        "总开关        {}",
        if cfg.allow_control { "允许被控" } else { "已关闭（谁都不许连）" }
    ));
    say(&format!(
        "他人协助      {}",
        if cfg.allow_assist { "允许（需要验证码）" } else { "关闭" }
    ));
    say(&format!(
        "验证码模式    {}",
        match cfg.code_mode {
            CodeMode::Temp => "临时（用一次即换）",
            CodeMode::Fixed => "固定",
        }
    ));
    let reveal = std::env::args().any(|a| a == "--reveal");
    let code = match cfg.code_mode {
        CodeMode::Temp => cfg.temp_code.clone(),
        CodeMode::Fixed => cfg.fixed_code.clone(),
    };
    let shown = match code {
        Some(c) if reveal => c,
        Some(_) => "******（加 --reveal 显示）".to_string(),
        None => "（未生成）".to_string(),
    };
    say(&format!("验证码        {shown}"));
    say(&format!(
        "协助设备权限  {}",
        cfg.assist_permission.as_str()
    ));
    if cfg.is_empty() {
        say("已配对设备    （无）");
    } else {
        say(&format!("已配对设备    {} 台", cfg.paired.len()));
        for d in &cfg.paired {
            say(&format!(
                "  {}  {:<10} {:<14} {}",
                d.id,
                d.permission.as_str(),
                d.name,
                if d.assist { "协助" } else { "已配对" }
            ));
        }
    }
    if cfg.edited_externally {
        say("⚠ 配对表与上次保存的摘要不一致（可能被手工改过）");
    }
    let unread = EventLog::load().unread_high_risk().len();
    if unread > 0 {
        say(&format!("⚠ 有 {unread} 条未确认的安全事件（rd access events）"));
    }
    Ok(())
}

enum Switch {
    AllowControl,
    AllowAssist,
}

fn set_switch(which: Switch) -> Result<(), String> {
    let value = match std::env::args().nth(3).as_deref() {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("用法: rd access allow-control|allow-assist on|off".into()),
    };
    let mut cfg = AccessConfig::load();
    let (name, old) = match which {
        Switch::AllowControl => ("总开关", cfg.allow_control),
        Switch::AllowAssist => ("他人协助", cfg.allow_assist),
    };
    require_password(&cfg, &format!("修改{name}"))?;
    if old == value {
        say(&format!("{name}已经是{}", if value { "on" } else { "off" }));
        return Ok(());
    }
    match which {
        Switch::AllowControl => cfg.allow_control = value,
        Switch::AllowAssist => cfg.allow_assist = value,
    }
    cfg.save()?;
    EventLog::load().append(
        EventKind::SwitchesChanged,
        &format!("{name} -> {}", if value { "on" } else { "off" }),
        now(),
    )?;
    say(&format!(
        "{name}已{}",
        if value { "开启" } else { "关闭" }
    ));
    Ok(())
}

fn set_assist_permission() -> Result<(), String> {
    let Some(v) = std::env::args().nth(3) else {
        return Err("用法: rd access assist-permission view|control".into());
    };
    let perm = Permission::parse(&v).ok_or("只支持 view / control")?;
    if matches!(perm, Permission::Full) {
        return Err("协助设备不能给 full".into());
    }
    let mut cfg = AccessConfig::load();
    require_password(&cfg, "修改协助设备权限")?;
    cfg.assist_permission = perm;
    cfg.save()?;
    EventLog::load().append(EventKind::SwitchesChanged, "assist_permission", now())?;
    say(&format!("协助设备权限改为 {}", perm.as_str()));
    Ok(())
}

fn code_cmd() -> Result<(), String> {
    match std::env::args().nth(3).as_deref() {
        Some("rotate") => {
            let mut cfg = AccessConfig::load();
            require_password(&cfg, "轮换验证码")?;
            let code = cfg.rotate_temp()?;
            cfg.save()?;
            EventLog::load().append(EventKind::SwitchesChanged, "code rotate", now())?;
            say(&format!("新验证码 {code}"));
            Ok(())
        }
        _ => Err("用法: rd access code rotate".into()),
    }
}

fn pair_cmd() -> Result<(), String> {
    match std::env::args().nth(3).as_deref() {
        Some("rm") => {
            let Some(id) = std::env::args().nth(4) else {
                return Err("用法: rd access pair rm <九位识别码>".into());
            };
            let mut cfg = AccessConfig::load();
            require_password(&cfg, "撤销配对")?;
            if !cfg.remove_by_id(&id) {
                return Err(format!("没找到识别码 {id}"));
            }
            cfg.save()?;
            EventLog::load().append(EventKind::PairRemoved, &id, now())?;
            say(&format!("已撤销 {id}"));
            Ok(())
        }
        _ => Err("用法: rd access pair rm <九位识别码>".into()),
    }
}

fn passwd() -> Result<(), String> {
    let mut cfg = AccessConfig::load();
    let forgot = std::env::args().any(|a| a == "--forgot");
    if forgot {
        return forgot_password(cfg);
    }
    if cfg.password.is_some() {
        require_password(&cfg, "修改安全密码")?;
    }
    let first = read_new_password("新密码（至少 6 位）: ")?;
    let again = read_new_password("再输入一次: ")?;
    if first != again {
        return Err("两次输入不一致".into());
    }
    security::set_password(&mut cfg, &first)?;
    cfg.save()?;
    EventLog::load().append(EventKind::PasswordSet, "passwd", now())?;
    say("安全密码已更新");
    Ok(())
}

/// 忘记密码：必须经过 UAC。提权实例只回答"我是管理员"，文件仍由本进程写。
fn forgot_password(mut cfg: AccessConfig) -> Result<(), String> {
    let nonce = random_hex();
    let nonce_path = nonce_file()?;
    if let Some(dir) = nonce_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&nonce_path, &nonce).map_err(|e| format!("写临时文件失败: {e}"))?;

    let args = format!("--elevate-confirm-admin {nonce}");
    let result = rd_win::elevate::runas_self_wait(&args);
    let _ = std::fs::remove_file(&nonce_path);

    match result {
        Ok(0) => {}
        Ok(code) => {
            let _ = EventLog::load().append(
                EventKind::ResetDenied,
                &format!("提权实例返回 {code}"),
                now(),
            );
            return Err(format!("提权未通过（退出码 {code}），密码未重置"));
        }
        Err(e) if e == "已取消" => {
            let _ = EventLog::load().append(EventKind::ResetDenied, "用户取消 UAC", now());
            return Err("已取消 UAC 确认，密码未重置".into());
        }
        Err(e) => {
            let _ = EventLog::load().append(EventKind::ResetDenied, &e, now());
            return Err(format!("{e}，密码未重置"));
        }
    }

    let first = read_new_password("新的安全密码（至少 6 位）: ")?;
    let again = read_new_password("再输入一次: ")?;
    if first != again {
        return Err("两次输入不一致".into());
    }
    let old_fp = cfg
        .password
        .as_ref()
        .map(|p| p.hash.chars().take(8).collect::<String>())
        .unwrap_or_default();
    let paired = cfg.paired.len();
    security::set_password(&mut cfg, &first)?;
    cfg.save()?;

    let detail = format!("elevated=true; old={old_fp}; paired={paired}");
    let mut log = EventLog::load();
    let _ = log.append(EventKind::PasswordReset, &detail, now());
    if !rd_win::eventlog::report(&format!(
        "remodedesk 安全密码已被本机管理员重设（UAC）。重设前有 {paired} 台已配对设备。旧验证器指纹 {old_fp}"
    )) {
        eprintln!("提示：Windows 事件日志写入失败（事件源未注册），仅记录到 security.log");
    }
    say("安全密码已重设；下次启动会提示这条事件，确认后运行 rd access events ack <序号>");
    Ok(())
}

fn nonce_file() -> Result<std::path::PathBuf, String> {
    let base = rd_core::access_path()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .ok_or("找不到用户目录")?;
    Ok(base.join("elevate.nonce"))
}

fn random_hex() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:032x}{:04x}", std::process::id() & 0xffff)
}

/// 启动时提示未确认的高危事件；顺带把"配置被外部改动"记一次
pub fn warn_unread() {
    let mut cfg = AccessConfig::load();
    let mut log = EventLog::load();
    if cfg.edited_externally {
        let unacked = log
            .events()
            .iter()
            .any(|e| e.kind == EventKind::ExternalEdit && !e.acknowledged);
        let acked = log
            .events()
            .iter()
            .any(|e| e.kind == EventKind::ExternalEdit && e.acknowledged);
        if unacked {
            // 已经记过，等用户确认
        } else if acked {
            // 用户确认过了：把摘要同步到当前文件，避免每次启动都重复报
            let _ = cfg.save();
        } else {
            let _ = log.append(EventKind::ExternalEdit, "paired_digest 不匹配", now());
        }
    }
    for e in log.unread_high_risk() {
        eprintln!(
            "⚠ 安全事件 #{}  {}  {}  {}",
            e.seq,
            e.kind.label(),
            e.detail,
            "（rd access events ack <序号> 确认）"
        );
    }
}

fn events_cmd() -> Result<(), String> {
    let mut log = EventLog::load();
    if std::env::args().nth(3).as_deref() == Some("ack") {
        let Some(seq) = std::env::args().nth(4).and_then(|s| s.parse::<u64>().ok()) else {
            return Err("用法: rd access events ack <序号>".into());
        };
        if !log.ack(seq)? {
            return Err(format!("没有序号 {seq} 的事件"));
        }
        say(&format!("已确认 #{seq}"));
        return Ok(());
    }
    if log.events().is_empty() {
        say("（没有安全事件）");
        return Ok(());
    }
    for e in log.events() {
        say(&format!(
            "#{:<3} {}  {:<12} {}{}",
            e.seq,
            stamp(e.ts),
            e.kind.label(),
            e.detail,
            if e.acknowledged { "（已确认）" } else { "" }
        ));
    }
    let unread = log.unread_high_risk().len();
    if unread > 0 {
        say(&format!("未确认高危事件：{unread}（rd access events ack <序号>）"));
    }
    Ok(())
}

fn stamp(ts: u64) -> String {
    // 只做简单换算，不引时间库
    let days = ts / 86_400;
    let secs = ts % 86_400;
    format!(
        "{}d {:02}:{:02}:{:02}",
        days,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// 修改安全设置必须过密码；连续错误由 Lockout 限流
fn require_password(cfg: &AccessConfig, action: &str) -> Result<(), String> {
    if cfg.password.is_none() {
        return Err("还没有安全密码，先运行 rd init".into());
    }
    let mut lock = Lockout::new();
    loop {
        if let Some(left) = lock.remaining() {
            return Err(format!("连续输错，请 {} 秒后再试", left.as_secs()));
        }
        let Some(p) = rd_win::console::read_password(&format!("{action}需要安全密码: ")) else {
            return Err("没有输入密码".into());
        };
        match security::check_password(cfg, &p) {
            PasswordCheck::Ok => return Ok(()),
            PasswordCheck::NotSet => return Err("还没有安全密码，先运行 rd init".into()),
            PasswordCheck::Wrong => {
                lock.record_failure();
                eprintln!("密码不对（第 {} 次）", lock.failures());
            }
        }
    }
}
