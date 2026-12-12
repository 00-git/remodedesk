//! Slint 界面层。
//!
//! 和 rd-win 的分工：Slint 负责窗口、设备列表、表单；视频是 D3D11 原生子窗口，
//! 由 `rd play --parent` 嵌进本窗口。

slint::include_modules!();

/// 一台设备在左栏/详情页里需要展示的信息
#[derive(Clone)]
pub struct DeviceItem {
    pub id: String,
    pub addr: String,
    pub name: String,
    pub online: bool,
}

impl DeviceItem {
    fn to_row(&self) -> DeviceRow {
        DeviceRow {
            id: self.id.clone().into(),
            addr: self.addr.clone().into(),
            name: self.name.clone().into(),
            online: self.online,
            subtitle: self.addr.clone().into(),
        }
    }
}

pub struct UiCallbacks {
    pub on_connect_device: Box<dyn Fn(String, String)>,
    pub on_host: Box<dyn Fn(String)>,
    /// 窗口控制：最小化 / 最大化 / 关闭 / 按住标题栏拖动
    pub on_minimize: Box<dyn Fn()>,
    pub on_maximize: Box<dyn Fn()>,
    pub on_close: Box<dyn Fn()>,
    pub on_drag: Box<dyn Fn()>,
    /// 工具条按钮（名字原样回调，界面不懂业务）
    pub on_toolbar: Box<dyn Fn(String)>,
    /// 远程协助页（#33）：开关、切换验证方式、复制、换码、连伙伴
    pub on_toggle_assist: Box<dyn Fn(bool)>,
    pub on_cycle_code_mode: Box<dyn Fn() -> bool>,
    pub on_copy_share: Box<dyn Fn(String) -> bool>,
    pub on_rotate_code: Box<dyn Fn() -> String>,
    pub on_connect_partner: Box<dyn Fn(String, String)>,
    /// 设置页（#34）：按名字改开关、保存监听端口。返回是否真的生效（界面据此回滚开关）
    pub on_setting_toggled: Box<dyn Fn(String, bool) -> bool>,
    pub on_listen_port_saved: Box<dyn Fn(String)>,
}

/// 设置页的初始状态
pub struct SettingsState {
    pub autostart: bool,
    pub prevent_sleep: bool,
    pub keep_awake_while_controlled: bool,
    pub minimize_to_tray: bool,
    pub send_system_keys: bool,
    pub punch_enabled: bool,
    pub listen_port: u16,
    pub allow_control: bool,
    pub allow_assist: bool,
}

/// 远程协助页的初始状态
pub struct AssistState {
    pub allow_assist: bool,
    pub temp_code: String,
    pub fixed_mode: bool,
}

/// 打开主窗口并跑事件循环。
pub fn run(
    my_id: String,
    devices: Vec<DeviceItem>,
    assist: AssistState,
    settings: SettingsState,
    cb: UiCallbacks,
) -> Result<(), String> {
    // 回调要活到事件循环结束，先把它们从结构体里取出来（不能借用参数）
    let UiCallbacks {
        on_connect_device,
        on_host,
        on_minimize,
        on_maximize,
        on_close,
        on_drag,
        on_toolbar,
        on_toggle_assist,
        on_cycle_code_mode,
        on_copy_share,
        on_rotate_code,
        on_connect_partner,
        on_setting_toggled,
        on_listen_port_saved,
    } = cb;

    let app = AppWindow::new().map_err(|e| format!("创建窗口失败: {e}"))?;
    app.set_my_id(my_id.into());

    let rows: Vec<DeviceRow> = devices.iter().map(|d| d.to_row()).collect();
    let model: slint::ModelRc<DeviceRow> = std::rc::Rc::new(slint::VecModel::from(rows)).into();
    let empty = devices.is_empty();
    app.set_devices(model);
    app.set_selected(if empty { -1 } else { 0 });
    app.set_status("就绪".into());
    app.set_allow_assist(assist.allow_assist);
    app.set_temp_code(assist.temp_code.clone().into());
    app.set_fixed_mode(assist.fixed_mode);
    app.set_partner_id("".into());
    app.set_partner_code("".into());
    app.set_s_autostart(settings.autostart);
    app.set_s_prevent_sleep(settings.prevent_sleep);
    app.set_s_keep_awake(settings.keep_awake_while_controlled);
    app.set_s_tray(settings.minimize_to_tray);
    app.set_s_send_keys(settings.send_system_keys);
    app.set_s_punch(settings.punch_enabled);
    app.set_s_allow_control(settings.allow_control);
    app.set_s_allow_assist(settings.allow_assist);
    app.set_s_listen_port(settings.listen_port.to_string().into());

    {
        let app_weak = app.as_weak();
        let devices = devices.clone();
        app.on_device_selected(move |i| {
            if let Some(a) = app_weak.upgrade() {
                let name = devices
                    .get(i as usize)
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| "未选择设备".into());
                a.set_status(format!("已选择 {name}").into());
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_open_desktop(move |addr| {
            let addr = addr.to_string();
            if addr.is_empty() {
                if let Some(a) = app_weak.upgrade() {
                    a.set_status("先在左边选一台设备".into());
                }
                return;
            }
            if let Some(a) = app_weak.upgrade() {
                a.set_status(format!("正在连接 {addr} …").into());
            }
            (on_connect_device)(addr, String::new());
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_assist_start(move || {
            let code = app_weak
                .upgrade()
                .map(|a| a.get_code().to_string())
                .unwrap_or_default();
            if let Some(a) = app_weak.upgrade() {
                a.set_status("等待控制端连接…".into());
            }
            (on_host)(code);
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_toolbar(move |label| {
            let label = label.to_string();
            if let Some(a) = app_weak.upgrade() {
                if label != "设置" {
                    a.set_status(format!("{label}：即将支持").into());
                }
            }
            (on_toolbar)(label);
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_quick_add(move || {
            if let Some(a) = app_weak.upgrade() {
                a.set_status("快速启动项还没做，先在「远程协助」里开始协助".into());
            }
        });
    }
    app.on_minimize(move || (on_minimize)());
    app.on_maximize(move || (on_maximize)());
    app.on_close(move || (on_close)());
    app.on_drag_requested(move || (on_drag)());

    // ---- 远程协助页（#33）----
    {
        let app_weak = app.as_weak();
        app.on_toggle_assist(move |on| {
            (on_toggle_assist)(on);
            if let Some(a) = app_weak.upgrade() {
                a.set_status(if on { "已允许他人协助" } else { "已关闭协助" }.into());
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_cycle_code_mode(move || {
            let fixed = (on_cycle_code_mode)();
            if let Some(a) = app_weak.upgrade() {
                a.set_fixed_mode(fixed);
                a.set_status(
                    if fixed {
                        "验证方式：固定验证码"
                    } else {
                        "验证方式：仅临时验证码"
                    }
                    .into(),
                );
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_rotate_code(move || {
            let code = (on_rotate_code)();
            if let Some(a) = app_weak.upgrade() {
                a.set_temp_code(code.clone().into());
                a.set_code_visible(true);
                a.set_status("验证码已刷新".into());
            }
        });
    }
    {
        let app_weak = app.as_weak();
        let my_id_for_copy = app.get_my_id().to_string();
        app.on_copy_share(move || {
            let visible = app_weak
                .upgrade()
                .map(|a| a.get_code_visible())
                .unwrap_or(false);
            let code = app_weak
                .upgrade()
                .map(|a| a.get_temp_code().to_string())
                .unwrap_or_default();
            // 打码状态下不把真码写进剪贴板（用户没展开就不算同意分享）
            let text = if visible && !code.is_empty() {
                format!("识别码: {my_id_for_copy}  验证码: {code}")
            } else {
                format!("识别码: {my_id_for_copy}")
            };
            let ok = (on_copy_share)(text);
            if let Some(a) = app_weak.upgrade() {
                a.set_status(
                    if ok {
                        "已复制到剪贴板"
                    } else {
                        "复制失败（剪贴板被别的程序占用，再点一次）"
                    }
                    .into(),
                );
            }
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_connect_partner(move |id, code| {
            let digits: String = id.to_string().chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() != 9 {
                if let Some(a) = app_weak.upgrade() {
                    a.set_status("设备ID 必须是九位数字".into());
                }
                return;
            }
            if let Some(a) = app_weak.upgrade() {
                a.set_status(format!("正在连接 {digits} …").into());
            }
            (on_connect_partner)(digits, code.to_string());
        });
    }

    // ---- 设置页（#34）----
    {
        let app_weak = app.as_weak();
        app.on_setting_toggled(move |key, on| {
            let key = key.to_string();
            let ok = (on_setting_toggled)(key.clone(), on);
            if let Some(a) = app_weak.upgrade() {
                a.set_status(
                    if ok {
                        format!("已{}：{key}", if on { "开启" } else { "关闭" })
                    } else {
                        format!("{key} 没改成（看控制台输出）")
                    }
                    .into(),
                );
            }
            ok
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_listen_port_saved(move |port| {
            let text = port.to_string();
            let ok = text.parse::<u16>().map(|p| p >= 1024).unwrap_or(false);
            (on_listen_port_saved)(text);
            if let Some(a) = app_weak.upgrade() {
                a.set_status(
                    if ok {
                        "端口已保存，下次启动被控端生效".to_string()
                    } else {
                        "端口不合法：1024~65535".to_string()
                    }
                    .into(),
                );
            }
        });
    }

    app.run().map_err(|e| format!("事件循环失败: {e}"))
}
