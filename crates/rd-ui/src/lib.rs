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
}

/// 打开主窗口并跑事件循环。
pub fn run(my_id: String, devices: Vec<DeviceItem>, cb: UiCallbacks) -> Result<(), String> {
    // 回调要活到事件循环结束，先把它们从结构体里取出来（不能借用参数）
    let UiCallbacks {
        on_connect_device,
        on_host,
        on_minimize,
        on_maximize,
        on_close,
        on_drag,
        on_toolbar,
    } = cb;

    let app = AppWindow::new().map_err(|e| format!("创建窗口失败: {e}"))?;
    app.set_my_id(my_id.into());

    let rows: Vec<DeviceRow> = devices.iter().map(|d| d.to_row()).collect();
    let model: slint::ModelRc<DeviceRow> = std::rc::Rc::new(slint::VecModel::from(rows)).into();
    let empty = devices.is_empty();
    app.set_devices(model);
    app.set_selected(if empty { -1 } else { 0 });
    app.set_status("就绪".into());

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
                if label == "设置" {
                    a.set_status("设置页还没做（#34）".into());
                } else {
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

    app.run().map_err(|e| format!("事件循环失败: {e}"))
}
