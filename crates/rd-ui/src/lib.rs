//! Slint 界面层。
//!
//! 和 rd-win 的分工：Slint 负责窗口、设备列表、表单；视频是 D3D11 原生子窗口，
//! 之后会覆盖在界面的视频区上。

slint::include_modules!();

pub struct UiCallbacks {
    pub on_connect: Box<dyn Fn(String, String)>,
    pub on_host: Box<dyn Fn(String)>,
    pub on_device_picked: Box<dyn Fn(usize)>,
}

/// 打开主窗口并跑事件循环。
pub fn run(my_id: String, device_rows: Vec<String>, cb: UiCallbacks) -> Result<(), String> {
    let app = AppWindow::new().map_err(|e| format!("创建窗口失败: {e}"))?;
    app.set_my_id(my_id.into());

    let rows: slint::ModelRc<slint::SharedString> =
        std::rc::Rc::new(slint::VecModel::from(
            device_rows.into_iter().map(|s| s.into()).collect::<Vec<slint::SharedString>>(),
        ))
        .into();
    app.set_device_rows(rows);
    app.set_status("就绪".into());

    {
        let app_weak = app.as_weak();
        app.on_connect_clicked(move |addr, code| {
            if let Some(a) = app_weak.upgrade() {
                a.set_status(format!("正在连接 {addr} …").into());
            }
            (cb.on_connect)(addr.to_string(), code.to_string());
        });
    }
    {
        let app_weak = app.as_weak();
        app.on_host_clicked(move |code| {
            if let Some(a) = app_weak.upgrade() {
                a.set_status("等待控制端连接…".into());
            }
            (cb.on_host)(code.to_string());
        });
    }
    {
        let w = app.as_weak();
        app.on_device_picked(move |i| {
            if let Some(a) = w.upgrade() {
                a.set_status(format!("选中第 {i} 台设备").into());
            }
            (cb.on_device_picked)(i as usize);
        });
    }

    app.run().map_err(|e| format!("事件循环失败: {e}"))
}