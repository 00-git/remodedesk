//! 第三方驱动检测。
//!
//! 策略：不自研驱动（自研需要代码签名证书，个人拿不到）。
//! 虚拟显示器用 MTT 的 Virtual Display Driver，虚拟手柄用 ViGEmBus，
//! 两者都已经被 SignPath / Nefarius 签过名，用户装完就能用。
//!
//! 等项目攒够知名度、申请到自己的签名，再把这部分换成自研实现。

use windows::Win32::Graphics::Dxgi::*;

#[derive(Debug, Clone)]
pub struct DriverStatus {
    pub name: String,
    pub kind: &'static str,
    pub found: bool,
    pub detail: String,
    pub url: &'static str,
}

/// 枚举 DXGI 适配器，找虚拟显示器（MTT VDD 会注册成一个显示器设备）。
pub fn detect_virtual_display() -> DriverStatus {
    let mut found = false;
    let mut names: Vec<String> = Vec::new();
    unsafe {
        if let Ok(factory) = CreateDXGIFactory1::<IDXGIFactory1>() {
            let mut i = 0;
            while let Ok(adapter) = factory.EnumAdapters1(i) {
                i += 1;
                if let Ok(desc) = adapter.GetDesc1() {
                    let name = String::from_utf16_lossy(
                        &desc.Description[..desc
                            .Description
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(desc.Description.len())],
                    );
                    // 虚拟显示驱动的名字里通常带 Virtual / MTT / VDD
                    let lower = name.to_lowercase();
                    if lower.contains("virtual") || lower.contains("mtt") || lower.contains("vdd") {
                        found = true;
                        names.push(name.clone());
                    }
                    // 还要看它有没有挂显示器输出
                    let mut j = 0;
                    while let Ok(output) = adapter.EnumOutputs(j) {
                        j += 1;
                        let Ok(od) = output.GetDesc() else { continue };
                        let n = od.DeviceName.iter().position(|&c| c == 0).unwrap_or(32);
                        let oname = String::from_utf16_lossy(&od.DeviceName[..n]);
                        if lower.contains("virtual") || lower.contains("mtt") {
                            names.push(oname);
                        }
                    }
                }
            }
        }
    }
    let detail = if found {
        format!("已检测到：{}", names.join(", "))
    } else {
        "未检测到虚拟显示器".to_string()
    };
    DriverStatus {
        name: "Virtual Display Driver".into(),
        kind: "虚拟显示器",
        found,
        detail,
        url: "https://github.com/VirtualDrivers/Virtual-Display-Driver",
    }
}

/// 查 ViGEmBus 驱动服务是否安装。
#[cfg(windows)]
pub fn detect_vigem() -> DriverStatus {
    use windows::Win32::System::Services::*;
    let found = unsafe {
        // 用服务控制管理器查 "ViGEmBus"，不需要管理员权限
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
            return DriverStatus {
                name: "ViGEmBus".into(),
                kind: "虚拟手柄",
                found: false,
                detail: "无法查询服务（权限不足）".into(),
                url: "https://github.com/nefarius/ViGEmBus",
            };
        };
        let name = windows::core::w!("ViGEmBus");
        let ok = if let Ok(svc) = OpenServiceW(scm, name, SERVICE_QUERY_STATUS) {
            let _ = CloseServiceHandle(svc);
            true
        } else {
            false
        };
        let _ = CloseServiceHandle(scm);
        ok
    };
    DriverStatus {
        name: "ViGEmBus".into(),
        kind: "虚拟手柄",
        found,
        detail: if found {
            "已安装".to_string()
        } else {
            "未安装（做手柄支持才需要）".to_string()
        },
        url: "https://github.com/nefarius/ViGEmBus",
    }
}

pub fn detect_all() -> Vec<DriverStatus> {
    vec![detect_virtual_display(), detect_vigem()]
}
