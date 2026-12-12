# 许可说明

## 本项目

| 路径 | 许可证 |
| --- | --- |
| `crates/`、`scripts/`、文档 | MIT，见 `LICENSE` |

## 第三方驱动（运行时依赖，不随仓库分发）

驱动部分不自研。自研 Windows 驱动需要代码签名证书，个人拿不到；
改用已经签过名的开源驱动，用户装完即可使用。

| 组件 | 用途 | 许可证 | 签名方 | 版权 |
| --- | --- | --- | --- | --- |
| [Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) | 虚拟显示器（144Hz / 无头） | MIT（修改部分 CC0） | SignPath Foundation | © 2024 Virtual Display |
| [ViGEmBus](https://github.com/nefarius/ViGEmBus) | 虚拟手柄 | BSD-3-Clause | Nefarius Software Solutions | © 2016-2020 Nefarius Software Solutions e.U. |

完整许可文本在 `third-party/licenses/`。

### 分发方式

- **我们不打包、不修改、不重新签名**这两个驱动的二进制
- `scripts/install-drivers.ps1` 在安装时从官方 GitHub Releases 下载，
  打印 SHA256 后调用官方安装程序
- 两份许可证都允许再分发（BSD-3 / MIT），所以打包也是合法的；
  选择不打包是工程取舍（仓库体积、签名完整性、版本陈旧）

### 为什么保留版权声明

BSD-3-Clause 要求二进制分发时在文档中复现版权声明和免责声明；
MIT 要求在所有副本中保留版权声明和许可声明。本文件与
`third-party/licenses/` 下的全文即为此用途。

## 第三方库

| 库 | 许可证 |
| --- | --- |
| openh264 (Cisco) | BSD-2-Clause |
| windows-rs | MIT / Apache-2.0 |
| NVENC 头文件 (FFmpeg nv-codec-headers) | MIT |

## 驱动安装

驱动不自研，使用两个已签名的开源驱动。仓库**不打包、不修改、不重新签名**它们的二进制，
而是在安装时由脚本从官方 GitHub Releases 下载、打印 SHA256 后调用官方安装程序：

```
.\scripts\install-drivers.ps1 -What vdd      # 虚拟显示器
.\scripts\install-drivers.ps1 -What vigem    # 虚拟手柄
.\scripts\install-drivers.ps1 -What all
```

需要管理员权限。不把安装包放进仓库，原因是体积、签名完整性与版本陈旧三方面。

## 代码签名

本项目计划通过 [SignPath.io](https://signpath.io)（证书由 [SignPath Foundation](https://signpath.org) 提供）
为发布产物签名。签名对象为 `rd.exe` 与安装包；私钥保存在 SignPath 的 HSM 中，不离开签名服务。

承诺：所有签名二进制均由本仓库公开源码构建，不存在本地构建后上传签名的情况；
签名产物不含恶意代码、不修改用户系统配置、不收集与功能无关的数据；签名能力不用于本仓库以外的代码。
