# 安装第三方驱动（脚本版）

本脚本帮你装两个已签名的开源驱动。**我们不分发、不修改它们的二进制**，
而是在运行时从官方 GitHub Releases 下载、显示校验值，再调用官方安装程序。

```
.\scripts\install-drivers.ps1 -What vdd      # 装虚拟显示器
.\scripts\install-drivers.ps1 -What vigem    # 装虚拟手柄
.\scripts\install-drivers.ps1 -What all
```

需要管理员权限（安装驱动）。

## 为什么不把安装包放进仓库

1. **体积**：驱动安装包几 MB，放进 git 会让仓库变臃肿
2. **签名完整性**：官方发布的二进制签名有效，我们转手一次没有任何好处
3. **版本陈旧**：上游更新后，仓库里的副本就过期了

许可证方面：ViGEmBus 是 BSD-3-Clause，Virtual Display Driver 是 MIT（改动部分 CC0），
**两者都允许再分发**，我们也保留了完整许可文本（见 `third-party/licenses/`）。
所以"能打包"和"该不该打包"是两件事——这里选前者之外的做法，纯粹是工程取舍。

## 校验

脚本会打印下载文件的 SHA256，并和 GitHub API 给的 release 信息对照。
如果你想要更强的保证，可以手动去 Releases 页面核对。

## 脚本内容

见同目录 `install-drivers.ps1`。
