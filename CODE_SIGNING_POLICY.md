# Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

## 签名对象

本项目对以下产物申请签名：

- `rd.exe`（主程序）
- 发布用的安装包
- 驱动包中的 `.cat` / `.dll`（如项目后续包含自研驱动）

## 签名流程

- 构建：GitHub Actions，工作流定义在 `.github/workflows/`
- 签名：构建完成后由 SignPath 的 CI 集成完成，私钥不离开 SignPath 的 HSM
- 发布：签名后的产物上传到 GitHub Releases

## 承诺

- 所有签名的二进制都由本仓库的公开源码构建，不存在本地构建后上传签名的情况
- 签名产物不包含恶意代码、不修改用户系统配置、不收集与功能无关的数据
- 不将签名能力用于本仓库以外的代码

## 仓库

- 源码：https://github.com/00-git/remodedesk
- 许可证：MIT（见 `LICENSE`）
