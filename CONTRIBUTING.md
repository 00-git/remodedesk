# 分支与提交规范

## 分支模型

```
main        只放发布版本。任何提交进 main 都必须来自 develop 的合并（打 tag）
 ↑
develop     集成分支。功能分支都并到这里，CI 全绿才允许合并
 ↑
feature/*   一个工单一条分支，从 develop 切出，完成后 PR 回 develop
```

### 分支命名

| 前缀 | 用途 | 例子 |
| --- | --- | --- |
| `feature/` | 新功能 | `feature/audio-transport` |
| `fix/` | 缺陷修复 | `fix/idle-screen-black` |
| `perf/` | 性能优化 | `perf/nvenc-register-cache` |
| `docs/` | 文档 | `docs/contributing` |

分支名带上工单号更利于回溯：`feature/22-audio-transport`。

### 合并规则

- `feature/*` → `develop`：**用 PR**，不要直接 push
- `develop` → `main`：**只在发版时**，用 PR + tag
- 禁止直接往 `main` 提交

## 提交信息

采用 Conventional Commits：

```
<type>(<scope>): <一句话说明>

<可选：为什么这么改，尤其是取舍>
```

type：`feat` / `fix` / `perf` / `refactor` / `test` / `docs` / `chore` / `build`
scope：`core` / `net` / `win` / `cli` / `audio` / `gui` / `ci` / `driver`

### 硬性要求

1. **一个提交只做一件事**。功能和格式化分开，重构和修 bug 分开。
2. **不要把多个模块混进一个提交**。反面例子：`3e613c4` 同时加了音频采集和 GUI 骨架。
3. 提交信息里写清"为什么"，代码本身只说明"做了什么"。
4. 涉及安全性质的改动（加密、认证、nonce、权限）必须在正文里单独说明。

## 依赖与体积

**体积是软约束，不是设计原则。**

要守住的目标只有两条：

1. 用户下载的是**一个安装包**（setup.exe），不是一堆文件
2. 装完就能用，不需要用户自己装运行时

**不代表「不用依赖」。** 需要的时候该用就用，优先纯 Rust；动手前看一眼体积预算：

| 类别 | 预算 |
| --- | --- |
| 主程序 exe | 20 MB 以内（当前约 6 MB，Slint 占大头） |
| 安装包 | 100 MB 以内 |

反面例子（本仓库真实发生过）：为了省 200 KB，纠结配置是用 `serde_json` 还是自己写 TSV 解析。
**200 KB 换来的结构清晰度和扩展性远比体积值钱**，这种纠结属于方向错误。

## 回溯约定

历史里程碑用 tag 标记，不重写提交历史：

```
git tag -l                 # 查看里程碑
git show m1-security-complete
```

| 标签 | 含义 |
| --- | --- |
| `m1-security-complete` | 身份/授权/握手/加密/权限完成 |
| `m2-multiplexing` | 多路复用协议层完成 |
| `audio-capture` | 音频采集与重采样完成 |
| `v0.1.0-alpha` | 加密连接可用（音频未接通） |

## 发布流程

```bash
# 1. develop 上验证
git checkout develop && cargo test --release --workspace

# 2. 合并到 main（PR）
gh pr create --base main --head develop --title "release: v0.x.x"

# 3. 打标签，CI 自动构建
git tag v0.x.x && git push origin v0.x.x
```

发布产物由 GitHub Actions 的 `release` 工作流生成（MSVC + 静态 CRT，不依赖非系统 DLL）。

## 合并权限（2026-12-09 补充）

**合并前必须征得主人同意。** 代理可以开分支、提交、开 PR，但**不能自己点合并**——
要先说一句"这个 PR 可以合吗"，得到明确同意后再执行。

### 为什么

1. **合并不可逆地改变代码状态**：squash 合并会把整条分支压成一个提交，
   分支上原本的提交结构和意图就没了
2. **覆盖无法逐条回溯**：两条分支合并后，出问题只能 revert 整个 squashed 提交，
   没法精准摘掉某一条
3. **审查被跳过**：PR 存在的意义就是让人看到 diff，自动合并等于把这份审查省掉了

### 具体规定

- ❌ 未经同意，代理不得执行 `gh pr merge`、`git merge`、`git push --force` 到共享分支
- ❌ 代理不得删除已合并的远程分支
- ✅ 代理可以创建分支、提交、推送、开 PR
- ✅ 代理可以在自己的 feature 分支上做任何事（包括 rebase 自己的分支）
- ✅ 需要验证两条分支是否兼容时，用 `git merge --no-commit` 试，然后 `git merge --abort`

### 操作流程

```
代理：把 PR 准备好了，里面有 X、Y、Z，可以合吗？
主人：合 / 先等等 / 我看看
代理：得到"合"之后才执行 gh pr merge
```

合并在提交信息里注明授权人，便于回溯。