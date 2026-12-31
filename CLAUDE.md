# keyvault 开发约定

自用密码管理工具：Rust + Slint，Windows 优先，数据格式是 KeePass KDBX。官方 KeePassXC 必须随时能打开 keyvault 写过的库。整个仓库都按安全相关代码对待。

## 目录

- `crates/keyvault-core`：数据层。解锁、安全保存、备份、外部修改检测、数据模型读写 API（`model.rs`）、KeePassXC 格式的 SSH 密钥条目（`ssh.rs`，`KeeAgent.settings` 必须和 KeePassXC 写出的字节一致）、SSH 代理客户端（`agent.rs`，Windows 命名管道）。
- `crates/kdbx-interop`：KDBX 往返回归测试，和官方 KeePassXC（`keepassxc-cli`）互相读写校验。
- `crates/keyvault-app`：界面（Slint，可执行文件 `keyvault`），只通过 `keyvault-core` 的公开 API 读写数据库。`session.rs` 是不依赖窗口的状态和逻辑（单元测试在这里），`ui.rs` 只负责把它渲染到 `ui/app.slint` 并转发操作；图标是 `ui/icons/` 里自带的 SVG，不用系统字体里的符号。`tests/keepassxc.rs` 是和 KeePassXC 的界面层验收测试（需要 `KPXC_CLI`），`tests/agent.rs` 是和真实 Windows SSH 代理的端到端测试（需要 `KEYVAULT_AGENT_TEST=1`，会临时往用户的代理里加一把测试密钥），`examples/screenshots.rs` 用示例库生成界面截图，`examples/make_icons.rs` 从 `assets/logo*.svg` 生成 `keyvault.ico` 和窗口图标 PNG（改了 SVG 要重新生成并一起提交）。
- 安全基础（第 4 阶段）：密码生成器在 `keyvault-core` 的 `generator.rs`（系统 CSPRNG、拒绝采样，不自己实现密码学）；`keyvault-app` 里 `clipboard.rs` 管复制（条目里的值带「不进剪贴板历史 / 云剪贴板」标记，到时间且剪贴板里还是它才清空），`idle.rs` + `ui.rs` 的 `watch_input` 管闲置自动锁定（只认本窗口的键盘、鼠标点击、滚轮、输入法），`settings.rs` 是 `%APPDATA%\keyvault\settings.toml`，`zalloc.rs` 是释放时清零的全局分配器（`main.rs` 和截图工具装上）。锁定统一走 `ui.rs` 的 `lock_now`：新增界面属性如果可能显示条目内容，要在 `clear_main` / `clear_detail` 里清空，截图工具在自动锁定后会逐个检查。`tests/clipboard.rs` 用真实剪贴板（需要 `KEYVAULT_CLIPBOARD_TEST=1`，CI 会跑），`tests/zero_alloc.rs` 在清零分配器下跑完整读写流程。
- 截图工具和测试不读写用户自己的设置文件：用 `App::with_settings_path` 指到临时目录。
- 密码输入框一律用 `app.slint` 里的 `PasswordField`（只有一个显示按钮），不要用 `LineEdit` 的密码模式（它自带另一个显示按钮）。
- 编辑条目时 `Editor` 必须持有条目的完整草稿：`update_entry` 会删掉草稿里没列出的自定义字段。
- 会话测试用 `Session::with_agent` 传入假代理，不要在单元测试里碰真实的 SSH 代理；截图工具同样用假代理。

## 提交前必须通过

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --workspace -- -D warnings
cargo test --workspace
```

动了 `keyvault-core` 的读写、保存或模型代码，还要在本机跑一遍往返测试（需要 KeePassXC 的 `keepassxc-cli.exe`）：

```powershell
$env:KPXC_CLI = "C:\Program Files\KeePassXC\keepassxc-cli.exe"
cargo run --release -p kdbx-interop -- $env:TEMP\kdbx-interop 3
```

CI（`.github/workflows/ci.yml`）每次都跑以上检查，并对最新官方 KeePassXC 跑往返测试，8 种加密组合必须全部通过。

## 硬性规矩

- 加密和文件格式只用 `keepass`（keepass-rs）和 `ssh-key`，不自创格式，不自己实现密码学。
- `keepass` 在根 `Cargo.toml` 里用 `=` 锁定版本。升级必须单独提交，并通过往返测试。
- 开发和测试只用临时生成的测试数据库和密钥文件，仓库里不放任何真实密码、私钥或令牌，不碰用户本机的真实数据库。`.gitignore` 已排除 `*.kdbx`、`*.key`、`*.keyx`。
- 不擅自启动、停止或修改系统服务（例如 Windows 的 ssh-agent）；结束进程只按自己启动的 PID。
- 明文（密码、密钥文件内容、附件）用 `Zeroizing` 持有；给界面的快照类型在 `Debug` 输出里隐去明文。

## 数据层约定

- 界面修改条目一律走 `Vault` 的模型方法（`update_entry`、`add_attachment`、`remove_attachment` 等）。它们会先把旧版本放进历史，再按库里的历史上限裁剪，和 KeePassXC 一致。直接改 `db_mut()` 会绕过这些。
- 保存一律走 `Vault::save`。文件被其他程序改过时它返回 `VaultError::ExternalChange` / `FileMissing`，界面提示用户重新加载；只有用户明确确认覆盖时才调用 `save_overwrite`。
- `VaultError` 的提示文字是中文，界面直接显示，新增错误也要写中文。
- keepass-rs 只能写 KDBX 4.1，需要 KeePassXC 2.7 以上才能打开；这一点要在界面和 README 里说明。

## 代码风格

- 注释和文档注释用英文，面向用户的文字（错误提示、界面、README）用中文。
- 提交信息用 Conventional Commits。
