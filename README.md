# keyvault

自用密码管理工具：Rust + Slint，Windows 优先。数据格式就是 KeePass 的 KDBX，官方 KeePassXC 随时能打开同一个数据库，作为退路。

技术验证见 [keyvault-spike](https://github.com/GIS-Labs/keyvault-spike)。

## 当前进度

分阶段交付：数据层 → 界面 → 模板和 SSH → 安全基础 → 打包。

- [x] 数据层（`crates/keyvault-core`）
- [x] 界面（`crates/keyvault-app`，第 2 阶段）
- [x] 模板和 SSH（第 3 阶段）
- [ ] 安全基础
- [ ] 打包

## 界面（第 2 阶段）

- 解锁：选择数据库，输入主密码，可选密钥文件（`.key` / `.keyx`）。主密码留空表示不用主密码，和 KeePassXC 一样。
- 新建数据库：选保存位置，主密码输两次，可选同时生成 `.keyx` 密钥文件。加密和 KeePassXC 默认一致（KDBX 4、AES-256、Argon2id，64 MiB），自动建好「服务器」「Git」「网站」「SSH 密钥」分组。
- 左侧分组树（含回收站），中间条目列表和搜索（标题、用户名、网址、备注、标签，不搜密码），右侧详情卡片。
- 条目查看、编辑、新建、删除。删除先移到回收站；在回收站里再删才是永久删除。
- 常用字段直接显示；自定义字段、附件、历史记录收在「高级」里。密码和受保护的字段默认隐藏，点「显示」才给界面。
- 每次修改立即保存（走数据层的安全保存和备份）。文件被 KeePassXC 等程序改过时，顶部提示「重新加载」；如果你还有没保存的修改，可以选择覆盖保存（对方的版本先进备份）。
- 窗口图标和解锁页用 `crates/keyvault-app/assets/` 里的 Logo（盾牌加锁孔）；`keyvault.ico`（16–256 px）留给打包时做 exe 图标，用 `cargo run -p keyvault-app --example make_icons` 从 SVG 重新生成。
- Windows 11 上标题栏颜色和界面背景一致（系统标题栏，只改颜色）；Windows 10 保持系统默认样式。
- KDBX 3.1 的库（keepassxc-cli 和较老版本 KeePassXC 写出的格式）只能查看：keepass-rs 不能把 3.1 升级保存。界面会提示先在 KeePassXC 里把格式改为 KDBX 4。
- 还没有：复制密码到剪贴板、自动锁定、密码生成器（第 4 阶段）；附件的添加、删除和导出。

运行：`cargo run --release -p keyvault-app`（可执行文件名 `keyvault.exe`，可以把数据库路径作为参数传入）。CI 每次构建都上传 `keyvault-windows-x64` 产物。

界面截图（全部用临时生成的示例库）：

```powershell
cargo run -p keyvault-app --example screenshots -- $env:TEMP\keyvault-shots
```

## 模板和 SSH（第 3 阶段）

- 点条目列表上方的「+」先选类型：SSH 密钥、Git 令牌、服务器账号、网站账号、空白条目。当前分组是根分组或回收站时，模板条目放进同名分组（「SSH 密钥」「Git」「服务器」「网站」），否则放在当前分组。
- **一步新建 SSH 密钥**：填标题和注释，点「生成」。keyvault 用 `ssh-key` 库生成 ed25519 密钥，写进新条目，保存后加入 Windows 的 SSH 代理，并把公钥复制到剪贴板。条目里的内容和 KeePassXC「SSH 代理」页生成的一样：
  - 附件 `id_ed25519`（OpenSSH 私钥，受保护）、`id_ed25519.pub`（公钥）；
  - 附件 `KeeAgent.settings`，字节和 KeePassXC 写出的完全一致，KeePassXC 打开同一个库能直接识别、加载这个密钥。
- SSH 密钥条目的详情里显示公钥和指纹，可以复制公钥、手动加入或移出代理，勾选「解锁时自动加入 SSH 代理」。
- **解锁时加入、锁定时移除**：解锁后，设了「解锁时加入」的密钥（KeePassXC 里的同名选项）自动加入代理，回收站里的不加；锁定或退出 keyvault 时，移除本次加入的、设了「关闭时移除」的密钥。有口令的私钥用条目的密码解开（和 KeePassXC 一样）；KeeAgent 设置里的「使用前确认」「限时」会按约束传给代理。
- **代理服务没运行**：Windows 的「OpenSSH Authentication Agent」服务没启动时，条目照常保存，界面提示怎么启动（以管理员身份运行 `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`）。keyvault 自己不会启动或修改系统服务。
- **Git 令牌**：平台、令牌（存在密码字段，KeePassXC 里就是密码）、权限范围、过期日期。过期日期用 KDBX 自带的过期时间，KeePassXC 也会显示；30 天内过期或已过期的条目在列表里有时钟图标，详情里有「N 天后过期」提示，解锁时状态栏也会提醒。
- **服务器账号**：主机、端口、用户名、密码，可以从下拉框关联一个 SSH 密钥条目。关联存成 KeePass 字段引用（`{REF:T@I:…}`），KeePassXC 显示为那个条目的标题。详情里给出可以复制的 `ssh` 连接命令。
- **网站账号**：网址、用户名、密码。
- 模板类型记在条目的 CustomData（`KeyVault.Template`）里；KeePassXC 保存时会保留它，不显示在字段列表中。模板字段是普通的自定义字段，KeePassXC 里照常能看到和编辑。

注意：Windows 的 SSH 代理会把加入的密钥持久保存（加密存在当前用户的注册表里），重启后还在。keyvault 正常锁定或退出时会移除它们；如果 keyvault 被强制结束，可以用 `ssh-add -d` 或 `ssh-add -D` 手动移除。

## 数据层做了什么

- 加密和文件格式全部交给 [keepass-rs](https://crates.io/crates/keepass)（锁定 `=0.18.14`），不自己实现密码学。
- 解锁：主密码、密钥文件，或两者组合。`.keyx`（XML 2.0）密钥文件会校验校验和，损坏时明确报错，而不是悄悄算出另一把钥匙。
- 安全保存：
  1. 序列化后立即用同一把钥匙解密一遍，分组 / 条目 / 附件数量一致才继续；
  2. 把磁盘上的当前文件备份到同目录的 `.keyvault-backups/`，默认保留最近 10 份（备份仍是 `.kdbx`，KeePassXC 能直接打开）；
  3. 在同目录写临时文件并刷盘，再原子替换原文件。任何一步失败，原文件都不变。
- 外部修改检测：记录上次读写时文件内容的 SHA-256。文件被其他程序（例如 KeePassXC）改过或删除时，保存会被拒绝，由界面提示“重新加载”；用户确认覆盖时，对方的版本也会先进备份。
- 数据模型读写 API（`model.rs`）：分组树、条目列表、条目详情（标准字段、自定义字段、附件、历史记录），以及新建分组、改名、新建和修改条目、增删附件。
- 修改条目时旧版本进入条目历史，与 KeePassXC 一致；没有实际改动的编辑不产生历史。历史按库里的「最多保留份数 / 大小」裁剪（库里没设时用 KeePassXC 的默认值 10 份、6 MiB），只被裁掉的旧版本用到的附件同时删除。

## 格式说明

keepass-rs 只能写 **KDBX 4.1**。KeePassXC 2.7 及以上、KeePass 2.48 及以上都能打开；更老的客户端打不开 keyvault 保存过的库。

## 开发

```powershell
cargo test --workspace
```

KDBX 往返回归测试（需要 KeePassXC 的 `keepassxc-cli.exe`；所有数据库都是临时生成的测试库）：

```powershell
$env:KPXC_CLI = "C:\Program Files\KeePassXC\keepassxc-cli.exe"
cargo run --release -p kdbx-interop -- $env:TEMP\kdbx-interop 3
```

和 KeePassXC 的界面层验收测试（KeePassXC 写出的库 → keyvault 编辑、新建、删除 → KeePassXC 打开校验 → KeePassXC 再改 → keyvault 读到）：

```powershell
cargo test -p keyvault-app --test keepassxc   # 没设 KPXC_CLI 时自动跳过
```

其中也包括 SSH 密钥和模板条目：KeePassXC 导出的私钥、公钥、`KeeAgent.settings` 和 keyvault 写入的逐字节一致，字段引用被解析成密钥条目的标题；KeePassXC 改过并保存后，keyvault 仍能读出密钥、模板类型和过期日期。

和真实 Windows SSH 代理的端到端测试（会往你的代理里临时加一把测试密钥再移除，所以默认跳过；需要代理服务在运行）：

```powershell
$env:KEYVAULT_AGENT_TEST = "1"
cargo test -p keyvault-app --test agent -- --nocapture
```

它检查：新建的密钥 `ssh-add -l` 能看到，代理能用它签名（`ssh-keygen -Y sign` / `verify`，等同于 SSH 登录时的签名），锁定后移除，再解锁又自动加入。

往返测试覆盖 AES-256 / ChaCha20 × Argon2d / Argon2id × 主密码 / 主密码+密钥文件，共 8 种组合，每种 3 轮“KeePassXC 改并保存 → keyvault 读、校验、改、保存 → KeePassXC 读并校验”。CI 每次都对最新官方 KeePassXC 跑一遍。

## 许可

MIT 或 Apache-2.0，任选其一。
