# keyvault

自用密码管理工具：Rust + Slint，Windows 优先。数据格式就是 KeePass 的 KDBX，官方 KeePassXC 随时能打开同一个数据库，作为退路。

技术验证见 [keyvault-spike](https://github.com/GIS-Labs/keyvault-spike)。

## 当前进度

分阶段交付：数据层 → 界面 → 模板和 SSH → 安全基础 → 打包。

- [x] 数据层（`crates/keyvault-core`）
- [ ] 界面
- [ ] 模板和 SSH
- [ ] 安全基础
- [ ] 打包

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

覆盖 AES-256 / ChaCha20 × Argon2d / Argon2id × 主密码 / 主密码+密钥文件，共 8 种组合，每种 3 轮“KeePassXC 改并保存 → keyvault 读、校验、改、保存 → KeePassXC 读并校验”。CI 每次都对最新官方 KeePassXC 跑一遍。

## 许可

MIT 或 Apache-2.0，任选其一。
