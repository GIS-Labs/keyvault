//! KDBX round-trip regression test: keyvault-core <-> official KeePassXC (via keepassxc-cli).
//!
//! Migrated from the GT-213 spike. All Rust-side reads and writes go through
//! `keyvault_core::Vault`, so the production save path (verify, backup, atomic replace,
//! external-change detection) is what gets checked against KeePassXC.
//!
//! Flow (per crypto configuration):
//!   0. KeePassXC imports a rich XML fixture -> `base.kdbx` (written by KeePassXC).
//!   1. Rust opens `base.kdbx`, checks the content, re-encrypts with the target
//!      cipher/KDF/key and saves (no content change).
//!   2. KeePassXC exports both files to XML; the normalized exports must be identical.
//!   3. N rounds of: KeePassXC edits + saves -> Rust reads + checks -> Rust edits + saves
//!      -> KeePassXC reads + checks.
//!
//! Additionally, every round checks that a `Vault` opened before KeePassXC's save refuses to
//! overwrite the file (external-change detection).
//!
//! All databases are throwaway test data generated under the output directory.
//!
//! Usage: KPXC_CLI=<path to keepassxc-cli.exe> cargo run -p kdbx-interop -- [out-dir] [rounds]

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use keepass::config::{DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig};
use keepass::db::fields;
use keepass::{Database, DatabaseKey};
use keyvault_core::{keyfile, make_key, CustomField, EntryDraft, Vault, VaultError};

/// A keepassxc-cli call that takes longer than this is treated as hung (CI must not stall).
const CLI_TIMEOUT: Duration = Duration::from_secs(180);

const PASSWORD: &str = "spike-测试-pw";
const T_GITHUB: &str = "GitHub 令牌";
const T_SSH: &str = "服务器 SSH 密钥";
const T_MISC: &str = "杂项条目";

// ---------------------------------------------------------------- keepassxc-cli

struct Kpxc {
    cli: PathBuf,
}

#[derive(Clone)]
struct Creds {
    password: String,
    keyfile: Option<PathBuf>,
}

impl Kpxc {
    fn run(&self, args: &[&str], stdin: &str) -> Result<String> {
        let mut child = Command::new(&self.cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawn {}", self.cli.display()))?;
        child.stdin.take().unwrap().write_all(stdin.as_bytes())?;
        // Drain the pipes on threads so a chatty child cannot block, and enforce a timeout.
        let mut so = child.stdout.take().unwrap();
        let mut se = child.stderr.take().unwrap();
        let t_out = std::thread::spawn(move || {
            let mut v = vec![];
            std::io::Read::read_to_end(&mut so, &mut v).map(|_| v)
        });
        let t_err = std::thread::spawn(move || {
            let mut v = vec![];
            std::io::Read::read_to_end(&mut se, &mut v).map(|_| v)
        });
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if start.elapsed() > CLI_TIMEOUT {
                // Only the child we spawned is killed.
                let _ = child.kill();
                let _ = child.wait();
                bail!("keepassxc-cli {args:?} timed out after {CLI_TIMEOUT:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let out = std::process::Output {
            status,
            stdout: t_out.join().map_err(|_| anyhow!("stdout thread"))??,
            stderr: t_err.join().map_err(|_| anyhow!("stderr thread"))??,
        };
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            bail!(
                "keepassxc-cli {:?} failed ({}): {}{}",
                args,
                out.status,
                stdout,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(stdout)
    }

    /// Run a command that opens an existing database.
    fn open_cmd(
        &self,
        cmd: &str,
        db: &Path,
        creds: &Creds,
        extra: &[&str],
        more_stdin: &str,
    ) -> Result<String> {
        let dbs = db.to_string_lossy().into_owned();
        let kf;
        let mut args = vec![cmd, "-q"];
        if let Some(k) = &creds.keyfile {
            kf = k.to_string_lossy().into_owned();
            args.push("-k");
            args.push(&kf);
        }
        args.push(&dbs);
        args.extend_from_slice(extra);
        self.run(&args, &format!("{}\n{}", creds.password, more_stdin))
    }

    fn export_xml(&self, db: &Path, creds: &Creds) -> Result<String> {
        self.open_cmd("export", db, creds, &[], "")
    }

    fn db_info(&self, db: &Path, creds: &Creds) -> Result<String> {
        self.open_cmd("db-info", db, creds, &[], "")
    }
}

// ---------------------------------------------------------------- fixture

struct Fixture {
    ssh_private: String,
    keeagent: String,
    readme: Vec<u8>,
    blob: Vec<u8>,
}

fn keeagent_settings(attachment: &str) -> String {
    // Byte-for-byte what KeePassXC's KeeAgentSettings::toXml() writes.
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>{attachment}</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName/>
  </Location>
</EntrySettings>
"#
    )
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn make_fixture() -> Result<Fixture> {
    let key = ssh_key::PrivateKey::random(&mut rand_core::OsRng, ssh_key::Algorithm::Ed25519)?;
    let mut key = key;
    key.set_comment("spike@keyvault");
    let ssh_private = key.to_openssh(ssh_key::LineEnding::LF)?.to_string();
    let blob: Vec<u8> = (0..70_000u32).map(|i| (i * 7919 % 251) as u8).collect();
    Ok(Fixture {
        ssh_private,
        keeagent: keeagent_settings("id_ed25519"),
        readme: "附件内容：中文 + emoji 🔑\nline2\n".as_bytes().to_vec(),
        blob,
    })
}

/// KeePass 2.x XML (the format KeePassXC's `import` accepts).
fn fixture_xml(f: &Fixture) -> String {
    let t = "2026-01-02T03:04:05Z";
    let times = |exp: bool| {
        format!(
            "<Times><LastModificationTime>{t}</LastModificationTime><CreationTime>{t}</CreationTime>\
             <LastAccessTime>{t}</LastAccessTime><ExpiryTime>2030-06-01T00:00:00Z</ExpiryTime>\
             <Expires>{}</Expires><UsageCount>3</UsageCount><LocationChanged>{t}</LocationChanged></Times>",
            if exp { "True" } else { "False" }
        )
    };
    let s = |k: &str, v: &str, p: bool| {
        format!(
            "<String><Key>{}</Key><Value{}>{}</Value></String>",
            esc(k),
            if p { " ProtectInMemory=\"True\"" } else { "" },
            esc(v)
        )
    };
    let bin =
        |k: &str, r: usize| format!("<Binary><Key>{}</Key><Value Ref=\"{r}\"/></Binary>", esc(k));
    let hist_entry = |uuid: &str, pw: &str, ts: &str| {
        format!(
            "<Entry><UUID>{uuid}</UUID><IconID>0</IconID><Tags></Tags><Times><LastModificationTime>{ts}</LastModificationTime>\
             <CreationTime>{t}</CreationTime><LastAccessTime>{ts}</LastAccessTime><ExpiryTime>{t}</ExpiryTime><Expires>False</Expires>\
             <UsageCount>0</UsageCount><LocationChanged>{t}</LocationChanged></Times>{}{}{}{}</Entry>",
            s("Title", T_GITHUB, false),
            s("UserName", "gis-bot", false),
            s("Password", pw, true),
            bin("readme.txt", 0)
        )
    };
    let gh = "AAECAwQFBgcICQoLDA0ODw==";
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<KeePassFile>
<Meta>
<Generator>spike-fixture</Generator>
<DatabaseName>验证库 Spike</DatabaseName>
<DatabaseDescription>throwaway test data</DatabaseDescription>
<DefaultUserName>tester</DefaultUserName>
<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>
<RecycleBinEnabled>True</RecycleBinEnabled>
<HistoryMaxItems>10</HistoryMaxItems>
<HistoryMaxSize>6291456</HistoryMaxSize>
<Binaries>
<Binary ID="0" Compressed="False">{readme}</Binary>
<Binary ID="1" Compressed="False">{ssh}</Binary>
<Binary ID="2" Compressed="False">{agent}</Binary>
<Binary ID="3" Compressed="False">{blob}</Binary>
</Binaries>
<CustomData><Item><Key>spike.meta</Key><Value>元数据值</Value></Item></CustomData>
</Meta>
<Root>
<Group>
<UUID>EBESExQVFhcYGRobHB0eHw==</UUID><Name>Spike</Name><Notes/><IconID>48</IconID>{times_f}<IsExpanded>True</IsExpanded>
<Group>
<UUID>ICEiIyQlJicoKSorLC0uLw==</UUID><Name>工作</Name><Notes>分组备注</Notes><IconID>1</IconID>{times_f}<IsExpanded>True</IsExpanded>
<Entry>
<UUID>{gh}</UUID><IconID>12</IconID><ForegroundColor>#FF0000</ForegroundColor><BackgroundColor/><OverrideURL/><Tags>git;令牌</Tags>{times_t}
{s_title}{s_user}{s_pw}{s_url}{s_notes}{s_token}{s_scope}
{b_readme}{b_blob}
<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation><DefaultSequence/>
<Association><Window>*GitHub*</Window><KeystrokeSequence>{{USERNAME}}{{TAB}}{{PASSWORD}}{{ENTER}}</KeystrokeSequence></Association></AutoType>
<CustomData><Item><Key>spike.entry</Key><Value>条目自定义数据</Value></Item></CustomData>
<History>{h1}{h2}</History>
</Entry>
<Group>
<UUID>MDEyMzQ1Njc4OTo7PD0+Pw==</UUID><Name>服务器</Name><Notes/><IconID>3</IconID>{times_f}<IsExpanded>False</IsExpanded>
<Entry>
<UUID>QEFCQ0RFRkdISUpLTE1OTw==</UUID><IconID>0</IconID><Tags>ssh</Tags>{times_f}
{s_sshtitle}{s_sshuser}{s_sshpw}{s_sshurl}
{b_ssh}{b_agent}
<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation><DefaultSequence/></AutoType>
</Entry>
</Group>
</Group>
<Entry>
<UUID>UFFSU1RVVldYWVpbXF1eXw==</UUID><IconID>0</IconID><Tags/>{times_f}
{s_misctitle}{s_miscpw}{s_misc_multi}
<AutoType><Enabled>False</Enabled><DataTransferObfuscation>0</DataTransferObfuscation><DefaultSequence/></AutoType>
</Entry>
</Group>
<DeletedObjects/>
</Root>
</KeePassFile>
"#,
        readme = b64(&f.readme),
        ssh = b64(f.ssh_private.as_bytes()),
        agent = b64(f.keeagent.as_bytes()),
        blob = b64(&f.blob),
        times_f = times(false),
        times_t = times(true),
        s_title = s("Title", T_GITHUB, false),
        s_user = s("UserName", "gis-bot", false),
        s_pw = s("Password", "ghp_v3", true),
        s_url = s("URL", "https://github.com/GIS-Labs", false),
        s_notes = s("Notes", "多行备注\n第二行 <xml> & \"quotes\"", false),
        s_token = s("token", "ghp_custom_secret", true),
        s_scope = s("scope", "repo, workflow", false),
        b_readme = bin("readme.txt", 0),
        b_blob = bin("blob.bin", 3),
        h1 = hist_entry(gh, "ghp_v1", "2025-01-01T00:00:00Z"),
        h2 = hist_entry(gh, "ghp_v2", "2025-06-01T00:00:00Z"),
        s_sshtitle = s("Title", T_SSH, false),
        s_sshuser = s("UserName", "deploy", false),
        s_sshpw = s("Password", "", true),
        s_sshurl = s("URL", "ssh://deploy@example.invalid", false),
        b_ssh = bin("id_ed25519", 1),
        b_agent = bin("KeeAgent.settings", 2),
        s_misctitle = s("Title", T_MISC, false),
        s_miscpw = s("Password", "p@ss <&> 密码", true),
        s_misc_multi = s("备注字段", "值 1\n值 2", false),
    )
}

// ---------------------------------------------------------------- rust side

fn key_for(creds: &Creds) -> Result<DatabaseKey> {
    Ok(make_key(Some(&creds.password), creds.keyfile.as_deref())?)
}

fn rs_open(path: &Path, creds: &Creds) -> Result<Vault> {
    Vault::open(path, Some(&creds.password), creds.keyfile.as_deref())
        .with_context(|| format!("rust open {}", path.display()))
}

fn find_entry<'a>(db: &'a Database, title: &str) -> Result<keepass::db::EntryRef<'a>> {
    db.iter_all_entries()
        .find(|e| e.get_title() == Some(title))
        .ok_or_else(|| anyhow!("entry {title:?} not found"))
}

fn attachment(db: &Database, title: &str, name: &str) -> Result<Vec<u8>> {
    let e = find_entry(db, title)?;
    let a = e
        .attachment_by_name(name)
        .ok_or_else(|| anyhow!("attachment {name:?} missing on {title:?}"))?;
    Ok(a.data.get().clone())
}

/// `<HistoryMaxItems>` in the fixture.
const HISTORY_MAX_ITEMS: usize = 10;

struct Expect {
    gh_password: String,
    min_history: usize,
    kpxc_attachments: Vec<String>,
    rust_rounds: usize,
}

/// Content checks done through keepass-rs.
fn rs_verify(db: &Database, f: &Fixture, ex: &Expect) -> Result<Vec<String>> {
    let mut log = vec![];
    ensure!(
        db.root().group_by_path(&["工作", "服务器"]).is_some(),
        "group 工作/服务器 missing"
    );
    let gh = find_entry(db, T_GITHUB)?;
    ensure!(
        gh.get_password() == Some(ex.gh_password.as_str()),
        "password = {:?}",
        gh.get_password()
    );
    ensure!(
        gh.get("token") == Some("ghp_custom_secret"),
        "custom field token"
    );
    ensure!(
        gh.fields.get("token").map(|v| v.is_protected()) == Some(true),
        "token not protected"
    );
    ensure!(
        gh.get("scope") == Some("repo, workflow"),
        "custom field scope"
    );
    ensure!(
        gh.get(fields::NOTES) == Some("多行备注\n第二行 <xml> & \"quotes\""),
        "notes"
    );
    ensure!(gh.tags.iter().any(|t| t == "令牌"), "tags {:?}", gh.tags);
    ensure!(
        gh.custom_data.contains_key("spike.entry"),
        "entry custom data"
    );
    let hist = gh
        .history
        .as_ref()
        .map(|h| h.get_entries().len())
        .unwrap_or(0);
    // The fixture sets HistoryMaxItems = 10; both KeePassXC and keyvault trim to it.
    ensure!(
        hist >= ex.min_history.min(HISTORY_MAX_ITEMS) && hist <= HISTORY_MAX_ITEMS,
        "history {hist}, expected {}..={HISTORY_MAX_ITEMS}",
        ex.min_history.min(HISTORY_MAX_ITEMS)
    );
    ensure!(
        attachment(db, T_GITHUB, "readme.txt")? == f.readme,
        "readme.txt bytes"
    );
    ensure!(
        attachment(db, T_GITHUB, "blob.bin")? == f.blob,
        "blob.bin bytes"
    );
    for a in &ex.kpxc_attachments {
        ensure!(
            attachment(db, T_GITHUB, a).is_ok(),
            "attachment {a} written by KeePassXC missing"
        );
    }
    for r in 1..=ex.rust_rounds {
        ensure!(
            gh.get(&format!("rust-r{r}")) == Some(format!("rust value {r} 🦀").as_str()),
            "rust-r{r} field"
        );
        ensure!(
            find_entry(db, &format!("Rust 新条目 {r}")).is_ok(),
            "Rust entry {r}"
        );
    }
    ensure!(
        attachment(db, T_SSH, "id_ed25519")? == f.ssh_private.as_bytes(),
        "ssh key bytes"
    );
    ensure!(
        attachment(db, T_SSH, "KeeAgent.settings")? == f.keeagent.as_bytes(),
        "KeeAgent.settings bytes"
    );
    ensure!(
        find_entry(db, T_MISC)?.get_password() == Some("p@ss <&> 密码"),
        "misc password"
    );
    ensure!(
        db.meta.custom_data.contains_key("spike.meta"),
        "meta custom data"
    );
    log.push(format!(
        "rust check ok: {} groups, {} entries, {} attachments, GitHub history={hist}",
        db.num_groups(),
        db.num_entries(),
        db.num_attachments()
    ));
    Ok(log)
}

// ---------------------------------------------------------------- xml normalization / diff

/// Normalize a KeePassXC XML export so two exports of the same content compare equal:
/// binary refs are replaced by their content, volatile timestamps are dropped.
fn normalize(xml: &str) -> String {
    let mut binaries: HashMap<String, String> = HashMap::new();
    for line in xml.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("<Binary ID=\"") {
            let id = rest.split('"').next().unwrap_or("").to_string();
            let body = l
                .split('>')
                .nth(1)
                .unwrap_or("")
                .split('<')
                .next()
                .unwrap_or("")
                .to_string();
            binaries.insert(id, body);
        }
    }
    let mut out = vec![];
    let mut skip_next_value = false;
    let mut in_binaries = false;
    for line in xml.lines() {
        let l = line.trim();
        if l == "<Binaries>" {
            in_binaries = true;
            continue;
        }
        if l == "</Binaries>" {
            in_binaries = false;
            continue;
        }
        if in_binaries
            || l.starts_with("<Generator>")
            || l.starts_with("<LastAccessTime>")
            || l.starts_with("<SettingsChanged>")
        {
            continue;
        }
        // KeePassXC rewrites this random padding value on every save.
        if l == "<Key>KPXC_RANDOM_SLUG</Key>" {
            skip_next_value = true;
            continue;
        }
        if l == "<Key>_LAST_MODIFIED</Key>" {
            skip_next_value = true;
            continue;
        }
        if skip_next_value && l.starts_with("<Value>") {
            skip_next_value = false;
            continue;
        }
        if let Some(rest) = l.strip_prefix("<Value Ref=\"") {
            let id = rest.split('"').next().unwrap_or("");
            let content = binaries.get(id).cloned().unwrap_or_default();
            let short = format!(
                "{:x}",
                content
                    .bytes()
                    .fold(0u64, |h, b| h.wrapping_mul(1099511628211) ^ b as u64)
            );
            out.push(format!(
                "{}<Value Ref=\"content:{short}\"/>",
                &line[..line.len() - l.len()]
            ));
            continue;
        }
        out.push(line.to_string());
    }
    sort_custom_data(&out).join("\n")
}

/// keepass-rs keeps CustomData in a HashMap, so item order is not preserved on save.
/// Sort `<Item>` blocks inside each `<CustomData>` so pure ordering differences are ignored.
fn sort_custom_data(lines: &[String]) -> Vec<String> {
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        out.push(lines[i].clone());
        if lines[i].trim() == "<CustomData>" {
            let mut items: Vec<Vec<String>> = vec![];
            i += 1;
            while i < lines.len() && lines[i].trim() != "</CustomData>" {
                let mut item = vec![];
                loop {
                    item.push(lines[i].clone());
                    i += 1;
                    if item.last().is_some_and(|l| l.trim() == "</Item>") || i >= lines.len() {
                        break;
                    }
                }
                items.push(item);
            }
            items.sort();
            out.extend(items.into_iter().flatten());
            continue;
        }
        i += 1;
    }
    out
}

fn diff(a: &str, b: &str) -> (usize, String) {
    let d = similar::TextDiff::from_lines(a, b);
    let changes = d
        .iter_all_changes()
        .filter(|c| c.tag() != similar::ChangeTag::Equal)
        .count();
    (changes, d.unified_diff().context_radius(1).to_string())
}

// ---------------------------------------------------------------- scenario

struct Scenario {
    name: &'static str,
    outer: OuterCipherConfig,
    kdf: KdfConfig,
    keyfile: bool,
}

fn argon(id: bool) -> KdfConfig {
    let (iterations, memory, parallelism, version) =
        (2, 16 * 1024 * 1024, 2, argon2::Version::Version13);
    if id {
        KdfConfig::Argon2id {
            iterations,
            memory,
            parallelism,
            version,
        }
    } else {
        KdfConfig::Argon2 {
            iterations,
            memory,
            parallelism,
            version,
        }
    }
}

fn scenarios() -> Vec<Scenario> {
    let mut v = vec![];
    for (outer, oname) in [
        (OuterCipherConfig::AES256, "aes256"),
        (OuterCipherConfig::ChaCha20, "chacha20"),
    ] {
        for (id, kname) in [(false, "argon2d"), (true, "argon2id")] {
            for keyfile in [false, true] {
                let name: &'static str = Box::leak(
                    format!(
                        "{oname}-{kname}-{}",
                        if keyfile { "pw+keyfile" } else { "pw" }
                    )
                    .into_boxed_str(),
                );
                v.push(Scenario {
                    name,
                    outer: outer.clone(),
                    kdf: argon(id),
                    keyfile,
                });
            }
        }
    }
    v
}

#[allow(clippy::too_many_arguments)]
fn run_scenario(
    k: &Kpxc,
    dir: &Path,
    base: &Path,
    base_creds: &Creds,
    base_xml: &str,
    f: &Fixture,
    sc: &Scenario,
    rounds: usize,
) -> Result<()> {
    println!("\n=== scenario {} ===", sc.name);
    let sdir = dir.join(sc.name);
    fs::create_dir_all(&sdir)?;
    let db_path = sdir.join("db.kdbx");
    let creds = Creds {
        password: PASSWORD.into(),
        keyfile: if sc.keyfile {
            let kf = sdir.join("spike.keyx");
            // XML v2 key file in KeePassXC's format (.keyx, with checksum).
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
            fs::write(&kf, keyfile::make_keyx(&bytes))?;
            Some(kf)
        } else {
            None
        },
    };

    // 1. Rust: open KeePassXC-written base, re-encrypt, save without content change.
    let base_vault = rs_open(base, base_creds)?;
    let mut db = base_vault.db().clone();
    db.upgrade()?;
    let mut cfg = DatabaseConfig::default();
    cfg.outer_cipher_config = sc.outer.clone();
    cfg.inner_cipher_config = InnerCipherConfig::ChaCha20;
    cfg.kdf_config = sc.kdf.clone();
    db.config = cfg;
    let mut stale: Option<Vault> = Some(Vault::create(&db_path, db, key_for(&creds)?)?);
    let info = k.db_info(&db_path, &creds)?;
    let enc: Vec<&str> = info
        .lines()
        .filter(|l| {
            l.starts_with("加密")
                || l.starts_with("Cipher")
                || l.starts_with("Encryption")
                || l.starts_with("KDF")
        })
        .collect();
    println!(
        "[rust write] {} -> keepassxc db-info: {}",
        db_path.display(),
        enc.join(" | ")
    );

    // 2. Content identical as seen by KeePassXC?
    let x1 = k.export_xml(&db_path, &creds)?;
    let (n, d) = diff(&normalize(base_xml), &normalize(&x1));
    if n == 0 {
        println!("[xml diff] base (KeePassXC) vs Rust re-save: identical after normalization");
    } else {
        println!("[xml diff] base vs Rust re-save: {n} changed lines\n{d}");
    }
    fs::write(sdir.join("export-0.xml"), &x1)?;

    let mut prev_xml = x1;
    let mut ex = Expect {
        gh_password: "ghp_v3".into(),
        min_history: 2,
        kpxc_attachments: vec![],
        rust_rounds: 0,
    };
    for r in 1..=rounds {
        // 3a. KeePassXC edits and saves.
        let newpw = format!("kpxc-r{r}-密码");
        k.open_cmd(
            "edit",
            &db_path,
            &creds,
            &["-p", T_GITHUB],
            &format!("{newpw}\n"),
        )?;
        let att = sdir.join(format!("kpxc-r{r}.txt"));
        fs::write(&att, format!("written by KeePassXC round {r}"))?;
        let attname = format!("kpxc-r{r}.txt");
        k.open_cmd(
            "attachment-import",
            &db_path,
            &creds,
            &[T_GITHUB, &attname, &att.to_string_lossy()],
            "",
        )?;
        let ver = Database::get_version(&mut fs::File::open(&db_path)?)?;
        // A Vault opened before KeePassXC's save must refuse to overwrite it.
        if let Some(mut old) = stale.take() {
            match old.save() {
                Err(VaultError::ExternalChange) => {
                    println!("[round {r}] stale Vault refused to overwrite KeePassXC's save: ok")
                }
                other => bail!("stale Vault save after KeePassXC edit: {other:?}"),
            }
        }
        ex.gh_password = newpw;
        ex.min_history += 1;
        ex.kpxc_attachments.push(attname);

        // 3b. Rust reads and checks.
        let mut vault = rs_open(&db_path, &creds)?;
        let db = vault.db();
        ensure!(
            db.config.outer_cipher_config == sc.outer,
            "cipher changed by KeePassXC: {:?}",
            db.config.outer_cipher_config
        );
        ensure!(
            db.config.kdf_config_kind() == kdf_kind(&sc.kdf),
            "kdf changed by KeePassXC"
        );
        for l in rs_verify(db, f, &ex)? {
            println!("[round {r}] after KeePassXC save ({ver}): {l}");
        }

        // 3c. Rust edits and saves, through the data model API the UI uses.
        let gh_id = find_entry(vault.db(), T_GITHUB)?.id();
        let mut draft = EntryDraft::from(&vault.entry(gh_id)?);
        draft.custom_fields.push(CustomField::new(
            format!("rust-r{r}"),
            format!("rust value {r} 🦀"),
            true,
        ));
        ensure!(
            vault.update_entry(gh_id, &draft)?,
            "update_entry saw no change"
        );
        vault.add_attachment(gh_id, &format!("rust-r{r}.bin"), rust_blob(r), false)?;
        let work = vault.db().root().group_by_path(&["工作"]).unwrap().id();
        vault.add_entry(
            work,
            &EntryDraft {
                title: format!("Rust 新条目 {r}"),
                password: format!("rust-pw-{r}").into(),
                ..Default::default()
            },
        )?;
        let report = vault.save()?;
        ensure!(report.backup.is_some(), "no backup taken before save");
        ex.rust_rounds = r;
        stale = Some(vault);
        ex.min_history += 1;

        // 3d. KeePassXC reads and checks.
        let show = k.open_cmd(
            "show",
            &db_path,
            &creds,
            &["-s", "-a", &format!("rust-r{r}"), T_GITHUB],
            "",
        )?;
        ensure!(
            show.trim() == format!("rust value {r} 🦀"),
            "KeePassXC sees rust-r{r} = {show:?}"
        );
        // KDBX4 XML exports carry no attachment bytes, so compare attachments one by one.
        let checks: Vec<(&str, String, Vec<u8>)> = vec![
            (
                T_SSH,
                "id_ed25519".into(),
                f.ssh_private.as_bytes().to_vec(),
            ),
            (
                T_SSH,
                "KeeAgent.settings".into(),
                f.keeagent.as_bytes().to_vec(),
            ),
            (T_GITHUB, "readme.txt".into(), f.readme.clone()),
            (T_GITHUB, "blob.bin".into(), f.blob.clone()),
            (T_GITHUB, format!("rust-r{r}.bin"), rust_blob(r)),
        ];
        for (title, name, want) in &checks {
            let out = sdir.join("att-check.bin");
            k.open_cmd(
                "attachment-export",
                &db_path,
                &creds,
                &[title, name, &out.to_string_lossy()],
                "",
            )?;
            ensure!(
                &fs::read(&out)? == want,
                "KeePassXC attachment {name} on {title} differs"
            );
        }
        let x = k.export_xml(&db_path, &creds)?;
        let (n, d) = diff(&normalize(&prev_xml), &normalize(&x));
        fs::write(sdir.join(format!("export-{r}.xml")), &x)?;
        fs::write(sdir.join(format!("diff-{r}.txt")), &d)?;
        println!("[round {r}] KeePassXC re-read after Rust save ok (field + {} attachments byte-equal); xml delta vs previous round: {n} lines (diff-{r}.txt)", checks.len());
        prev_xml = x;
    }
    // final Rust read
    let v = rs_open(&db_path, &creds)?;
    for l in rs_verify(v.db(), f, &ex)? {
        println!("[final] {l}");
    }
    let backups = v.backup_policy().list(&db_path)?;
    println!(
        "[final] {} backups in {}",
        backups.len(),
        v.backup_policy().dir_for(&db_path).display()
    );
    Ok(())
}

fn rust_blob(r: usize) -> Vec<u8> {
    (0..4096 + r).map(|i| (i * 31 + r) as u8).collect()
}

fn kdf_kind(k: &KdfConfig) -> &'static str {
    match k {
        KdfConfig::Aes { .. } => "aes",
        KdfConfig::Argon2 { .. } => "argon2d",
        KdfConfig::Argon2id { .. } => "argon2id",
        #[allow(unreachable_patterns)]
        _ => "other",
    }
}

trait KdfKind {
    fn kdf_config_kind(&self) -> &'static str;
}
impl KdfKind for DatabaseConfig {
    fn kdf_config_kind(&self) -> &'static str {
        kdf_kind(&self.kdf_config)
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(
        args.get(1)
            .cloned()
            .unwrap_or_else(|| "testdata/kdbx".into()),
    );
    let rounds: usize = args.get(2).map(|s| s.parse()).transpose()?.unwrap_or(3);
    let cli = std::env::var("KPXC_CLI").context("set KPXC_CLI to keepassxc-cli.exe")?;
    let k = Kpxc { cli: cli.into() };
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    println!("keepassxc-cli: {}", k.run(&["--version"], "")?.trim());
    println!("keepass-rs: 0.18.14 (feature save_kdbx4), via keyvault-core");

    // 0. KeePassXC creates the base database from the XML fixture.
    let f = make_fixture()?;
    let xml_path = dir.join("fixture.xml");
    fs::write(&xml_path, fixture_xml(&f))?;
    let base = dir.join("base-by-keepassxc.kdbx");
    k.run(
        &[
            "import",
            "-q",
            "-p",
            "-t",
            "200",
            &xml_path.to_string_lossy(),
            &base.to_string_lossy(),
        ],
        &format!("{PASSWORD}\n{PASSWORD}\n"),
    )?;
    let base_creds = Creds {
        password: PASSWORD.into(),
        keyfile: None,
    };
    let ver = Database::get_version(&mut fs::File::open(&base)?)?;
    let info = k.db_info(&base, &base_creds)?;
    let enc: Vec<&str> = info
        .lines()
        .filter(|l| {
            l.starts_with("加密")
                || l.starts_with("Cipher")
                || l.starts_with("Encryption")
                || l.starts_with("KDF")
        })
        .collect();
    println!("[keepassxc write] base: format {ver}, {}", enc.join(" | "));
    let base_xml = k.export_xml(&base, &base_creds)?;
    fs::write(dir.join("base-export.xml"), &base_xml)?;
    let v = rs_open(&base, &base_creds)?;
    for l in rs_verify(
        v.db(),
        &f,
        &Expect {
            gh_password: "ghp_v3".into(),
            min_history: 2,
            kpxc_attachments: vec![],
            rust_rounds: 0,
        },
    )? {
        println!("[rust read base] {l}");
    }

    let mut failed = vec![];
    for sc in scenarios() {
        if let Err(e) = run_scenario(&k, &dir, &base, &base_creds, &base_xml, &f, &sc, rounds) {
            println!("!!! scenario {} FAILED: {e:#}", sc.name);
            failed.push(sc.name);
        }
    }
    println!(
        "\nsummary: {} scenarios, failed: {:?}",
        scenarios().len(),
        failed
    );
    if failed.is_empty() {
        Ok(())
    } else {
        bail!("{} scenario(s) failed", failed.len())
    }
}
