//! Acceptance check against the official KeePassXC: a database created by KeePassXC is edited
//! through the UI session (edit, new entry, delete to recycle bin), then KeePassXC must still
//! open it and see the right content, and keyvault must read KeePassXC's next save.
//!
//! Needs `KPXC_CLI` (path to `keepassxc-cli.exe`); skipped without it. CI runs it in the
//! interop job. All data is throwaway, in a temp directory.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use keyvault_app::session::{SaveOutcome, Session};
use keyvault_core::keepass::config::{DatabaseConfig, DatabaseVersion, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::{make_key, Vault};

const PW: &str = "验收-test-pw";

fn cli() -> Option<PathBuf> {
    std::env::var_os("KPXC_CLI").map(PathBuf::from)
}

fn run(cli: &Path, args: &[&str], stdin: &str) -> String {
    let mut child = Command::new(cli)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keepassxc-cli");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "keepassxc-cli {args:?} failed: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn s(k: &str, v: &str, protected: bool) -> String {
    let p = if protected {
        " ProtectInMemory=\"True\""
    } else {
        ""
    };
    format!("<String><Key>{k}</Key><Value{p}>{v}</Value></String>")
}

fn fixture_xml() -> String {
    let gh = [
        s("Title", "GitHub 令牌", false),
        s("UserName", "gis-bot", false),
        s("Password", "ghp-pw-1", true),
        s("URL", "https://github.com", false),
        s("Notes", "KeePassXC 创建", false),
        s("平台", "GitHub", false),
        s("令牌", "ghp_example_not_real", true),
        s("权限范围", "repo, workflow", false),
    ]
    .concat();
    let old = [s("Title", "待删除", false), s("UserName", "old", false)].concat();
    format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><Generator>keyvault-test</Generator><DatabaseName>验收库</DatabaseName></Meta>
<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>验收库</Name>
<Group><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><Name>工作</Name>
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>{gh}</Entry>
<Entry><UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID>{old}</Entry>
</Group></Group></Root></KeePassFile>"#
    )
}

#[test]
fn keepassxc_database_survives_ui_edits() {
    let Some(cli) = cli() else {
        eprintln!("KPXC_CLI not set: skipping the KeePassXC acceptance check");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let xml = dir.path().join("fixture.xml");
    std::fs::write(&xml, fixture_xml()).unwrap();
    // keepassxc-cli writes KDBX 3.1 (it has no format option), which keepass-rs cannot save:
    // keyvault must open such a file read-only.
    let v3 = dir.path().join("kdbx31.kdbx");
    let v3s = v3.to_string_lossy().into_owned();
    run(
        &cli,
        &[
            "import",
            "-q",
            "-p",
            "-t",
            "200",
            &xml.to_string_lossy(),
            &v3s,
        ],
        &format!("{PW}\n{PW}\n"),
    );
    let mut ro = Session::unlock(&v3, PW, None).unwrap();
    assert!(ro.read_only_reason().unwrap().contains("KDBX3.1"));
    assert!(ro.begin_new().is_err());
    assert!(ro.groups().iter().any(|g| g.name == "工作"));
    drop(ro);

    // A KDBX 4 database written by KeePassXC (what the KeePassXC app creates by default):
    // an empty KDBX 4 / Argon2 container, into which KeePassXC merges the fixture and saves.
    let db = dir.path().join("验收库.kdbx");
    let dbs = db.to_string_lossy().into_owned();
    {
        let mut cfg = DatabaseConfig::default();
        cfg.kdf_config = KdfConfig::Argon2 {
            iterations: 2,
            memory: 16 * 1024 * 1024,
            parallelism: 2,
            version: argon2::Version::Version13,
        };
        let mut d = Database::with_config(cfg);
        d.root_mut().edit(|g| g.name = "验收库".into());
        Vault::create(&db, d, make_key(Some(PW), None).unwrap()).unwrap();
    }
    run(&cli, &["merge", "-q", "-s", &dbs, &v3s], &format!("{PW}\n"));
    let ver = Database::get_version(&mut std::fs::File::open(&db).unwrap()).unwrap();
    assert!(
        matches!(ver, DatabaseVersion::KDB4(_)),
        "KeePassXC wrote {ver}"
    );

    // ---- Edit in keyvault, the way the UI does it ----
    let mut s = Session::unlock(&db, PW, None).unwrap();
    let work = s
        .groups()
        .into_iter()
        .find(|g| g.name == "工作")
        .unwrap()
        .id;
    s.select_group(work);
    let rows = s.entries();
    let gh = rows.iter().find(|r| r.title == "GitHub 令牌").unwrap().id;
    let old = rows.iter().find(|r| r.title == "待删除").unwrap().id;

    // Change only the title and the password.
    s.select_entry(Some(gh));
    s.begin_edit().unwrap();
    let ed = s.editor_mut().unwrap();
    ed.set_title("GitHub 令牌（已改）");
    ed.set_password("ghp-pw-2");
    assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);

    // New entry with a custom field.
    s.begin_new().unwrap();
    let ed = s.editor_mut().unwrap();
    ed.set_title("新建条目");
    ed.set_username("新用户");
    ed.set_password("new-pw");
    ed.add_custom_field();
    ed.set_custom_key(0, "备注字段");
    ed.set_custom_value(0, "中文值");
    assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);

    // Delete to the recycle bin.
    s.select_entry(Some(old));
    let (_, saved) = s.delete_selected().unwrap();
    assert_eq!(saved, SaveOutcome::Saved);
    drop(s);

    // ---- KeePassXC opens it and sees the right content ----
    let open = |cmd: &str, extra: &[&str]| {
        let mut args = vec![cmd, "-q", dbs.as_str()];
        args.extend_from_slice(extra);
        run(&cli, &args, &format!("{PW}\n"))
    };
    let tree = open("ls", &["-R", "-f"]);
    for path in ["工作/GitHub 令牌（已改）", "工作/新建条目", "回收站/待删除"] {
        assert!(
            tree.lines().any(|l| l.trim() == path),
            "{path} missing in:\n{tree}"
        );
    }
    assert!(!tree.lines().any(|l| l.trim() == "工作/待删除"), "{tree}");

    let attr = |entry: &str, a: &str| open("show", &["-s", "-a", a, entry]).trim().to_string();
    let e = "工作/GitHub 令牌（已改）";
    assert_eq!(attr(e, "Password"), "ghp-pw-2");
    assert_eq!(attr(e, "UserName"), "gis-bot");
    assert_eq!(attr(e, "Notes"), "KeePassXC 创建");
    assert_eq!(attr(e, "平台"), "GitHub");
    assert_eq!(attr(e, "令牌"), "ghp_example_not_real");
    assert_eq!(attr(e, "权限范围"), "repo, workflow");
    assert_eq!(attr("工作/新建条目", "备注字段"), "中文值");
    assert_eq!(attr("工作/新建条目", "UserName"), "新用户");
    // The previous version is in the history (KeePassXC export lists it).
    let xml = open("export", &[]);
    assert!(xml.contains("ghp-pw-1"), "old password not kept in history");

    // ---- KeePassXC saves; keyvault reads its change ----
    open("add", &["-u", "kpxc", "工作/KeePassXC 加的"]);
    let s = Session::unlock(&db, PW, None).unwrap();
    let mut s2 = s;
    s2.set_query("kpxc");
    let rows = s2.entries();
    assert_eq!(rows.len(), 1, "keyvault does not see KeePassXC's entry");
    assert_eq!(rows[0].title, "KeePassXC 加的");
}

/// An SSH agent that is never running.
struct NoAgent;

impl keyvault_core::agent::KeyAgent for NoAgent {
    fn add(
        &self,
        _: &keyvault_core::ssh_key::PrivateKey,
        _: &str,
        _: keyvault_core::agent::Constraints,
    ) -> Result<(), keyvault_core::agent::AgentError> {
        Err(keyvault_core::agent::AgentError::NotRunning)
    }
    fn remove(
        &self,
        _: &keyvault_core::ssh_key::PublicKey,
    ) -> Result<(), keyvault_core::agent::AgentError> {
        Err(keyvault_core::agent::AgentError::NotRunning)
    }
    fn list(
        &self,
    ) -> Result<Vec<keyvault_core::agent::Identity>, keyvault_core::agent::AgentError> {
        Err(keyvault_core::agent::AgentError::NotRunning)
    }
}

/// SSH key, Git token and server entries made by keyvault: KeePassXC reads the key, its
/// `KeeAgent.settings` (byte for byte what KeePassXC writes), the template fields and the
/// expiry; after KeePassXC saves (and edits one of them), keyvault still sees the key, the
/// template markers and the expiry.
#[test]
fn ssh_key_and_template_entries_survive_keepassxc() {
    let Some(cli) = cli() else {
        eprintln!("KPXC_CLI not set: skipping the KeePassXC acceptance check");
        return;
    };
    use keyvault_app::session::{
        format_expiry_date, EntryKind, Template, FIELD_HOST, FIELD_SCOPES,
    };
    use keyvault_core::ssh::{KeeAgentSettings, KEEAGENT_SETTINGS, PRIVATE_KEY_NAME};

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ssh.kdbx");
    let dbs = db.to_string_lossy().into_owned();
    // No agent here (the real one is tested in tests/agent.rs): the key is still created and
    // saved, and the user's agent is left alone.
    let mut s = Session::with_agent(
        keyvault_core::create_database(&db, PW, None).unwrap(),
        Box::new(NoAgent),
    );
    let key = s
        .create_ssh_key("GitHub SSH", "test@keyvault", true)
        .unwrap();
    assert_eq!(key.save, SaveOutcome::Saved);

    s.begin_new_template(Template::GitToken).unwrap();
    let ed = s.editor_mut().unwrap();
    ed.set_title("GitHub 令牌");
    ed.set_password("ghp_example_not_real");
    ed.set_custom(FIELD_SCOPES, "repo");
    ed.set_expiry_text("2027-03-31").unwrap();
    assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);
    let token = s.selected().unwrap();

    s.begin_new_template(Template::Server).unwrap();
    let ed = s.editor_mut().unwrap();
    ed.set_title("生产服务器");
    ed.set_custom(FIELD_HOST, "10.0.0.5");
    ed.set_ssh_key_link(Some(key.entry));
    assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);
    let server = s.selected().unwrap();
    let pem = s
        .vault()
        .attachment_data(key.entry, PRIVATE_KEY_NAME)
        .unwrap();
    drop(s);

    let open = |cmd: &str, extra: &[&str]| {
        let mut args = vec![cmd, "-q", dbs.as_str()];
        args.extend_from_slice(extra);
        run(&cli, &args, &format!("{PW}\n"))
    };
    let tree = open("ls", &["-R", "-f"]);
    for path in [
        "SSH 密钥/GitHub SSH",
        "Git/GitHub 令牌",
        "服务器/生产服务器",
    ] {
        assert!(tree.lines().any(|l| l.trim() == path), "{path}:\n{tree}");
    }
    // Exported to files (stdout turns LF into CRLF on Windows), compared byte for byte.
    let export = |entry: &str, name: &str| {
        let out = dir.path().join(format!("export-{name}"));
        open("attachment-export", &[entry, name, &out.to_string_lossy()]);
        std::fs::read(&out).unwrap()
    };
    assert_eq!(export("SSH 密钥/GitHub SSH", PRIVATE_KEY_NAME), *pem);
    assert_eq!(
        export("SSH 密钥/GitHub SSH", KEEAGENT_SETTINGS),
        KeeAgentSettings::for_attachment(PRIVATE_KEY_NAME, true)
            .to_xml()
            .into_bytes()
    );
    assert_eq!(
        export("SSH 密钥/GitHub SSH", "id_ed25519.pub"),
        format!("{}\n", key.public_openssh).into_bytes()
    );
    let attr = |entry: &str, a: &str| open("show", &["-s", "-a", a, entry]).trim().to_string();
    assert_eq!(attr("Git/GitHub 令牌", "Password"), "ghp_example_not_real");
    assert_eq!(attr("Git/GitHub 令牌", "权限范围"), "repo");
    assert_eq!(attr("服务器/生产服务器", "主机"), "10.0.0.5");
    // KeePassXC resolves the field reference to the key entry's title.
    let shown = open("show", &["-a", "SSH 密钥", "服务器/生产服务器"]);
    assert_eq!(
        shown.trim(),
        "GitHub SSH",
        "reference not resolved: {shown}"
    );
    let xml = open("export", &[]);
    assert!(
        xml.contains("<Key>KeyVault.Template</Key>"),
        "template marker missing"
    );
    assert!(xml.contains("<Expires>True</Expires>"), "expiry missing");

    // KeePassXC edits the token entry and saves; keyvault reads everything back.
    open(
        "edit",
        &["-t", "GitHub 令牌（KeePassXC 改过）", "Git/GitHub 令牌"],
    );
    let s = Session::unlock(&db, PW, None).unwrap();
    let v = s.vault();
    let keys = v.ssh_keys();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].settings.as_ref().unwrap().add_at_open);
    assert_eq!(
        v.ssh_public_info(key.entry).unwrap().public_openssh,
        key.public_openssh
    );
    let t = v.entry(token).unwrap();
    assert_eq!(t.title, "GitHub 令牌（KeePassXC 改过）");
    assert_eq!(EntryKind::of(&t), EntryKind::Template(Template::GitToken));
    assert_eq!(format_expiry_date(t.expires), "2027-03-31");
    let srv = v.entry(server).unwrap();
    assert_eq!(EntryKind::of(&srv), EntryKind::Template(Template::Server));
    let link = srv
        .custom_fields
        .iter()
        .find(|f| f.key == "SSH 密钥")
        .unwrap();
    assert_eq!(s.resolve_link(&link.value).as_deref(), Some("GitHub SSH"));
}

/// A database made with "新建数据库" (default settings: KDBX 4, AES-256, Argon2id) opens in
/// KeePassXC, with a password and with password + generated key file, and KeePassXC's save of
/// it opens in keyvault again.
#[test]
fn new_database_opens_in_keepassxc() {
    let Some(cli) = cli() else {
        eprintln!("KPXC_CLI not set: skipping the KeePassXC acceptance check");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    for with_keyfile in [false, true] {
        let db = dir.path().join(format!("新库-{with_keyfile}.kdbx"));
        let kf = dir.path().join(format!("新库-{with_keyfile}.keyx"));
        let kf_opt = with_keyfile.then_some(kf.as_path());
        drop(Session::create(&db, PW, kf_opt).unwrap());

        let dbs = db.to_string_lossy().into_owned();
        let kfs = kf.to_string_lossy().into_owned();
        let open = |cmd: &str, extra: &[&str]| {
            let mut args = vec![cmd, "-q"];
            if with_keyfile {
                args.extend_from_slice(&["-k", kfs.as_str()]);
            }
            args.push(dbs.as_str());
            args.extend_from_slice(extra);
            run(&cli, &args, &format!("{PW}\n"))
        };
        let info = open("db-info", &[]);
        assert!(info.contains("Argon2id"), "{info}");
        let tree = open("ls", &[]);
        for g in keyvault_core::DEFAULT_GROUPS {
            assert!(
                tree.lines().any(|l| l.trim() == format!("{g}/")),
                "{g} missing:\n{tree}"
            );
        }
        open("add", &["-u", "kpxc", "Git/KeePassXC 加的"]);

        let mut s = Session::unlock(&db, PW, kf_opt).unwrap();
        assert!(s.read_only_reason().is_none());
        s.set_query("kpxc");
        assert_eq!(s.entries().len(), 1);
        if with_keyfile {
            assert!(Session::unlock(&db, PW, None).is_err());
        }
    }
}
