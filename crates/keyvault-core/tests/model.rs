//! Data model API tests. Every database here is throwaway data in a temp directory.

use std::path::Path;

use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::{make_key, CustomField, EntryDraft, EntryId, GroupId, Vault, VaultError};
use zeroize::Zeroizing;

const PW: &str = "测试-主密码";

fn new_vault(dir: &Path) -> Vault {
    let mut cfg = DatabaseConfig::default();
    // Tests only: keep key derivation fast.
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    let mut db = Database::with_config(cfg);
    db.root_mut().edit(|g| g.name = "根".into());
    let key = make_key(Some(PW), None).unwrap();
    Vault::create(dir.join("模型.kdbx"), db, key).unwrap()
}

fn reopen(v: &Vault) -> Vault {
    Vault::open(v.path(), Some(PW), None).unwrap()
}

fn draft(title: &str, password: &str) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        username: "gis-bot".into(),
        password: Zeroizing::new(password.into()),
        url: "https://github.com".into(),
        notes: "第一行\n第二行".into(),
        tags: vec!["git".into()],
        custom_fields: vec![
            CustomField::new("权限范围", "repo, workflow", false),
            CustomField::new("令牌", "ghp_secret", true),
        ],
    }
}

fn add(v: &mut Vault, title: &str) -> (GroupId, EntryId) {
    let root = v.group_tree().id;
    let g = v.add_group(root, "工作").unwrap();
    let id = v.add_entry(g, &draft(title, "v1")).unwrap();
    (g, id)
}

#[test]
fn groups_and_entries_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    let (g, id) = add(&mut v, "GitHub");
    let sub = v.add_group(g, "临时").unwrap();
    v.rename_group(sub, "  服务器  ").unwrap();
    assert!(matches!(
        v.add_group(g, "   ").unwrap_err(),
        VaultError::InvalidInput(_)
    ));
    v.save().unwrap();

    let v = reopen(&v);
    let tree = v.group_tree();
    assert_eq!(tree.name, "根");
    let work = &tree.children[0];
    assert_eq!((work.name.as_str(), work.entry_count), ("工作", 1));
    assert_eq!(work.children[0].name, "服务器");
    assert!(!work.is_recycle_bin);

    let list = v.entries_in(g).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].title, "GitHub");
    assert_eq!(list[0].username, "gis-bot");

    let d = v.entry(id).unwrap();
    assert_eq!(d.group, g);
    assert_eq!(d.password.as_str(), "v1");
    assert_eq!(d.notes, "第一行\n第二行");
    assert_eq!(d.tags, ["git"]);
    let keys: Vec<(&str, &str, bool)> = d
        .custom_fields
        .iter()
        .map(|f| (f.key.as_str(), f.value.as_str(), f.protected))
        .collect();
    assert_eq!(
        keys,
        [
            ("令牌", "ghp_secret", true),
            ("权限范围", "repo, workflow", false)
        ]
    );
    assert_eq!(d.history_len, 0);

    // Secrets never show up in Debug output.
    let dbg = format!("{d:?} {:?}", EntryDraft::from(&d));
    assert!(
        !dbg.contains("ghp_secret") && !dbg.contains("v1\""),
        "{dbg}"
    );
}

#[test]
fn update_keeps_history_and_skips_no_op_edits() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    let (_, id) = add(&mut v, "GitHub");

    let same = EntryDraft::from(&v.entry(id).unwrap());
    assert!(!v.update_entry(id, &same).unwrap());
    assert_eq!(v.entry(id).unwrap().history_len, 0);

    let mut d = same.clone();
    d.password = Zeroizing::new("v2".into());
    d.custom_fields.retain(|f| f.key != "权限范围");
    assert!(v.update_entry(id, &d).unwrap());
    v.save().unwrap();

    let v = reopen(&v);
    let cur = v.entry(id).unwrap();
    assert_eq!(cur.password.as_str(), "v2");
    assert_eq!(cur.custom_fields.len(), 1, "removed custom field is gone");
    let hist = v.entry_history(id).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].password.as_str(), "v1");
    assert_eq!(hist[0].custom_fields.len(), 2);
}

#[test]
fn invalid_custom_fields_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    let (g, _) = add(&mut v, "GitHub");
    for bad in [
        vec![CustomField::new("Password", "x", false)],
        vec![CustomField::new(" ", "x", false)],
        vec![
            CustomField::new("a", "1", false),
            CustomField::new("a", "2", false),
        ],
    ] {
        let d = EntryDraft {
            custom_fields: bad,
            ..draft("x", "y")
        };
        assert!(matches!(
            v.add_entry(g, &d).unwrap_err(),
            VaultError::InvalidInput(_)
        ));
    }
}

#[test]
fn attachments_with_history() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    let (_, id) = add(&mut v, "SSH");
    v.add_attachment(id, "id_ed25519", b"PRIVATE".to_vec(), true)
        .unwrap();
    v.add_attachment(id, "说明.txt", "你好".as_bytes().to_vec(), false)
        .unwrap();
    v.remove_attachment(id, "说明.txt").unwrap();
    assert!(matches!(
        v.remove_attachment(id, "说明.txt").unwrap_err(),
        VaultError::AttachmentNotFound(_)
    ));
    v.save().unwrap();

    let v = reopen(&v);
    let d = v.entry(id).unwrap();
    let names: Vec<&str> = d.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["id_ed25519"]);
    assert_eq!(d.attachments[0].size, 7);
    assert_eq!(
        &v.attachment_data(id, "id_ed25519").unwrap()[..],
        b"PRIVATE"
    );
    // Newest history version is the one before the removal, still with both files.
    let hist = v.entry_history(id).unwrap();
    assert_eq!(hist.len(), 3);
    assert_eq!(hist[0].attachments.len(), 2);
    assert_eq!(hist[2].attachments.len(), 0);
}

#[test]
fn history_is_trimmed_to_max_items_and_unused_attachments_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    v.db_mut().meta.history_max_items = Some(3);
    let (_, id) = add(&mut v, "GitHub");
    // Only the first version has this file; it must leave the database with that version.
    v.add_attachment(id, "old.bin", vec![1; 100], false)
        .unwrap();
    v.remove_attachment(id, "old.bin").unwrap();
    assert_eq!(v.db().num_attachments(), 1);
    for i in 2..=6 {
        let mut d = EntryDraft::from(&v.entry(id).unwrap());
        d.password = Zeroizing::new(format!("v{i}"));
        v.update_entry(id, &d).unwrap();
    }
    let hist: Vec<String> = v
        .entry_history(id)
        .unwrap()
        .iter()
        .map(|h| h.password.to_string())
        .collect();
    assert_eq!(hist, ["v5", "v4", "v3"]);
    assert_eq!(v.db().num_attachments(), 0);
    v.save().unwrap();
    assert_eq!(reopen(&v).entry_history(id).unwrap().len(), 3);

    // -1 = unlimited.
    v.db_mut().meta.history_max_items = Some(-1);
    for i in 7..=20 {
        let mut d = EntryDraft::from(&v.entry(id).unwrap());
        d.password = Zeroizing::new(format!("v{i}"));
        v.update_entry(id, &d).unwrap();
    }
    assert_eq!(v.entry(id).unwrap().history_len, 17);
}

#[test]
fn history_is_trimmed_by_size_and_defaults_to_ten_items() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(dir.path());
    let (_, id) = add(&mut v, "GitHub");
    for i in 2..=15 {
        let mut d = EntryDraft::from(&v.entry(id).unwrap());
        d.password = Zeroizing::new(format!("v{i}"));
        v.update_entry(id, &d).unwrap();
    }
    assert_eq!(v.entry(id).unwrap().history_len, 10, "KeePassXC default");

    v.db_mut().meta.history_max_items = Some(-1);
    v.db_mut().meta.history_max_size = Some(3000);
    // Each version carries a different 1000-byte file; current one is not counted.
    for i in 0..6 {
        v.add_attachment(id, "blob.bin", vec![i; 1000], false)
            .unwrap();
    }
    let hist = v.entry_history(id).unwrap();
    let with_blob = hist.iter().filter(|h| !h.attachments.is_empty()).count();
    assert!(with_blob <= 2, "{with_blob} versions with a blob kept");
    // Attachments: current + at most two in history.
    assert!(v.db().num_attachments() <= 3);
}
