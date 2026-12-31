//! The whole data path runs with the wiping allocator installed, as in the `keyvault` binary:
//! create, unlock, edit, save, reopen, copy values and generate passwords. This guards
//! against the allocator breaking keepass-rs, the crypto crates or the session code (for
//! example through `realloc`, which it always turns into allocate–copy–wipe–free).

use keyvault_app::session::{CopyField, SaveOutcome, Session};
use keyvault_app::zalloc::ZeroizingAlloc;
use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::{make_key, CustomField, EntryDraft, PasswordOptions, Vault};
use zeroize::Zeroizing;

#[global_allocator]
static ALLOC: ZeroizingAlloc = ZeroizingAlloc;

const PW: &str = "清零-分配器-测试";

#[test]
fn session_round_trip_under_the_wiping_allocator() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("清零.kdbx");
    let mut cfg = DatabaseConfig::default();
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    let mut v = Vault::create(
        &path,
        Database::with_config(cfg),
        make_key(Some(PW), None).unwrap(),
    )
    .unwrap();
    let root = v.group_tree().id;
    let draft = EntryDraft {
        title: "服务器".into(),
        username: "root".into(),
        password: Zeroizing::new("初始-密码".into()),
        custom_fields: vec![CustomField::new("令牌", "tok-123", true)],
        ..EntryDraft::default()
    };
    let id = v.add_entry(root, &draft).unwrap();
    // A large attachment makes the XML and the encrypted buffers grow through realloc.
    v.add_attachment(id, "大文件.bin", vec![0x5a; 3 * 1024 * 1024], true)
        .unwrap();
    v.save().unwrap();
    drop(v);

    let mut s = Session::unlock(&path, PW, None).unwrap();
    s.select_entry(Some(id));
    let new_pw = keyvault_core::generate_password(&PasswordOptions {
        length: 64,
        ..PasswordOptions::default()
    })
    .unwrap();
    s.begin_edit().unwrap();
    s.editor_mut().unwrap().set_password(&new_pw);
    assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);
    drop(s);

    let mut s = Session::unlock(&path, PW, None).unwrap();
    s.select_entry(Some(id));
    let (v, _) = s.copy_value(CopyField::Password).unwrap();
    assert_eq!(*v, *new_pw);
    let (v, _) = s.copy_value(CopyField::Custom(0)).unwrap();
    assert_eq!(v.as_str(), "tok-123");
    let d = s.selected_detail().unwrap();
    // Adding the attachment and the edit each put a version into the history.
    assert_eq!(d.history_len, 2);
    assert_eq!(d.attachments[0].size, 3 * 1024 * 1024);
}
