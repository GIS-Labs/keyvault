//! UI-independent state of an unlocked database: current group, search, selection, the entry
//! editor and saving. The Slint glue in `ui.rs` only renders this and forwards user actions,
//! so the behaviour here is unit-tested without a window.
//!
//! Every change is saved right away through [`Vault::save`]. When another program changed the
//! file, the save is refused and the change stays in memory ([`Session::unsaved`]) until the
//! user reloads (dropping it) or explicitly overwrites.

use std::collections::HashMap;
use std::path::Path;

use keyvault_core::{
    CustomField, DeleteOutcome, DiskState, EntryDetail, EntryDraft, EntryId, GroupId, GroupNode,
    Vault, VaultError,
};
use zeroize::Zeroizing;

/// A group in the flattened tree shown in the sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: GroupId,
    pub name: String,
    pub depth: usize,
    pub entry_count: usize,
    pub is_recycle_bin: bool,
}

/// One row of the entry list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    pub id: EntryId,
    pub title: String,
    pub username: String,
    /// Path of the entry's group ("工作 / 服务器"), for search results.
    pub group_path: String,
}

/// Result of writing the in-memory database to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    /// The file was changed (`Modified`) or removed (`Missing`) by another program; nothing
    /// was written and the change is kept in memory.
    Conflict(DiskState),
    /// Any other error, already formatted for the user.
    Failed(String),
}

/// What the editor creates or changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditTarget {
    New(GroupId),
    Existing(EntryId),
}

/// An entry being edited. It always holds the *complete* draft of the entry (every custom
/// field, not just the visible ones), because [`Vault::update_entry`] removes custom fields a
/// draft does not list. The UI changes single fields through the setters.
#[derive(Debug, Clone)]
pub struct Editor {
    target: EditTarget,
    draft: EntryDraft,
}

impl Editor {
    pub fn target(&self) -> EditTarget {
        self.target
    }

    pub fn draft(&self) -> &EntryDraft {
        &self.draft
    }

    pub fn set_title(&mut self, s: &str) {
        self.draft.title = s.to_string();
    }

    pub fn set_username(&mut self, s: &str) {
        self.draft.username = s.to_string();
    }

    pub fn set_password(&mut self, s: &str) {
        self.draft.password = Zeroizing::new(s.to_string());
    }

    pub fn set_url(&mut self, s: &str) {
        self.draft.url = s.to_string();
    }

    pub fn set_notes(&mut self, s: &str) {
        self.draft.notes = s.to_string();
    }

    /// Tags as typed by the user, separated by commas or semicolons (ASCII or full-width).
    pub fn set_tags(&mut self, s: &str) {
        self.draft.tags = parse_tags(s);
    }

    pub fn add_custom_field(&mut self) {
        self.draft
            .custom_fields
            .push(CustomField::new(String::new(), String::new(), false));
    }

    pub fn remove_custom_field(&mut self, index: usize) {
        if index < self.draft.custom_fields.len() {
            self.draft.custom_fields.remove(index);
        }
    }

    pub fn set_custom_key(&mut self, index: usize, key: &str) {
        if let Some(f) = self.draft.custom_fields.get_mut(index) {
            f.key = key.to_string();
        }
    }

    pub fn set_custom_value(&mut self, index: usize, value: &str) {
        if let Some(f) = self.draft.custom_fields.get_mut(index) {
            f.value = Zeroizing::new(value.to_string());
        }
    }

    pub fn set_custom_protected(&mut self, index: usize, protected: bool) {
        if let Some(f) = self.draft.custom_fields.get_mut(index) {
            f.protected = protected;
        }
    }
}

/// Split a tag string the way KeePassXC accepts it (`,` or `;`), trimming and dropping blanks.
pub fn parse_tags(s: &str) -> Vec<String> {
    s.split([',', ';', '，', '；'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Tags for display and editing.
pub fn join_tags(tags: &[String]) -> String {
    tags.join(", ")
}

pub struct Session {
    vault: Vault,
    group: GroupId,
    query: String,
    selected: Option<EntryId>,
    editor: Option<Editor>,
    unsaved: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("vault", &self.vault)
            .field("unsaved", &self.unsaved)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Unlock a database. An empty password means "no password", as in KeePassXC.
    pub fn unlock(path: &Path, password: &str, keyfile: Option<&Path>) -> Result<Self, VaultError> {
        let password = (!password.is_empty()).then_some(password);
        Ok(Self::new(Vault::open(path, password, keyfile)?))
    }

    /// Create a new database (see [`keyvault_core::create_database`]) and open it.
    pub fn create(
        path: &Path,
        password: &str,
        new_keyfile: Option<&Path>,
    ) -> Result<Self, VaultError> {
        Ok(Self::new(keyvault_core::create_database(
            path,
            password,
            new_keyfile,
        )?))
    }

    pub fn new(vault: Vault) -> Self {
        let group = vault.group_tree().id;
        Self {
            vault,
            group,
            query: String::new(),
            selected: None,
            editor: None,
            unsaved: false,
        }
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Why the database cannot be changed, if it cannot. keepass-rs only writes KDBX 4 and
    /// cannot upgrade a KDBX 3.1 file (what keepassxc-cli and older KeePassXC versions write),
    /// so such a database is opened read-only instead of failing on the first save.
    pub fn read_only_reason(&self) -> Option<String> {
        use keyvault_core::keepass::config::DatabaseVersion;
        match &self.vault.db().config.version {
            DatabaseVersion::KDB4(_) => None,
            v => Some(format!(
                "这个数据库是 {v} 格式，keyvault 只能查看、不能保存。要修改，请先用 KeePassXC 打开它，在「数据库设置 → 安全 → 加密设置」里把数据库格式改为 KDBX 4（或把密钥派生函数改为 Argon2），保存后再用 keyvault 打开。"
            )),
        }
    }

    fn check_writable(&self) -> Result<(), VaultError> {
        match self.read_only_reason() {
            Some(r) => Err(VaultError::InvalidInput(r)),
            None => Ok(()),
        }
    }

    /// Changes in memory that are not on disk yet (the last save was refused or failed).
    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    pub fn current_group(&self) -> GroupId {
        self.group
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn selected(&self) -> Option<EntryId> {
        self.selected
    }

    pub fn editor(&self) -> Option<&Editor> {
        self.editor.as_ref()
    }

    pub fn editor_mut(&mut self) -> Option<&mut Editor> {
        self.editor.as_mut()
    }

    /// The group tree flattened depth-first, root first.
    pub fn groups(&self) -> Vec<GroupRow> {
        fn walk(n: &GroupNode, depth: usize, out: &mut Vec<GroupRow>) {
            out.push(GroupRow {
                id: n.id,
                name: n.name.clone(),
                depth,
                entry_count: n.entry_count,
                is_recycle_bin: n.is_recycle_bin,
            });
            for c in &n.children {
                walk(c, depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.vault.group_tree(), 0, &mut out);
        out
    }

    /// "工作 / 服务器" for every group; the root group is left out of the paths.
    fn group_paths(&self) -> HashMap<GroupId, String> {
        fn walk(n: &GroupNode, prefix: &str, out: &mut HashMap<GroupId, String>) {
            for c in &n.children {
                let p = if prefix.is_empty() {
                    c.name.clone()
                } else {
                    format!("{prefix} / {}", c.name)
                };
                walk(c, &p, out);
                out.insert(c.id, p);
            }
        }
        let tree = self.vault.group_tree();
        let mut out = HashMap::new();
        out.insert(tree.id, tree.name.clone());
        walk(&tree, "", &mut out);
        out
    }

    pub fn group_path(&self, group: GroupId) -> String {
        self.group_paths().remove(&group).unwrap_or_default()
    }

    pub fn select_group(&mut self, id: GroupId) {
        self.group = id;
        self.query.clear();
        self.selected = None;
    }

    pub fn set_query(&mut self, q: &str) {
        self.query = q.to_string();
    }

    pub fn searching(&self) -> bool {
        !self.query.trim().is_empty()
    }

    /// Search results while a query is typed, otherwise the entries of the current group.
    pub fn entries(&self) -> Vec<EntryRow> {
        let paths = self.group_paths();
        let list = if self.searching() {
            self.vault.search(&self.query)
        } else {
            self.vault.entries_in(self.group).unwrap_or_default()
        };
        list.into_iter()
            .map(|s| EntryRow {
                id: s.id,
                title: s.title,
                username: s.username,
                group_path: paths.get(&s.group).cloned().unwrap_or_default(),
            })
            .collect()
    }

    pub fn select_entry(&mut self, id: Option<EntryId>) {
        self.selected = id;
    }

    pub fn selected_detail(&self) -> Option<EntryDetail> {
        self.selected.and_then(|id| self.vault.entry(id).ok())
    }

    pub fn selected_history(&self) -> Vec<EntryDetail> {
        self.selected
            .and_then(|id| self.vault.entry_history(id).ok())
            .unwrap_or_default()
    }

    /// Start editing the selected entry with its complete current draft.
    pub fn begin_edit(&mut self) -> Result<(), VaultError> {
        self.check_writable()?;
        let id = self.selected.ok_or(VaultError::EntryNotFound)?;
        let detail = self.vault.entry(id)?;
        self.editor = Some(Editor {
            target: EditTarget::Existing(id),
            draft: EntryDraft::from(&detail),
        });
        Ok(())
    }

    /// Start a new entry in the current group (the root group when that is the recycle bin).
    pub fn begin_new(&mut self) -> Result<(), VaultError> {
        self.check_writable()?;
        let group = if self.vault.in_recycle_bin(self.group) {
            self.vault.group_tree().id
        } else {
            self.group
        };
        self.editor = Some(Editor {
            target: EditTarget::New(group),
            draft: EntryDraft::default(),
        });
        Ok(())
    }

    pub fn cancel_edit(&mut self) {
        self.editor = None;
    }

    /// Apply the editor to the database and save. An invalid draft (for example a blank
    /// custom field name) returns the error and keeps the editor open.
    pub fn commit_edit(&mut self) -> Result<SaveOutcome, VaultError> {
        let Some(ed) = self.editor.as_ref() else {
            return Err(VaultError::InvalidInput("没有正在编辑的条目".into()));
        };
        let (id, changed) = match ed.target {
            EditTarget::New(g) => (self.vault.add_entry(g, &ed.draft)?, true),
            EditTarget::Existing(id) => (id, self.vault.update_entry(id, &ed.draft)?),
        };
        self.editor = None;
        self.selected = Some(id);
        if changed {
            self.unsaved = true;
        }
        Ok(if self.unsaved {
            self.save()
        } else {
            SaveOutcome::Saved
        })
    }

    /// Delete the selected entry (to the recycle bin, or for good when already there) and save.
    pub fn delete_selected(&mut self) -> Result<(DeleteOutcome, SaveOutcome), VaultError> {
        self.check_writable()?;
        let id = self.selected.ok_or(VaultError::EntryNotFound)?;
        let outcome = self.vault.delete_entry(id)?;
        self.selected = None;
        self.editor = None;
        self.unsaved = true;
        Ok((outcome, self.save()))
    }

    /// Whether the selected entry would be deleted for good instead of moved to the bin.
    pub fn delete_is_permanent(&self) -> bool {
        let Some(d) = self.selected_detail() else {
            return false;
        };
        !self.vault.db().meta.recyclebin_enabled.unwrap_or(true)
            || self.vault.in_recycle_bin(d.group)
    }

    pub fn save(&mut self) -> SaveOutcome {
        let r = self.vault.save();
        self.after_save(r)
    }

    /// Save over a file another program changed (its version is backed up first). Only after
    /// the user confirmed it.
    pub fn save_overwrite(&mut self) -> SaveOutcome {
        let r = self.vault.save_overwrite();
        self.after_save(r)
    }

    fn after_save(&mut self, r: Result<keyvault_core::SaveReport, VaultError>) -> SaveOutcome {
        match r {
            Ok(_) => {
                self.unsaved = false;
                SaveOutcome::Saved
            }
            Err(VaultError::ExternalChange) => SaveOutcome::Conflict(DiskState::Modified),
            Err(VaultError::FileMissing) => SaveOutcome::Conflict(DiskState::Missing),
            Err(e) => SaveOutcome::Failed(e.to_string()),
        }
    }

    /// Re-read the file, dropping unsaved changes and the open editor. Keeps the current group
    /// and selection when they still exist.
    pub fn reload(&mut self) -> Result<(), VaultError> {
        self.vault.reload()?;
        self.unsaved = false;
        self.editor = None;
        if self.vault.db().group(self.group).is_none() {
            self.group = self.vault.group_tree().id;
        }
        if let Some(id) = self.selected {
            if self.vault.entry(id).is_err() {
                self.selected = None;
            }
        }
        Ok(())
    }

    /// Compare the file with what we last read or wrote (polled by the UI).
    pub fn disk_state(&self) -> Result<DiskState, VaultError> {
        self.vault.disk_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
    use keyvault_core::keepass::Database;
    use keyvault_core::make_key;

    const PW: &str = "测试-主密码";

    /// A throwaway database: group 工作 with one entry that has custom fields, tags and an
    /// attachment.
    fn fixture(dir: &Path) -> (Session, GroupId, EntryId) {
        let mut cfg = DatabaseConfig::default();
        cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
        let mut db = Database::with_config(cfg);
        db.root_mut().edit(|g| g.name = "根".into());
        let key = make_key(Some(PW), None).unwrap();
        let mut v = Vault::create(dir.join("会话.kdbx"), db, key).unwrap();
        let root = v.group_tree().id;
        let g = v.add_group(root, "工作").unwrap();
        let draft = EntryDraft {
            title: "GitHub".into(),
            username: "gis-bot".into(),
            password: Zeroizing::new("v1".into()),
            url: "https://github.com".into(),
            notes: "备注".into(),
            tags: vec!["git".into()],
            custom_fields: vec![
                CustomField::new("令牌", "ghp_secret", true),
                CustomField::new("权限范围", "repo, workflow", false),
                CustomField::new("过期日期", "2027-03-31", false),
            ],
        };
        let id = v.add_entry(g, &draft).unwrap();
        v.add_attachment(id, "说明.txt", b"hello".to_vec(), false)
            .unwrap();
        v.save().unwrap();
        let mut s = Session::new(v);
        s.select_group(g);
        (s, g, id)
    }

    fn reopen(s: &Session) -> Vault {
        Vault::open(s.vault().path(), Some(PW), None).unwrap()
    }

    #[test]
    fn editing_only_the_title_keeps_every_custom_field() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        let before = s.vault().entry(id).unwrap();

        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_title("GitHub（工作）");
        assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);

        for v in [s.vault(), &reopen(&s)] {
            let after = v.entry(id).unwrap();
            assert_eq!(after.title, "GitHub（工作）");
            assert_eq!(after.custom_fields, before.custom_fields);
            assert_eq!(after.attachments, before.attachments);
            assert_eq!(after.tags, before.tags);
            assert_eq!(after.password, before.password);
            assert_eq!(after.history_len, before.history_len + 1);
        }
    }

    #[test]
    fn custom_field_edits_change_only_that_field() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        let ed = s.editor_mut().unwrap();
        // Fields are sorted by key: 令牌, 权限范围, 过期日期.
        ed.set_custom_value(1, "repo");
        ed.remove_custom_field(2);
        ed.add_custom_field();
        ed.set_custom_key(2, "平台");
        ed.set_custom_value(2, "GitHub");
        ed.set_custom_protected(0, false);
        s.commit_edit().unwrap();
        let after = reopen(&s).entry(id).unwrap();
        let got: Vec<_> = after
            .custom_fields
            .iter()
            .map(|f| (f.key.as_str(), f.value.as_str(), f.protected))
            .collect();
        assert_eq!(
            got,
            vec![
                ("令牌", "ghp_secret", false),
                ("平台", "GitHub", false),
                ("权限范围", "repo", false),
            ]
        );
    }

    #[test]
    fn invalid_draft_keeps_the_editor_open() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().add_custom_field();
        assert!(matches!(
            s.commit_edit().unwrap_err(),
            VaultError::InvalidInput(_)
        ));
        assert!(s.editor().is_some());
        assert!(!s.unsaved());
    }

    #[test]
    fn unchanged_edit_adds_no_history() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        let before = s.vault().entry(id).unwrap().history_len;
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);
        assert_eq!(s.vault().entry(id).unwrap().history_len, before);
        assert!(!s.unsaved());
    }

    #[test]
    fn new_entry_is_created_in_current_group_and_saved() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, g, _) = fixture(dir.path());
        s.begin_new().unwrap();
        let ed = s.editor_mut().unwrap();
        ed.set_title("企业邮箱");
        ed.set_username("zhou@example.invalid");
        ed.set_password("pw");
        ed.set_tags("mail， 工作;  ");
        assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);
        let id = s.selected().unwrap();
        let d = reopen(&s).entry(id).unwrap();
        assert_eq!(d.group, g);
        assert_eq!(d.title, "企业邮箱");
        assert_eq!(d.tags, vec!["mail", "工作"]);
        assert_eq!(s.entries().len(), 2);
    }

    #[test]
    fn delete_goes_to_recycle_bin_and_new_entries_avoid_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, g, id) = fixture(dir.path());
        s.select_entry(Some(id));
        assert!(!s.delete_is_permanent());
        let (outcome, saved) = s.delete_selected().unwrap();
        assert_eq!(outcome, DeleteOutcome::MovedToRecycleBin);
        assert_eq!(saved, SaveOutcome::Saved);
        assert_eq!(s.selected(), None);
        assert!(s.entries().is_empty());

        let bin = reopen(&s).recycle_bin().unwrap();
        assert_eq!(reopen(&s).entry(id).unwrap().group, bin);
        let rows = s.groups();
        assert!(rows.iter().any(|r| r.id == bin && r.is_recycle_bin));

        s.select_group(bin);
        s.select_entry(Some(id));
        assert!(s.delete_is_permanent());
        s.begin_new().unwrap();
        assert_eq!(
            s.editor().unwrap().target(),
            EditTarget::New(s.vault().group_tree().id)
        );
        s.cancel_edit();
        let (outcome, _) = s.delete_selected().unwrap();
        assert_eq!(outcome, DeleteOutcome::Deleted);
        assert!(reopen(&s).entry(id).is_err());
        s.select_group(g);
    }

    #[test]
    fn search_lists_matches_with_group_path() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        let root = s.vault().group_tree().id;
        s.select_group(root);
        assert!(s.entries().is_empty());
        s.set_query("gis-bot");
        let rows = s.entries();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].group_path, "工作");
        s.set_query("没有这个");
        assert!(s.entries().is_empty());
        // Choosing a group ends the search.
        s.set_query("gis");
        s.select_group(root);
        assert!(!s.searching());
    }

    #[test]
    fn external_change_is_not_overwritten_silently() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, g, id) = fixture(dir.path());

        // Another program (here: a second Vault) saves the file.
        let mut other = reopen(&s);
        let mut d = EntryDraft::from(&other.entry(id).unwrap());
        d.notes = "对方的修改".into();
        other.update_entry(id, &d).unwrap();
        other.save().unwrap();
        assert_eq!(s.disk_state().unwrap(), DiskState::Modified);

        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_title("我的修改");
        assert_eq!(
            s.commit_edit().unwrap(),
            SaveOutcome::Conflict(DiskState::Modified)
        );
        assert!(s.unsaved());
        assert_eq!(reopen(&s).entry(id).unwrap().notes, "对方的修改");

        // Reload drops our change and shows theirs.
        s.reload().unwrap();
        assert!(!s.unsaved());
        assert_eq!(s.current_group(), g);
        assert_eq!(s.selected(), Some(id));
        let d = s.vault().entry(id).unwrap();
        assert_eq!(
            (d.title.as_str(), d.notes.as_str()),
            ("GitHub", "对方的修改")
        );
        assert_eq!(s.disk_state().unwrap(), DiskState::Unchanged);
    }

    #[test]
    fn overwrite_after_confirmation_keeps_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        let mut other = reopen(&s);
        other.add_group(other.group_tree().id, "对方").unwrap();
        other.save().unwrap();

        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_title("我的修改");
        assert!(matches!(s.commit_edit().unwrap(), SaveOutcome::Conflict(_)));
        assert_eq!(s.save_overwrite(), SaveOutcome::Saved);
        assert!(!s.unsaved());
        assert_eq!(reopen(&s).entry(id).unwrap().title, "我的修改");
        let backups = std::fs::read_dir(dir.path().join(".keyvault-backups"))
            .unwrap()
            .count();
        assert!(backups >= 1);
    }

    #[test]
    fn failed_reload_keeps_the_editor_and_changes() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_title("还在编辑");
        std::fs::remove_file(s.vault().path()).unwrap();
        assert!(matches!(s.reload().unwrap_err(), VaultError::FileMissing));
        // Nothing changed: the editor is still open (the UI keeps showing it) with its text.
        assert_eq!(s.editor().unwrap().draft().title, "还在编辑");
        assert_eq!(s.selected(), Some(id));
        s.cancel_edit();
        assert!(s.editor().is_none());
    }

    #[test]
    fn missing_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        std::fs::remove_file(s.vault().path()).unwrap();
        assert_eq!(s.disk_state().unwrap(), DiskState::Missing);
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_title("x");
        assert_eq!(
            s.commit_edit().unwrap(),
            SaveOutcome::Conflict(DiskState::Missing)
        );
    }

    #[test]
    fn tags_parse_and_join() {
        assert_eq!(parse_tags(" a, b;c ，d；; "), vec!["a", "b", "c", "d"]);
        assert_eq!(join_tags(&["a".into(), "b".into()]), "a, b");
    }

    #[test]
    fn empty_password_with_keyfile_means_no_password() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let path = s.vault().path().to_path_buf();
        drop(s);
        assert!(matches!(
            Session::unlock(&path, "", None).unwrap_err(),
            VaultError::NoCredentials
        ));
        assert!(matches!(
            Session::unlock(&path, "错的", None).unwrap_err(),
            VaultError::WrongKey
        ));
        assert!(Session::unlock(&path, PW, None).is_ok());
    }
}
