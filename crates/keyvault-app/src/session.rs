//! UI-independent state of an unlocked database: current group, search, selection, the entry
//! editor and saving. The Slint glue in `ui.rs` only renders this and forwards user actions,
//! so the behaviour here is unit-tested without a window.
//!
//! Every change is saved right away through [`Vault::save`]. When another program changed the
//! file, the save is refused and the change stays in memory ([`Session::unsaved`]) until the
//! user reloads (dropping it) or explicitly overwrites.

use std::collections::HashMap;
use std::path::Path;

use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone};
use keyvault_core::agent::{AgentError, Constraints, KeyAgent, SystemAgent};
use keyvault_core::ssh::{NewSshKey, SSH_TEMPLATE};
use keyvault_core::ssh_key::PublicKey;
use keyvault_core::{
    parse_reference, title_reference, CustomField, DeleteOutcome, DiskState, EntryDetail,
    EntryDraft, EntryId, GroupId, GroupNode, Vault, VaultError,
};
use zeroize::Zeroizing;

/// Custom field names the templates use (shown as regular fields, not under "advanced").
pub const FIELD_PLATFORM: &str = "平台";
pub const FIELD_SCOPES: &str = "权限范围";
pub const FIELD_HOST: &str = "主机";
pub const FIELD_PORT: &str = "端口";
/// Server entries link their SSH key entry here as a KeePass field reference.
pub const FIELD_SSH_KEY: &str = "SSH 密钥";
/// Entries expiring within this many days are flagged.
pub const EXPIRY_WARN_DAYS: i64 = 30;

/// Entry templates offered by "新建条目".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    Website,
    GitToken,
    Server,
}

impl Template {
    pub const ALL: [Template; 3] = [Template::Website, Template::GitToken, Template::Server];

    /// Value stored under [`keyvault_core::TEMPLATE_KEY`].
    pub fn marker(self) -> &'static str {
        match self {
            Template::Website => "website",
            Template::GitToken => "git-token",
            Template::Server => "server",
        }
    }

    pub fn from_marker(m: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.marker() == m)
    }

    pub fn label(self) -> &'static str {
        match self {
            Template::Website => "网站账号",
            Template::GitToken => "Git 令牌",
            Template::Server => "服务器账号",
        }
    }

    /// Group a new entry goes to when the current group is the root or the recycle bin (one of
    /// the groups a new database starts with).
    pub fn default_group(self) -> &'static str {
        match self {
            Template::Website => "网站",
            Template::GitToken => "Git",
            Template::Server => "服务器",
        }
    }

    /// Custom fields shown as regular fields, with the value a new entry starts with.
    pub fn fields(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Template::Website => &[],
            Template::GitToken => &[(FIELD_PLATFORM, "GitHub"), (FIELD_SCOPES, "")],
            Template::Server => &[(FIELD_HOST, ""), (FIELD_PORT, "22"), (FIELD_SSH_KEY, "")],
        }
    }

    /// Whether `key` is one of this template's regular fields.
    pub fn has_field(self, key: &str) -> bool {
        self.fields().iter().any(|(k, _)| *k == key)
    }
}

/// What an entry is, for choosing how to show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Plain,
    Template(Template),
    SshKey,
}

impl EntryKind {
    pub fn of(d: &EntryDetail) -> Self {
        let has_settings = d
            .attachments
            .iter()
            .any(|a| a.name == keyvault_core::ssh::KEEAGENT_SETTINGS);
        if has_settings || d.template.as_deref() == Some(SSH_TEMPLATE) {
            return EntryKind::SshKey;
        }
        d.template
            .as_deref()
            .and_then(Template::from_marker)
            .map_or(EntryKind::Plain, EntryKind::Template)
    }

    /// Whether `key` is shown as a regular field (not under "advanced").
    pub fn is_primary_field(self, key: &str) -> bool {
        matches!(self, EntryKind::Template(t) if t.has_field(key))
    }
}

/// How close an entry is to its expiry date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Never,
    /// More than [`EXPIRY_WARN_DAYS`] days left.
    Later,
    /// Expires within [`EXPIRY_WARN_DAYS`] days; the number of whole days left.
    Soon(i64),
    Expired,
}

impl Expiry {
    /// `expires` and `now` are UTC (as KeePass stores them).
    pub fn of(expires: Option<NaiveDateTime>, now: NaiveDateTime) -> Self {
        let Some(t) = expires else {
            return Expiry::Never;
        };
        if t <= now {
            return Expiry::Expired;
        }
        let days = (local_date(t) - local_date(now)).num_days();
        if days <= EXPIRY_WARN_DAYS {
            Expiry::Soon(days)
        } else {
            Expiry::Later
        }
    }

    pub fn warn(self) -> bool {
        matches!(self, Expiry::Soon(_) | Expiry::Expired)
    }

    /// Short text for the user ("3 天后过期", "今天过期", "已过期").
    pub fn text(self) -> String {
        match self {
            Expiry::Never | Expiry::Later => String::new(),
            Expiry::Soon(0) => "今天过期".into(),
            Expiry::Soon(d) => format!("{d} 天后过期"),
            Expiry::Expired => "已过期".into(),
        }
    }
}

fn local_date(utc: NaiveDateTime) -> NaiveDate {
    Local.from_utc_datetime(&utc).date_naive()
}

/// An expiry date as the user types it (`2027-03-31`, also `2027/3/31`); empty = no expiry.
/// The entry expires at local midnight at the start of that day, stored in UTC.
pub fn parse_expiry_date(s: &str) -> Result<Option<NaiveDateTime>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let norm = s.replace(['/', '.'], "-");
    let date = NaiveDate::parse_from_str(&norm, "%Y-%m-%d")
        .map_err(|_| format!("过期日期「{s}」格式不对，请写成 2027-03-31"))?;
    let local = Local
        .from_local_datetime(&date.and_hms_opt(0, 0, 0).unwrap_or_default())
        .earliest()
        .ok_or_else(|| format!("过期日期「{s}」无效"))?;
    Ok(Some(local.naive_utc()))
}

/// The local date of an expiry time, for display and editing (`2027-03-31`).
pub fn format_expiry_date(utc: Option<NaiveDateTime>) -> String {
    utc.map(|t| local_date(t).format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// What the SSH agent did when keys were added or removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentReport {
    /// Titles of the entries whose key was added or removed.
    pub done: Vec<String>,
    /// Entry title and error for keys that failed.
    pub failed: Vec<(String, String)>,
    /// The agent service is not running (nothing was done).
    pub not_running: bool,
}

impl AgentReport {
    pub fn is_empty(&self) -> bool {
        self.done.is_empty() && self.failed.is_empty() && !self.not_running
    }

    /// One line for the status bar; `verb` is "加入" or "移出".
    pub fn summary(&self, verb: &str) -> String {
        if self.not_running {
            return AgentError::NotRunning.to_string();
        }
        let mut parts = Vec::new();
        if !self.done.is_empty() {
            parts.push(format!("已{verb} SSH 代理 {} 个密钥", self.done.len()));
        }
        for (title, e) in &self.failed {
            parts.push(format!("「{title}」没能{verb}代理：{e}"));
        }
        parts.join("；")
    }
}

/// A key keyvault put into the agent during this session.
#[derive(Debug, Clone)]
struct LoadedKey {
    entry: EntryId,
    title: String,
    public: PublicKey,
    remove_on_close: bool,
}

/// Result of "新建 SSH 密钥".
#[derive(Debug, Clone)]
pub struct SshKeyCreated {
    pub entry: EntryId,
    /// `ssh-ed25519 AAAA... comment`, for the clipboard.
    pub public_openssh: String,
    pub fingerprint: String,
    pub save: SaveOutcome,
    /// `None` when the key was not offered to the agent because the entry is not saved yet.
    pub agent: Option<Result<(), AgentError>>,
}

/// A value of the selected entry that can be copied to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    Username,
    Password,
    Url,
    /// Index into the entry's custom fields.
    Custom(usize),
}

impl CopyField {
    /// Name for the status bar ("已复制密码").
    pub fn label(self, kind: EntryKind) -> String {
        match self {
            CopyField::Username => "用户名".into(),
            CopyField::Password => match kind {
                EntryKind::Template(Template::GitToken) => "令牌".into(),
                EntryKind::SshKey => "私钥口令".into(),
                _ => "密码".into(),
            },
            CopyField::Url => "网址".into(),
            CopyField::Custom(_) => "字段".into(),
        }
    }
}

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
    pub expiry: Expiry,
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

    /// The template the entry was made from, if any.
    pub fn template(&self) -> Option<Template> {
        self.draft
            .template
            .as_deref()
            .and_then(Template::from_marker)
    }

    /// Whether the custom field `key` is edited as a regular template field.
    pub fn is_primary_field(&self, key: &str) -> bool {
        self.template().is_some_and(|t| t.has_field(key))
    }

    /// Value of the custom field `key` ("" when missing).
    pub fn custom(&self, key: &str) -> &str {
        self.draft
            .custom_fields
            .iter()
            .find(|f| f.key == key)
            .map_or("", |f| f.value.as_str())
    }

    /// Set the custom field `key` (added at the end when missing; removed when `value` is
    /// empty, so an unused template field does not clutter the entry).
    pub fn set_custom(&mut self, key: &str, value: &str) {
        let fields = &mut self.draft.custom_fields;
        match fields.iter().position(|f| f.key == key) {
            Some(i) if value.is_empty() => {
                fields.remove(i);
            }
            Some(i) => fields[i].value = Zeroizing::new(value.to_string()),
            None if value.is_empty() => {}
            None => fields.push(CustomField::new(key, value, false)),
        }
    }

    /// The expiry date as shown in the form (`2027-03-31`, or "" for none).
    pub fn expiry_text(&self) -> String {
        format_expiry_date(self.draft.expires)
    }

    /// Set the expiry date from the form; an invalid date leaves it unchanged.
    pub fn set_expiry_text(&mut self, s: &str) -> Result<(), String> {
        self.draft.expires = parse_expiry_date(s)?;
        Ok(())
    }

    /// Link a server entry to an SSH key entry (or remove the link with `None`).
    pub fn set_ssh_key_link(&mut self, entry: Option<EntryId>) {
        let v = entry.map(title_reference).unwrap_or_default();
        self.set_custom(FIELD_SSH_KEY, &v);
    }

    pub fn ssh_key_link(&self) -> Option<EntryId> {
        parse_reference(self.custom(FIELD_SSH_KEY))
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
    agent: Box<dyn KeyAgent>,
    loaded: Vec<LoadedKey>,
}

impl Drop for Session {
    /// Locking or quitting removes the keys this session added (those whose settings say
    /// "remove when the database is closed"), even when the caller forgot to.
    fn drop(&mut self) {
        let _ = self.unload_agent_keys();
    }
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

    /// A session that uses the user's SSH agent ([`SystemAgent`]).
    pub fn new(vault: Vault) -> Self {
        Self::with_agent(vault, Box::new(SystemAgent::new()))
    }

    /// A session that talks to the given agent (tests use a fake one).
    pub fn with_agent(vault: Vault, agent: Box<dyn KeyAgent>) -> Self {
        let group = vault.group_tree().id;
        Self {
            vault,
            group,
            query: String::new(),
            selected: None,
            editor: None,
            unsaved: false,
            agent,
            loaded: Vec::new(),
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
        let now = keyvault_core::keepass::db::Times::now();
        list.into_iter()
            .map(|s| EntryRow {
                id: s.id,
                title: s.title,
                username: s.username,
                group_path: paths.get(&s.group).cloned().unwrap_or_default(),
                expiry: Expiry::of(s.expires, now),
            })
            .collect()
    }

    /// Entries outside the recycle bin that expire within [`EXPIRY_WARN_DAYS`] or have expired.
    pub fn expiring_entries(&self) -> Vec<(EntryId, String, Expiry)> {
        let now = keyvault_core::keepass::db::Times::now();
        let mut out = Vec::new();
        for g in self.groups() {
            if self.vault.in_recycle_bin(g.id) {
                continue;
            }
            for e in self.vault.entries_in(g.id).unwrap_or_default() {
                let x = Expiry::of(e.expires, now);
                if x.warn() {
                    out.push((e.id, e.title, x));
                }
            }
        }
        out
    }

    pub fn select_entry(&mut self, id: Option<EntryId>) {
        self.selected = id;
    }

    pub fn selected_detail(&self) -> Option<EntryDetail> {
        self.selected.and_then(|id| self.vault.entry(id).ok())
    }

    /// The value to copy for `field` of the selected entry (`None` when there is no entry,
    /// no such field, or the value is empty), with the custom field's name for the status bar.
    pub fn copy_value(&self, field: CopyField) -> Option<(Zeroizing<String>, String)> {
        let d = self.selected_detail()?;
        let kind = EntryKind::of(&d);
        let (value, label) = match field {
            CopyField::Username => (Zeroizing::new(d.username.clone()), field.label(kind)),
            CopyField::Password => (d.password.clone(), field.label(kind)),
            CopyField::Url => (Zeroizing::new(d.url.clone()), field.label(kind)),
            CopyField::Custom(i) => {
                let f = d.custom_fields.get(i)?;
                (f.value.clone(), format!("「{}」", f.key))
            }
        };
        (!value.is_empty()).then_some((value, label))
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
        let group = self.target_group(None);
        self.editor = Some(Editor {
            target: EditTarget::New(group),
            draft: EntryDraft::default(),
        });
        Ok(())
    }

    /// Start a new entry from a template, with the template's fields filled in. It goes to the
    /// current group; when that is the root or the recycle bin, to the template's group
    /// ("网站", "Git", "服务器") if the database has one.
    pub fn begin_new_template(&mut self, t: Template) -> Result<(), VaultError> {
        self.check_writable()?;
        let group = self.target_group(Some(t.default_group()));
        let mut draft = EntryDraft {
            template: Some(t.marker().into()),
            ..EntryDraft::default()
        };
        for (k, v) in t.fields() {
            if !v.is_empty() {
                draft.custom_fields.push(CustomField::new(*k, *v, false));
            }
        }
        if t == Template::Server {
            draft.username = "root".into();
        }
        self.editor = Some(Editor {
            target: EditTarget::New(group),
            draft,
        });
        Ok(())
    }

    /// Where a new entry goes: the current group, or — when that is the root or the recycle
    /// bin — the top-level group named `preferred` (falling back to the root).
    fn target_group(&self, preferred: Option<&str>) -> GroupId {
        let tree = self.vault.group_tree();
        let in_bin = self.vault.in_recycle_bin(self.group);
        if !in_bin && self.group != tree.id {
            return self.group;
        }
        preferred
            .and_then(|name| tree.children.iter().find(|c| c.name == name))
            .map_or(tree.id, |c| c.id)
    }

    // ---- SSH keys and the agent ----

    /// "新建 SSH 密钥": generate an ed25519 key into a new entry (current group, or the
    /// "SSH 密钥" group when the current one is the root or the recycle bin), save, and — once
    /// saved — add the key to the agent. The new entry is selected.
    pub fn create_ssh_key(
        &mut self,
        title: &str,
        comment: &str,
        add_at_open: bool,
    ) -> Result<SshKeyCreated, VaultError> {
        self.check_writable()?;
        if self.editor.is_some() {
            return Err(VaultError::InvalidInput(
                "请先保存或取消正在编辑的条目".into(),
            ));
        }
        let title = title.trim();
        let new = NewSshKey {
            title: if title.is_empty() {
                "SSH 密钥".into()
            } else {
                title.into()
            },
            username: String::new(),
            comment: comment.trim().into(),
            add_at_open,
        };
        let group = self.target_group(Some("SSH 密钥"));
        let (entry, key) = self.vault.create_ssh_key_entry(group, &new)?;
        self.selected = Some(entry);
        self.unsaved = true;
        let save = self.save();
        let agent = (save == SaveOutcome::Saved).then(|| self.add_to_agent(entry));
        Ok(SshKeyCreated {
            entry,
            public_openssh: key.public_openssh.clone(),
            fingerprint: key.fingerprint.clone(),
            save,
            agent,
        })
    }

    /// Add the key of `entry` to the agent with the constraints its settings ask for. It is
    /// removed again on lock / quit if its settings say so.
    pub fn add_to_agent(&mut self, entry: EntryId) -> Result<(), AgentError> {
        let to_err = |e: VaultError| AgentError::Io(e.to_string());
        let settings = self.vault.ssh_settings(entry).map_err(to_err)?;
        let key = self.vault.ssh_private_key(entry).map_err(to_err)?;
        let title = self.vault.entry(entry).map(|d| d.title).unwrap_or_default();
        let comment = if key.comment().is_empty() {
            title.clone()
        } else {
            key.comment().to_string()
        };
        let c = Constraints {
            confirm: settings.confirm_when_adding,
            lifetime: settings
                .lifetime_when_adding
                .then_some(settings.lifetime_seconds),
        };
        self.agent.add(&key, &comment, c)?;
        let public = key.public_key().clone();
        self.loaded.retain(|k| k.public != public);
        self.loaded.push(LoadedKey {
            entry,
            title,
            public,
            remove_on_close: settings.remove_at_close,
        });
        Ok(())
    }

    /// Remove the key of `entry` from the agent.
    pub fn remove_from_agent(&mut self, entry: EntryId) -> Result<(), AgentError> {
        let public = match self.loaded.iter().find(|k| k.entry == entry) {
            Some(k) => k.public.clone(),
            None => self
                .vault
                .ssh_private_key(entry)
                .map_err(|e| AgentError::Io(e.to_string()))?
                .public_key()
                .clone(),
        };
        self.agent.remove(&public)?;
        self.loaded.retain(|k| k.public != public);
        Ok(())
    }

    /// Whether keyvault added the key of `entry` to the agent in this session.
    pub fn in_agent(&self, entry: EntryId) -> bool {
        self.loaded.iter().any(|k| k.entry == entry)
    }

    /// After unlocking: add every key whose settings say "use with the agent" and "add when the
    /// database is opened" (KeePassXC's "解锁时加入"), skipping the recycle bin.
    pub fn load_agent_keys(&mut self) -> AgentReport {
        let mut report = AgentReport::default();
        for k in self.vault.ssh_keys() {
            let s = match &k.settings {
                Ok(s) if s.allow_use && s.add_at_open => s,
                Ok(_) => continue,
                Err(e) => {
                    report.failed.push((k.title.clone(), e.clone()));
                    continue;
                }
            };
            if !s.in_attachment() || self.in_agent(k.id) {
                if !s.in_attachment() {
                    report.failed.push((
                        k.title.clone(),
                        "私钥在外部文件里，keyvault 只加载附件里的私钥".into(),
                    ));
                }
                continue;
            }
            match self.add_to_agent(k.id) {
                Ok(()) => report.done.push(k.title.clone()),
                Err(AgentError::NotRunning) => {
                    report.not_running = true;
                    break;
                }
                Err(e) => report.failed.push((k.title.clone(), e.to_string())),
            }
        }
        report
    }

    /// Before locking or quitting: remove the keys this session added whose settings say
    /// "remove when the database is closed". Keys that cannot be removed are forgotten anyway
    /// (the report says so); the next lock does not retry them.
    pub fn unload_agent_keys(&mut self) -> AgentReport {
        let mut report = AgentReport::default();
        for k in std::mem::take(&mut self.loaded) {
            if !k.remove_on_close {
                continue;
            }
            match self.agent.remove(&k.public) {
                Ok(()) => report.done.push(k.title),
                Err(AgentError::NotRunning) => report.not_running = true,
                // Already gone (removed by hand with ssh-add -d, or its lifetime ran out).
                Err(AgentError::Refused(_)) => report.done.push(k.title),
                Err(e) => report.failed.push((k.title, e.to_string())),
            }
        }
        report
    }

    /// SSH key entries a server entry can link to: (entry, title).
    pub fn ssh_key_choices(&self) -> Vec<(EntryId, String)> {
        self.vault
            .ssh_keys()
            .into_iter()
            .map(|k| (k.id, k.title))
            .collect()
    }

    /// Title of the entry a `{REF:...}` value points to (for showing a linked SSH key).
    pub fn resolve_link(&self, value: &str) -> Option<String> {
        let id = parse_reference(value)?;
        self.vault.entry(id).ok().map(|d| d.title)
    }

    /// Turn "解锁时自动加入 SSH 代理" on or off for an SSH key entry and save.
    pub fn set_add_at_open(&mut self, entry: EntryId, on: bool) -> Result<SaveOutcome, VaultError> {
        self.check_writable()?;
        let mut s = self.vault.ssh_settings(entry)?;
        if s.add_at_open == on && s.allow_use {
            return Ok(SaveOutcome::Saved);
        }
        s.add_at_open = on;
        if on {
            s.allow_use = true;
        }
        self.vault.set_ssh_settings(entry, &s)?;
        self.unsaved = true;
        Ok(self.save())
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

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
            ..EntryDraft::default()
        };
        let id = v.add_entry(g, &draft).unwrap();
        v.add_attachment(id, "说明.txt", b"hello".to_vec(), false)
            .unwrap();
        v.save().unwrap();
        let mut s = Session::new(v);
        s.select_group(g);
        (s, g, id)
    }

    /// An in-memory SSH agent; `down` simulates the agent service not running.
    /// Public key blob, comment and constraints of each key the fake agent holds.
    type HeldKeys = Arc<Mutex<Vec<(Vec<u8>, String, Constraints)>>>;

    #[derive(Clone, Default)]
    struct FakeAgent {
        keys: HeldKeys,
        down: Arc<AtomicBool>,
    }

    impl FakeAgent {
        fn blobs(&self) -> Vec<Vec<u8>> {
            self.keys
                .lock()
                .unwrap()
                .iter()
                .map(|k| k.0.clone())
                .collect()
        }
    }

    impl KeyAgent for FakeAgent {
        fn add(
            &self,
            key: &keyvault_core::ssh_key::PrivateKey,
            comment: &str,
            c: Constraints,
        ) -> Result<(), AgentError> {
            if self.down.load(Ordering::SeqCst) {
                return Err(AgentError::NotRunning);
            }
            let blob = key.public_key().to_bytes().unwrap();
            let mut keys = self.keys.lock().unwrap();
            keys.retain(|k| k.0 != blob);
            keys.push((blob, comment.to_string(), c));
            Ok(())
        }
        fn remove(&self, key: &PublicKey) -> Result<(), AgentError> {
            if self.down.load(Ordering::SeqCst) {
                return Err(AgentError::NotRunning);
            }
            let blob = key.to_bytes().unwrap();
            let mut keys = self.keys.lock().unwrap();
            let n = keys.len();
            keys.retain(|k| k.0 != blob);
            if keys.len() == n {
                return Err(AgentError::Refused("移除密钥"));
            }
            Ok(())
        }
        fn list(&self) -> Result<Vec<keyvault_core::agent::Identity>, AgentError> {
            Ok(vec![])
        }
    }

    /// Reopen the fixture's database in a session that uses a fake agent.
    fn with_fake(s: Session) -> (Session, FakeAgent) {
        let agent = FakeAgent::default();
        let path = s.vault().path().to_path_buf();
        let group = s.current_group();
        drop(s);
        let mut s = Session::with_agent(
            Vault::open(&path, Some(PW), None).unwrap(),
            Box::new(agent.clone()),
        );
        s.select_group(group);
        (s, agent)
    }

    /// Add a top-level group through a second handle, then reload the session.
    fn add_top_group(s: &mut Session, name: &str) -> GroupId {
        let mut v = reopen(s);
        let id = v.add_group(v.group_tree().id, name).unwrap();
        v.save().unwrap();
        s.reload().unwrap();
        id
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

    #[test]
    fn new_ssh_key_is_saved_added_to_agent_and_removed_on_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let (mut s, agent) = with_fake(s);
        let ssh_group = add_top_group(&mut s, "SSH 密钥");
        let root = s.vault().group_tree().id;
        s.select_group(root);

        let r = s.create_ssh_key("服务器登录", "zhou@pc", true).unwrap();
        assert_eq!(r.save, SaveOutcome::Saved);
        assert_eq!(r.agent, Some(Ok(())));
        assert!(r.public_openssh.starts_with("ssh-ed25519 "));
        assert!(r.public_openssh.ends_with(" zhou@pc"));
        assert_eq!(s.selected(), Some(r.entry));
        assert!(s.in_agent(r.entry));
        assert!(!s.unsaved());

        // In the "SSH 密钥" group (the current group was the root), and on disk.
        let d = reopen(&s).entry(r.entry).unwrap();
        assert_eq!(d.group, ssh_group);
        assert_eq!(EntryKind::of(&d), EntryKind::SshKey);
        let keys = agent.keys.lock().unwrap().clone();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1, "zhou@pc");
        assert_eq!(keys[0].2, Constraints::default());
        let pk = PublicKey::from_openssh(&r.public_openssh).unwrap();
        assert_eq!(keys[0].0, pk.to_bytes().unwrap());

        // Locking = dropping the session: the key leaves the agent.
        drop(s);
        assert!(agent.blobs().is_empty());
    }

    #[test]
    fn unlock_adds_only_keys_marked_add_at_open() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let (mut s, agent) = with_fake(s);
        let on = s.create_ssh_key("自动", "a", true).unwrap().entry;
        let off = s.create_ssh_key("手动", "b", false).unwrap().entry;
        let binned = s.create_ssh_key("回收站里的", "c", true).unwrap().entry;
        s.select_entry(Some(binned));
        s.delete_selected().unwrap();
        let path = s.vault().path().to_path_buf();
        drop(s);
        assert!(agent.blobs().is_empty());

        let mut s = Session::with_agent(
            Vault::open(&path, Some(PW), None).unwrap(),
            Box::new(agent.clone()),
        );
        let report = s.load_agent_keys();
        assert_eq!(report.done, vec!["自动".to_string()]);
        assert!(report.failed.is_empty() && !report.not_running);
        assert!(s.in_agent(on) && !s.in_agent(off) && !s.in_agent(binned));
        assert_eq!(report.summary("加入"), "已加入 SSH 代理 1 个密钥");
        // Loading again adds nothing twice.
        assert!(s.load_agent_keys().done.is_empty());

        // Manual add of the other key; removing by hand works too.
        s.add_to_agent(off).unwrap();
        assert_eq!(agent.blobs().len(), 2);
        s.remove_from_agent(off).unwrap();
        assert_eq!(agent.blobs().len(), 1);

        let report = s.unload_agent_keys();
        assert_eq!(report.done, vec!["自动".to_string()]);
        assert!(agent.blobs().is_empty());
    }

    #[test]
    fn agent_not_running_is_reported_and_nothing_breaks() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let (mut s, agent) = with_fake(s);
        agent.down.store(true, Ordering::SeqCst);
        let r = s.create_ssh_key("k", "c", true).unwrap();
        assert_eq!(r.save, SaveOutcome::Saved, "the entry is saved anyway");
        assert_eq!(r.agent, Some(Err(AgentError::NotRunning)));
        assert!(!s.in_agent(r.entry));
        let report = s.load_agent_keys();
        assert!(report.not_running);
        assert!(report.summary("加入").contains("Start-Service ssh-agent"));

        // Once the service runs, the same session can load it.
        agent.down.store(false, Ordering::SeqCst);
        assert_eq!(s.load_agent_keys().done.len(), 1);
    }

    #[test]
    fn unsaved_ssh_key_is_not_offered_to_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let (mut s, agent) = with_fake(s);
        let mut other = reopen(&s);
        other.add_group(other.group_tree().id, "对方").unwrap();
        other.save().unwrap();
        let r = s.create_ssh_key("k", "c", true).unwrap();
        assert!(matches!(r.save, SaveOutcome::Conflict(_)));
        assert_eq!(r.agent, None);
        assert!(agent.blobs().is_empty());
    }

    #[test]
    fn add_at_open_toggle_is_saved_with_history() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _, _) = fixture(dir.path());
        let (mut s, _agent) = with_fake(s);
        let id = s.create_ssh_key("k", "c", false).unwrap().entry;
        assert_eq!(s.set_add_at_open(id, true).unwrap(), SaveOutcome::Saved);
        let v = reopen(&s);
        assert!(v.ssh_settings(id).unwrap().add_at_open);
        assert_eq!(v.entry(id).unwrap().history_len, 1);
    }

    #[test]
    fn git_token_template_fields_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, _) = fixture(dir.path());
        let git = add_top_group(&mut s, "Git");
        let root = s.vault().group_tree().id;
        s.select_group(root);
        s.begin_new_template(Template::GitToken).unwrap();
        let ed = s.editor_mut().unwrap();
        assert_eq!(ed.template(), Some(Template::GitToken));
        assert_eq!(ed.custom(FIELD_PLATFORM), "GitHub");
        assert_eq!(ed.target(), EditTarget::New(git));
        ed.set_title("GitHub 令牌");
        ed.set_password("ghp_example");
        ed.set_custom(FIELD_SCOPES, "repo, workflow");
        assert!(ed.set_expiry_text("2027-31-03").is_err());
        ed.set_expiry_text("2027/03/31").unwrap();
        assert_eq!(ed.expiry_text(), "2027-03-31");
        assert!(ed.is_primary_field(FIELD_SCOPES) && !ed.is_primary_field("别的"));
        assert_eq!(s.commit_edit().unwrap(), SaveOutcome::Saved);

        let id = s.selected().unwrap();
        let d = reopen(&s).entry(id).unwrap();
        assert_eq!(d.group, git);
        assert_eq!(EntryKind::of(&d), EntryKind::Template(Template::GitToken));
        assert_eq!(format_expiry_date(d.expires), "2027-03-31");
        let keys: Vec<_> = d.custom_fields.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, [FIELD_PLATFORM, FIELD_SCOPES]);

        // Editing keeps the template and the expiry; clearing a field removes it.
        s.begin_edit().unwrap();
        let ed = s.editor_mut().unwrap();
        assert_eq!(ed.expiry_text(), "2027-03-31");
        ed.set_custom(FIELD_SCOPES, "");
        s.commit_edit().unwrap();
        let d = reopen(&s).entry(id).unwrap();
        assert_eq!(d.template.as_deref(), Some("git-token"));
        assert_eq!(d.custom_fields.len(), 1);
        assert!(d.expires.is_some());
    }

    #[test]
    fn server_template_links_an_ssh_key() {
        let dir = tempfile::tempdir().unwrap();
        let (s, g, _) = fixture(dir.path());
        let (mut s, _agent) = with_fake(s);
        let key = s.create_ssh_key("生产服务器密钥", "c", true).unwrap().entry;
        assert_eq!(
            s.ssh_key_choices(),
            vec![(key, "生产服务器密钥".to_string())]
        );

        s.begin_new_template(Template::Server).unwrap();
        let ed = s.editor_mut().unwrap();
        assert_eq!(ed.target(), EditTarget::New(g), "the current group wins");
        assert_eq!(ed.custom(FIELD_PORT), "22");
        ed.set_title("生产");
        ed.set_custom(FIELD_HOST, "10.0.0.5");
        ed.set_ssh_key_link(Some(key));
        assert_eq!(ed.ssh_key_link(), Some(key));
        s.commit_edit().unwrap();
        let id = s.selected().unwrap();
        let d = reopen(&s).entry(id).unwrap();
        let link = d
            .custom_fields
            .iter()
            .find(|f| f.key == FIELD_SSH_KEY)
            .unwrap();
        assert!(link.value.starts_with("{REF:T@I:"));
        assert_eq!(
            s.resolve_link(&link.value).as_deref(),
            Some("生产服务器密钥")
        );
        assert_eq!(d.username, "root");

        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_ssh_key_link(None);
        s.commit_edit().unwrap();
        let d = reopen(&s).entry(id).unwrap();
        assert!(d.custom_fields.iter().all(|f| f.key != FIELD_SSH_KEY));
    }

    #[test]
    fn copy_values_of_the_selected_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        assert!(
            s.copy_value(CopyField::Password).is_none(),
            "nothing selected"
        );
        s.select_entry(Some(id));
        let (v, label) = s.copy_value(CopyField::Password).unwrap();
        assert_eq!((v.as_str(), label.as_str()), ("v1", "密码"));
        let (v, _) = s.copy_value(CopyField::Username).unwrap();
        assert_eq!(v.as_str(), "gis-bot");
        let (v, _) = s.copy_value(CopyField::Url).unwrap();
        assert_eq!(v.as_str(), "https://github.com");
        // Custom fields are sorted by key: 令牌 first.
        let (v, label) = s.copy_value(CopyField::Custom(0)).unwrap();
        assert_eq!((v.as_str(), label.as_str()), ("ghp_secret", "「令牌」"));
        assert!(s.copy_value(CopyField::Custom(9)).is_none());

        s.begin_edit().unwrap();
        s.editor_mut().unwrap().set_url("");
        s.commit_edit().unwrap();
        assert!(
            s.copy_value(CopyField::Url).is_none(),
            "empty values are not copied"
        );
    }

    #[test]
    fn expiry_states() {
        let now = NaiveDate::from_ymd_opt(2027, 1, 1)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap();
        let days = |d: i64| Some(now + chrono::Duration::days(d));
        assert_eq!(Expiry::of(None, now), Expiry::Never);
        assert_eq!(Expiry::of(days(-1), now), Expiry::Expired);
        assert_eq!(Expiry::of(days(10), now), Expiry::Soon(10));
        assert_eq!(Expiry::of(days(EXPIRY_WARN_DAYS + 5), now), Expiry::Later);
        assert_eq!(Expiry::Soon(3).text(), "3 天后过期");
        assert_eq!(Expiry::Expired.text(), "已过期");
        assert!(!Expiry::Later.warn() && Expiry::Expired.warn());
        assert_eq!(parse_expiry_date(" ").unwrap(), None);
        assert!(parse_expiry_date("明天").is_err());
    }

    #[test]
    fn expiring_entries_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _, id) = fixture(dir.path());
        assert!(s.expiring_entries().is_empty());
        s.select_entry(Some(id));
        s.begin_edit().unwrap();
        let soon = (Local::now() + chrono::Duration::days(5))
            .format("%Y-%m-%d")
            .to_string();
        s.editor_mut().unwrap().set_expiry_text(&soon).unwrap();
        s.commit_edit().unwrap();
        let list = s.expiring_entries();
        assert_eq!(list.len(), 1);
        assert!(matches!(list[0].2, Expiry::Soon(4..=5)));
        assert!(s.entries()[0].expiry.warn());
    }
}
