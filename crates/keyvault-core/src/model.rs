//! Read/write API over an unlocked [`Vault`] for the UI layer.
//!
//! Reads return plain snapshots ([`GroupNode`], [`EntrySummary`], [`EntryDetail`]) so the UI
//! never holds borrows into the database; secrets in them are [`Zeroizing`] and redacted in
//! `Debug` output. Writes go through [`Vault`] methods that keep KeePass semantics:
//!
//! * every change to an existing entry first files the previous version in the entry's
//!   history (like KeePassXC), and an edit that changes nothing adds no history;
//! * the history is then trimmed to the database's "max history items / size" settings, with
//!   KeePassXC's defaults (10 items, 6 MiB) when the file does not set them;
//! * attachments only the dropped history versions used are removed from the database.
//!
//! Changes stay in memory until [`Vault::save`].

use std::collections::{HashMap, HashSet};
use std::fmt;

use chrono::NaiveDateTime;
use keepass::db::{fields, Entry, EntryRef, GroupRef, History, MemoryProtection, Times, Value};
pub use keepass::db::{EntryId, GroupId};
use keepass::Database;
use zeroize::Zeroizing;

use crate::{Vault, VaultError};

/// KeePassXC's default for "maximum history items" when the file does not set it.
pub const DEFAULT_HISTORY_MAX_ITEMS: usize = 10;
/// KeePassXC's default for "maximum history size" when the file does not set it (6 MiB).
pub const DEFAULT_HISTORY_MAX_SIZE: usize = 6 * 1024 * 1024;

/// A group and its subgroups, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNode {
    pub id: GroupId,
    pub name: String,
    /// Entries directly in this group (not in subgroups).
    pub entry_count: usize,
    pub is_recycle_bin: bool,
    pub children: Vec<GroupNode>,
}

/// One row of an entry list. No secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: EntryId,
    pub group: GroupId,
    pub title: String,
    pub username: String,
    pub url: String,
    pub modified: Option<NaiveDateTime>,
}

/// A custom (non-standard) string field.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomField {
    pub key: String,
    pub value: Zeroizing<String>,
    /// Stored encrypted in memory and shown hidden by default (KeePass "protect in memory").
    pub protected: bool,
}

impl CustomField {
    pub fn new(key: impl Into<String>, value: impl Into<String>, protected: bool) -> Self {
        Self {
            key: key.into(),
            value: Zeroizing::new(value.into()),
            protected,
        }
    }
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("key", &self.key)
            .field("value", &"[redacted]")
            .field("protected", &self.protected)
            .finish()
    }
}

/// Name and size of an attachment; the content is read with [`Vault::attachment_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub name: String,
    pub size: usize,
    pub protected: bool,
}

/// Everything about one entry (or one history version of it).
#[derive(Clone, PartialEq, Eq)]
pub struct EntryDetail {
    pub id: EntryId,
    pub group: GroupId,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    /// Sorted by key.
    pub custom_fields: Vec<CustomField>,
    /// Sorted by name.
    pub attachments: Vec<AttachmentInfo>,
    /// Number of history versions (0 for a history version itself).
    pub history_len: usize,
    pub created: Option<NaiveDateTime>,
    pub modified: Option<NaiveDateTime>,
    /// Expiry time, if the entry expires.
    pub expires: Option<NaiveDateTime>,
}

impl fmt::Debug for EntryDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryDetail")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("custom_fields", &self.custom_fields)
            .field("attachments", &self.attachments)
            .field("history_len", &self.history_len)
            .finish_non_exhaustive()
    }
}

/// The editable part of an entry: what the UI sends to [`Vault::add_entry`] and
/// [`Vault::update_entry`]. Custom fields not listed are removed; attachments are changed
/// separately ([`Vault::add_attachment`], [`Vault::remove_attachment`]).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EntryDraft {
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub custom_fields: Vec<CustomField>,
}

impl fmt::Debug for EntryDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryDraft")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("custom_fields", &self.custom_fields)
            .finish_non_exhaustive()
    }
}

impl From<&EntryDetail> for EntryDraft {
    fn from(d: &EntryDetail) -> Self {
        Self {
            title: d.title.clone(),
            username: d.username.clone(),
            password: d.password.clone(),
            url: d.url.clone(),
            notes: d.notes.clone(),
            tags: d.tags.clone(),
            custom_fields: d.custom_fields.clone(),
        }
    }
}

impl Vault {
    /// The group tree starting at the root group.
    pub fn group_tree(&self) -> GroupNode {
        let db = self.db();
        let bin = recycle_bin_id(db);
        group_node(db.root(), bin)
    }

    /// Entries directly in `group`, in file order.
    pub fn entries_in(&self, group: GroupId) -> Result<Vec<EntrySummary>, VaultError> {
        let g = self.db().group(group).ok_or(VaultError::GroupNotFound)?;
        Ok(g.entries().map(|e| summary(&e, group)).collect())
    }

    /// Current version of an entry.
    pub fn entry(&self, id: EntryId) -> Result<EntryDetail, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        Ok(detail(&e))
    }

    /// History versions of an entry, newest first.
    pub fn entry_history(&self, id: EntryId) -> Result<Vec<EntryDetail>, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        let n = e.history.as_ref().map_or(0, |h| h.get_entries().len());
        Ok((0..n)
            .filter_map(|i| e.historical(i).map(|h| detail(&h)))
            .collect())
    }

    /// Content of an attachment of the current entry version.
    pub fn attachment_data(
        &self,
        id: EntryId,
        name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        let a = e
            .attachment_by_name(name)
            .ok_or_else(|| VaultError::AttachmentNotFound(name.to_string()))?;
        Ok(Zeroizing::new(a.data.get().clone()))
    }

    /// Add a subgroup to `parent`.
    pub fn add_group(&mut self, parent: GroupId, name: &str) -> Result<GroupId, VaultError> {
        let name = non_empty(name, "分组名称")?;
        let mut p = self
            .db_mut()
            .group_mut(parent)
            .ok_or(VaultError::GroupNotFound)?;
        let id = p.add_group().edit(|g| g.name = name).id();
        Ok(id)
    }

    /// Rename a group.
    pub fn rename_group(&mut self, id: GroupId, name: &str) -> Result<(), VaultError> {
        let name = non_empty(name, "分组名称")?;
        let mut g = self
            .db_mut()
            .group_mut(id)
            .ok_or(VaultError::GroupNotFound)?;
        if g.name != name {
            g.edit_tracking(|g| g.name = name);
        }
        Ok(())
    }

    /// Create an entry in `group`.
    pub fn add_entry(&mut self, group: GroupId, draft: &EntryDraft) -> Result<EntryId, VaultError> {
        let fields = draft_fields(self.db(), draft)?;
        let mut g = self
            .db_mut()
            .group_mut(group)
            .ok_or(VaultError::GroupNotFound)?;
        let id = g
            .add_entry()
            .edit(|e| {
                e.fields = fields;
                e.tags = draft.tags.clone();
            })
            .id();
        Ok(id)
    }

    /// Replace an entry's fields and tags with `draft`. The previous version goes to the
    /// entry's history. Returns `false` (and adds no history) when nothing changed.
    pub fn update_entry(&mut self, id: EntryId, draft: &EntryDraft) -> Result<bool, VaultError> {
        let fields = draft_fields(self.db(), draft)?;
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        if e.fields == fields && e.tags == draft.tags {
            return Ok(false);
        }
        self.db_mut()
            .entry_mut(id)
            .ok_or(VaultError::EntryNotFound)?
            .edit_tracking(|e| {
                e.fields = fields;
                e.tags = draft.tags.clone();
                e.times.last_modification = Some(Times::now());
            });
        trim_history(self.db_mut(), id);
        Ok(true)
    }

    /// Add an attachment to an entry (replacing one with the same name), keeping the previous
    /// version in history.
    pub fn add_attachment(
        &mut self,
        id: EntryId,
        name: &str,
        data: Vec<u8>,
        protected: bool,
    ) -> Result<(), VaultError> {
        let name = non_empty(name, "附件名称")?;
        let value = if protected {
            Value::protected(data)
        } else {
            Value::unprotected(data)
        };
        self.db_mut()
            .entry_mut(id)
            .ok_or(VaultError::EntryNotFound)?
            .edit_tracking(|e| {
                e.add_attachment(name, value);
            });
        trim_history(self.db_mut(), id);
        Ok(())
    }

    /// Remove an attachment from an entry, keeping the previous version (with the attachment)
    /// in history.
    pub fn remove_attachment(&mut self, id: EntryId, name: &str) -> Result<(), VaultError> {
        let e = self.db().entry(id).ok_or(VaultError::EntryNotFound)?;
        if e.attachment_by_name(name).is_none() {
            return Err(VaultError::AttachmentNotFound(name.to_string()));
        }
        self.db_mut()
            .entry_mut(id)
            .ok_or(VaultError::EntryNotFound)?
            .edit_tracking(|e| {
                e.as_mut().remove_attachment_by_name(name);
                e.times.last_modification = Some(Times::now());
            });
        trim_history(self.db_mut(), id);
        Ok(())
    }
}

fn recycle_bin_id(db: &Database) -> Option<GroupId> {
    db.meta.recyclebin_uuid.map(GroupId::from_uuid)
}

fn group_node(g: GroupRef<'_>, bin: Option<GroupId>) -> GroupNode {
    GroupNode {
        id: g.id(),
        name: g.name.clone(),
        entry_count: g.entry_ids().count(),
        is_recycle_bin: Some(g.id()) == bin,
        children: g.groups().map(|c| group_node(c, bin)).collect(),
    }
}

fn text(e: &Entry, key: &str) -> String {
    e.get(key).unwrap_or_default().to_string()
}

fn summary(e: &EntryRef<'_>, group: GroupId) -> EntrySummary {
    EntrySummary {
        id: e.id(),
        group,
        title: text(e, fields::TITLE),
        username: text(e, fields::USERNAME),
        url: text(e, fields::URL),
        modified: e.times.last_modification,
    }
}

fn detail(e: &EntryRef<'_>) -> EntryDetail {
    let mut custom_fields: Vec<CustomField> = e
        .fields
        .iter()
        .filter(|(k, _)| !fields::KNOWN_FIELDS.contains(&k.as_str()))
        .map(|(k, v)| CustomField {
            key: k.clone(),
            value: Zeroizing::new(v.get().clone()),
            protected: v.is_protected(),
        })
        .collect();
    custom_fields.sort_by(|a, b| a.key.cmp(&b.key));
    let mut attachments: Vec<AttachmentInfo> = e
        .attachments_named()
        .map(|(name, a)| AttachmentInfo {
            name: name.to_string(),
            size: a.data.get().len(),
            protected: a.data.is_protected(),
        })
        .collect();
    attachments.sort_by(|a, b| a.name.cmp(&b.name));
    EntryDetail {
        id: e.id(),
        group: e.parent().id(),
        title: text(e, fields::TITLE),
        username: text(e, fields::USERNAME),
        password: Zeroizing::new(text(e, fields::PASSWORD)),
        url: text(e, fields::URL),
        notes: text(e, fields::NOTES),
        tags: e.tags.clone(),
        custom_fields,
        attachments,
        history_len: e.history.as_ref().map_or(0, |h| h.get_entries().len()),
        created: e.times.creation,
        modified: e.times.last_modification,
        expires: e.times.expires.unwrap_or(false).then_some(e.times.expiry),
    }
}

fn non_empty(s: &str, what: &str) -> Result<String, VaultError> {
    let t = s.trim();
    if t.is_empty() {
        return Err(VaultError::InvalidInput(format!("{what}不能为空")));
    }
    Ok(t.to_string())
}

/// The complete field map for a draft. The five standard fields are always present (as KeePass
/// writes them) and protected according to the database's memory-protection settings.
fn draft_fields(
    db: &Database,
    draft: &EntryDraft,
) -> Result<HashMap<String, Value<String>>, VaultError> {
    let mp = db.meta.memory_protection.clone().unwrap_or_default();
    let MemoryProtection {
        protect_title,
        protect_username,
        protect_password,
        protect_url,
        protect_notes,
    } = mp;
    let value = |s: &str, protected: bool| {
        if protected {
            Value::protected(s.to_string())
        } else {
            Value::unprotected(s.to_string())
        }
    };
    let mut out = HashMap::new();
    out.insert(
        fields::TITLE.to_string(),
        value(&draft.title, protect_title),
    );
    out.insert(
        fields::USERNAME.to_string(),
        value(&draft.username, protect_username),
    );
    out.insert(
        fields::PASSWORD.to_string(),
        value(&draft.password, protect_password),
    );
    out.insert(fields::URL.to_string(), value(&draft.url, protect_url));
    out.insert(
        fields::NOTES.to_string(),
        value(&draft.notes, protect_notes),
    );
    for f in &draft.custom_fields {
        // Keys are kept as written (KeePassXC allows surrounding spaces); only blank ones fail.
        let key = f.key.as_str();
        if key.trim().is_empty() {
            return Err(VaultError::InvalidInput("自定义字段名不能为空".into()));
        }
        if fields::KNOWN_FIELDS.contains(&key) {
            return Err(VaultError::InvalidInput(format!(
                "自定义字段名「{key}」与标准字段重名"
            )));
        }
        if out
            .insert(key.to_string(), value(&f.value, f.protected))
            .is_some()
        {
            return Err(VaultError::InvalidInput(format!(
                "自定义字段名「{key}」重复"
            )));
        }
    }
    Ok(out)
}

/// Rough size of one entry version, the way KeePassXC counts it for "max history size":
/// field keys and values, tags, and attachments not counted yet (`seen` holds their ids).
fn version_size(e: &EntryRef<'_>, seen: &mut HashSet<usize>) -> usize {
    let fields: usize = e.fields.iter().map(|(k, v)| k.len() + v.get().len()).sum();
    let tags: usize = e.tags.iter().map(String::len).sum();
    let attachments: usize = e
        .attachments_named()
        .filter(|(_, a)| seen.insert(a.id().id()))
        .map(|(_, a)| a.data.get().len())
        .sum();
    fields + tags + attachments
}

/// `None` = unlimited (KeePass stores -1).
fn limit(setting: Option<isize>, default: usize) -> Option<usize> {
    match setting {
        None => Some(default),
        Some(v) if v < 0 => None,
        Some(v) => Some(v as usize),
    }
}

/// Drop the oldest history versions beyond the database's item and size limits, like
/// KeePassXC does after each edit, then remove attachments nothing refers to any more.
fn trim_history(db: &mut Database, id: EntryId) {
    let max_items = limit(db.meta.history_max_items, DEFAULT_HISTORY_MAX_ITEMS);
    let max_size = limit(db.meta.history_max_size, DEFAULT_HISTORY_MAX_SIZE);
    let Some(e) = db.entry(id) else {
        return;
    };
    let Some(history) = e.history.as_ref() else {
        return;
    };
    let n = history.get_entries().len();
    let mut keep = max_items.map_or(n, |m| n.min(m));
    if let Some(max) = max_size {
        // Attachments of the current version are not counted against the history.
        let mut seen: HashSet<usize> = e.attachments_named().map(|(_, a)| a.id().id()).collect();
        let mut total = 0;
        for i in 0..keep {
            let Some(v) = e.historical(i) else { break };
            total += version_size(&v, &mut seen);
            if total > max {
                keep = i;
                break;
            }
        }
    }
    if keep == n {
        return;
    }
    let kept: Vec<Entry> = history.get_entries()[..keep].to_vec();
    let mut trimmed = History::default();
    // add_entry inserts at the front, so add oldest first to keep newest-first order.
    for v in kept.into_iter().rev() {
        trimmed.add_entry(v);
    }
    if let Some(mut e) = db.entry_mut(id) {
        e.history = Some(trimmed);
    }
    db.remove_unused_attachments();
}
