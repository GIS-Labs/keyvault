//! Slint glue: renders [`Session`] into the window and forwards user actions to it.
//!
//! Secrets: the password of the selected entry and protected custom fields are only handed to
//! Slint while the user has them revealed; otherwise the window gets a mask. Slint keeps its
//! own copies of whatever is shown or typed (`SharedString`), which are outside our control.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use chrono::{Local, NaiveDateTime, TimeZone};
use keyvault_core::{DeleteOutcome, DiskState, EntryId, GroupId, VaultError, WRITE_FORMAT};
use slint::{Color, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::session::{join_tags, EditTarget, SaveOutcome, Session};
use crate::{AppWindow, AttachmentItem, EditField, EntryItem, FieldItem, GroupItem, HistoryItem};

const MASK: &str = "••••••••";
/// How often the database file is checked for changes by other programs.
const DISK_POLL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirm {
    None,
    Delete,
    Overwrite,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    group_ids: Vec<GroupId>,
    entry_ids: Vec<EntryId>,
    reveal_password: bool,
    revealed_fields: HashSet<usize>,
    confirm: Option<Confirm>,
}

type Shared = Rc<RefCell<State>>;

/// The application window and its state.
pub struct App {
    ui: AppWindow,
    state: Shared,
    _disk_timer: Timer,
    _unlock_timer: Rc<Timer>,
    tint: std::cell::Cell<bool>,
}

impl App {
    pub fn new() -> Result<Self, slint::PlatformError> {
        let ui = AppWindow::new()?;
        ui.set_format_note(
            format!(
                "保存时写成 {WRITE_FORMAT} 格式，需要 KeePassXC 2.7 或更高版本才能打开。每次保存前会在数据库旁的 .keyvault-backups 里备份。"
            )
            .into(),
        );
        let state: Shared = Rc::new(RefCell::new(State::default()));
        let unlock_timer = Rc::new(Timer::default());
        wire(&ui, &state, &unlock_timer);

        let disk_timer = Timer::default();
        {
            let ui = ui.as_weak();
            let state = state.clone();
            disk_timer.start(TimerMode::Repeated, DISK_POLL, move || {
                if let Some(ui) = ui.upgrade() {
                    refresh_banner(&ui, &state.borrow());
                }
            });
        }
        Ok(Self {
            ui,
            state,
            _disk_timer: disk_timer,
            _unlock_timer: unlock_timer,
            tint: std::cell::Cell::new(true),
        })
    }

    pub fn window(&self) -> &AppWindow {
        &self.ui
    }

    /// Pre-fill the database path (for example from the command line).
    pub fn set_database_path(&self, path: &Path) {
        self.ui.set_db_path(path.display().to_string().into());
    }

    /// Unlock synchronously (used by the screenshot tool; the button unlocks on a thread).
    pub fn unlock_now(&self, password: &str, keyfile: Option<&Path>) -> Result<(), VaultError> {
        let path = PathBuf::from(self.ui.get_db_path().as_str());
        let s = Session::unlock(&path, password, keyfile)?;
        self.state.borrow_mut().session = Some(s);
        self.ui.set_unlock_password(SharedString::new());
        show_main(&self.ui, &self.state);
        Ok(())
    }

    /// Whether [`App::run`] colours the title bar (on by default; the screenshot tool turns it
    /// off for a before/after comparison).
    pub fn set_title_bar_tint(&self, on: bool) {
        self.tint.set(on);
    }

    /// Show the window and run the event loop until it is closed.
    pub fn run(&self) -> Result<(), slint::PlatformError> {
        self.ui.show()?;
        // The native window only exists once the event loop runs: apply the title bar colour
        // from inside it, retrying for a moment until the window handle is there.
        let tint_timer = Rc::new(Timer::default());
        if self.tint.get() {
            let ui = self.ui.as_weak();
            let tries = std::cell::Cell::new(0u32);
            let timer = Rc::downgrade(&tint_timer);
            tint_timer.start(TimerMode::Repeated, Duration::from_millis(20), move || {
                let done = ui.upgrade().is_some_and(|ui| tint_title_bar(&ui));
                tries.set(tries.get() + 1);
                if done || tries.get() >= 50 {
                    if !done && std::env::var_os("KEYVAULT_DEBUG").is_some() {
                        eprintln!("title bar colour not applied (no window handle or DWM refused)");
                    }
                    if let Some(t) = timer.upgrade() {
                        t.stop();
                    }
                }
            });
        }
        slint::run_event_loop()?;
        self.ui.hide()
    }
}

/// Save a PNG of the window (for screenshots in delivery notes and CI smoke tests).
pub fn snapshot(ui: &AppWindow, path: &Path) -> Result<(), String> {
    let buf = ui.window().take_snapshot().map_err(|e| e.to_string())?;
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut enc = png::Encoder::new(std::io::BufWriter::new(file), buf.width(), buf.height());
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().map_err(|e| e.to_string())?;
    w.write_image_data(buf.as_bytes())
        .map_err(|e| e.to_string())
}

/// The new database file (".kdbx" added when no extension is given) and the key file path
/// (default: the database path with ".keyx"). Errors are messages for the user.
pub fn new_db_paths(db: &str, keyfile: &str) -> Result<(PathBuf, PathBuf), String> {
    let db = db.trim();
    if db.is_empty() {
        return Err("请先选择新数据库的保存位置".into());
    }
    let mut db = PathBuf::from(db);
    if db.extension().is_none() {
        db.set_extension("kdbx");
    }
    let keyfile = keyfile.trim();
    let keyfile = if keyfile.is_empty() {
        db.with_extension("keyx")
    } else {
        PathBuf::from(keyfile)
    };
    Ok((db, keyfile))
}

/// Colour the system title bar like the window background (Windows 11; DWM attributes
/// `DWMWA_CAPTION_COLOR` / `DWMWA_TEXT_COLOR`). The title bar stays the system's own, so
/// dragging, double-click maximise, snap layouts and the shadow are unchanged. Older Windows
/// versions reject the attributes and keep their default look; that is ignored on purpose.
/// Returns whether Windows accepted the colours.
pub fn tint_title_bar(ui: &AppWindow) -> bool {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
        };
        /// COLORREF is 0x00BBGGRR.
        const fn colorref(rgb: u32) -> u32 {
            ((rgb & 0xff) << 16) | (rgb & 0xff00) | ((rgb >> 16) & 0xff)
        }
        const CAPTION: u32 = colorref(0xf4f6f9); // Theme.bg
        const TEXT: u32 = colorref(0x1f2937); // Theme.text
        let handle = ui.window().window_handle();
        let Ok(h) = handle.window_handle() else {
            return false;
        };
        let RawWindowHandle::Win32(w) = h.as_raw() else {
            return false;
        };
        let hwnd = w.hwnd.get() as windows_sys::Win32::Foundation::HWND;
        let mut ok = true;
        for (attr, value) in [(DWMWA_CAPTION_COLOR, CAPTION), (DWMWA_TEXT_COLOR, TEXT)] {
            // SAFETY: hwnd is this process's live window; the value is a 4-byte COLORREF.
            let hr = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    attr as u32,
                    (&value as *const u32).cast(),
                    std::mem::size_of::<u32>() as u32,
                )
            };
            ok &= hr >= 0;
        }
        ok
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        false
    }
}

fn wire(ui: &AppWindow, state: &Shared, unlock_timer: &Rc<Timer>) {
    // ---- Unlock page ----
    {
        let ui_w = ui.as_weak();
        ui.on_browse_db(move || {
            let ui = ui_w.unwrap();
            if let Some(p) = rfd::FileDialog::new()
                .set_title("选择数据库")
                .add_filter("KeePass 数据库", &["kdbx"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                ui.set_db_path(p.display().to_string().into());
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_browse_keyfile(move || {
            let ui = ui_w.unwrap();
            if let Some(p) = rfd::FileDialog::new()
                .set_title("选择密钥文件")
                .add_filter("密钥文件", &["key", "keyx"])
                .add_filter("所有文件", &["*"])
                .pick_file()
            {
                ui.set_keyfile_path(p.display().to_string().into());
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        let timer = unlock_timer.clone();
        ui.on_unlock(move || {
            let ui = ui_w.unwrap();
            if ui.get_unlocking() {
                return;
            }
            let path = ui.get_db_path().trim().to_string();
            if path.is_empty() {
                ui.set_unlock_error("请先选择数据库文件".into());
                return;
            }
            let keyfile = ui.get_keyfile_path().trim().to_string();
            let keyfile = (!keyfile.is_empty()).then(|| PathBuf::from(keyfile));
            let password = Zeroizing::new(ui.get_unlock_password().to_string());
            ui.set_unlock_error(SharedString::new());
            ui.set_unlocking(true);

            // Key derivation takes a moment: run it off the UI thread and poll for the result.
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let r = Session::unlock(Path::new(&path), &password, keyfile.as_deref());
                let _ = tx.send(r);
            });
            let ui_w = ui.as_weak();
            let state = state.clone();
            let timer2 = timer.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(50), move || {
                let Ok(r) = rx.try_recv() else { return };
                timer2.stop();
                let Some(ui) = ui_w.upgrade() else { return };
                ui.set_unlocking(false);
                match r {
                    Ok(s) => {
                        state.borrow_mut().session = Some(s);
                        ui.set_unlock_password(SharedString::new());
                        show_main(&ui, &state);
                    }
                    Err(e) => ui.set_unlock_error(e.to_string().into()),
                }
            });
        });
    }

    // ---- New database ----
    {
        let ui_w = ui.as_weak();
        ui.on_new_database(move || {
            let ui = ui_w.unwrap();
            ui.set_c_path(SharedString::new());
            ui.set_c_password(SharedString::new());
            ui.set_c_confirm(SharedString::new());
            ui.set_c_with_keyfile(false);
            ui.set_c_keyfile_path(SharedString::new());
            ui.set_c_error(SharedString::new());
            ui.set_page(2);
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_c_cancel(move || {
            let ui = ui_w.unwrap();
            ui.set_c_password(SharedString::new());
            ui.set_c_confirm(SharedString::new());
            ui.set_page(0);
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_c_browse_db(move || {
            let ui = ui_w.unwrap();
            if let Some(p) = rfd::FileDialog::new()
                .set_title("新数据库保存到")
                .set_file_name("我的密码库.kdbx")
                .add_filter("KeePass 数据库", &["kdbx"])
                .save_file()
            {
                ui.set_c_path(p.display().to_string().into());
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_c_browse_keyfile(move || {
            let ui = ui_w.unwrap();
            let suggested = new_db_paths(&ui.get_c_path(), "")
                .ok()
                .and_then(|(db, _)| db.with_extension("keyx").file_name().map(|n| n.to_owned()));
            let mut dlg = rfd::FileDialog::new()
                .set_title("密钥文件保存到")
                .add_filter("KeePass 密钥文件", &["keyx"]);
            if let Some(n) = suggested {
                dlg = dlg.set_file_name(n.to_string_lossy());
            }
            if let Some(p) = dlg.save_file() {
                ui.set_c_keyfile_path(p.display().to_string().into());
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        let timer = unlock_timer.clone();
        ui.on_c_create(move || {
            let ui = ui_w.unwrap();
            if ui.get_c_busy() {
                return;
            }
            let password = Zeroizing::new(ui.get_c_password().to_string());
            let confirm = Zeroizing::new(ui.get_c_confirm().to_string());
            let keyfile = if ui.get_c_with_keyfile() {
                ui.get_c_keyfile_path().to_string()
            } else {
                String::new()
            };
            let (path, keyfile) = match new_db_paths(&ui.get_c_path(), &keyfile) {
                Ok(p) => p,
                Err(e) => {
                    ui.set_c_error(e.into());
                    return;
                }
            };
            let keyfile = ui.get_c_with_keyfile().then_some(keyfile);
            if password.is_empty() {
                ui.set_c_error("请输入主密码".into());
                return;
            }
            if *password != *confirm {
                ui.set_c_error("两次输入的主密码不一致".into());
                return;
            }
            ui.set_c_error(SharedString::new());
            ui.set_c_busy(true);

            // Key derivation and the verifying save take a moment: run them off the UI thread.
            let (tx, rx) = mpsc::channel();
            let (path2, keyfile2) = (path.clone(), keyfile.clone());
            std::thread::spawn(move || {
                let r = Session::create(&path2, &password, keyfile2.as_deref());
                let _ = tx.send(r);
            });
            let ui_w = ui.as_weak();
            let state = state.clone();
            let timer2 = timer.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(50), move || {
                let Ok(r) = rx.try_recv() else { return };
                timer2.stop();
                let Some(ui) = ui_w.upgrade() else { return };
                ui.set_c_busy(false);
                match r {
                    Ok(s) => {
                        state.borrow_mut().session = Some(s);
                        ui.set_c_password(SharedString::new());
                        ui.set_c_confirm(SharedString::new());
                        ui.set_db_path(path.display().to_string().into());
                        ui.set_keyfile_path(
                            keyfile
                                .as_ref()
                                .map(|k| k.display().to_string())
                                .unwrap_or_default()
                                .into(),
                        );
                        show_main(&ui, &state);
                        let msg = match &keyfile {
                            Some(k) => format!(
                                "已创建数据库。请另外备份密钥文件 {}，丢了就打不开数据库",
                                k.display()
                            ),
                            None => "已创建数据库".to_string(),
                        };
                        ui.set_status(msg.into());
                    }
                    Err(e) => ui.set_c_error(e.to_string().into()),
                }
            });
        });
    }

    // ---- Browsing ----
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_select_group(move |i| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(id) = st.group_ids.get(i as usize).copied() else {
                return;
            };
            if let Some(s) = st.session.as_mut() {
                if s.editor().is_some() {
                    ui.set_status("请先保存或取消正在编辑的条目".into());
                    return;
                }
                s.select_group(id);
            }
            ui.set_search_text(SharedString::new());
            reset_reveal(&mut st);
            refresh_lists(&ui, &mut st);
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_search_edited(move |q| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(s) = st.session.as_mut() {
                s.set_query(&q);
            }
            reset_reveal(&mut st);
            refresh_lists(&ui, &mut st);
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_select_entry(move |i| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let id = st.entry_ids.get(i as usize).copied();
            if let Some(s) = st.session.as_mut() {
                if s.editor().is_some() {
                    ui.set_status("请先保存或取消正在编辑的条目".into());
                    return;
                }
                s.select_entry(id);
            }
            reset_reveal(&mut st);
            ui.set_current_entry(i);
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_toggle_password(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            st.reveal_password = !st.reveal_password;
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_toggle_field(move |i| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let i = i as usize;
            if !st.revealed_fields.remove(&i) {
                st.revealed_fields.insert(i);
            }
            refresh_detail(&ui, &st);
        });
    }

    // ---- Editing ----
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_new_entry(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(s) = st.session.as_mut() {
                if let Err(e) = s.begin_new() {
                    ui.set_status(e.to_string().into());
                    return;
                }
            }
            load_editor(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_edit_entry(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(s) = st.session.as_mut() {
                if let Err(e) = s.begin_edit() {
                    ui.set_status(e.to_string().into());
                    return;
                }
            }
            reset_reveal(&mut st);
            load_editor(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_cancel_edit(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(s) = st.session.as_mut() {
                s.cancel_edit();
            }
            reset_reveal(&mut st);
            close_editor(&ui);
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_save_edit(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            if let Some(ed) = s.editor_mut() {
                // Standard fields come from the form; custom fields were already applied one by
                // one, so the editor still holds every custom field of the entry.
                ed.set_title(&ui.get_e_title());
                ed.set_username(&ui.get_e_username());
                ed.set_password(&ui.get_e_password());
                ed.set_url(&ui.get_e_url());
                ed.set_notes(&ui.get_e_notes());
                ed.set_tags(&ui.get_e_tags());
            }
            match s.commit_edit() {
                Ok(outcome) => {
                    close_editor(&ui);
                    report_save(&ui, &outcome);
                    // Show the saved entry even if it is not in the current list (search).
                    refresh_lists(&ui, &mut st);
                    refresh_detail(&ui, &st);
                    refresh_banner(&ui, &st);
                }
                Err(e) => ui.set_e_error(e.to_string().into()),
            }
        });
    }
    {
        let state = state.clone();
        ui.on_e_field_key(move |i, t| {
            if let Some(e) = state
                .borrow_mut()
                .session
                .as_mut()
                .and_then(Session::editor_mut)
            {
                e.set_custom_key(i as usize, &t);
            }
        });
    }
    {
        let state = state.clone();
        ui.on_e_field_value(move |i, t| {
            if let Some(e) = state
                .borrow_mut()
                .session
                .as_mut()
                .and_then(Session::editor_mut)
            {
                e.set_custom_value(i as usize, &t);
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_e_field_protected(move |i, p| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(e) = st.session.as_mut().and_then(Session::editor_mut) {
                e.set_custom_protected(i as usize, p);
            }
            refresh_edit_fields(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_e_field_add(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(e) = st.session.as_mut().and_then(Session::editor_mut) {
                e.add_custom_field();
            }
            refresh_edit_fields(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_e_field_remove(move |i| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if let Some(e) = st.session.as_mut().and_then(Session::editor_mut) {
                e.remove_custom_field(i as usize);
            }
            refresh_edit_fields(&ui, &st);
        });
    }

    // ---- Delete, reload, overwrite, lock ----
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_delete_entry(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_ref() else { return };
            let Some(d) = s.selected_detail() else { return };
            let name = if d.title.is_empty() {
                "（无标题）".to_string()
            } else {
                d.title.clone()
            };
            if s.delete_is_permanent() {
                ui.set_confirm_title("永久删除条目？".into());
                ui.set_confirm_text(
                    format!("「{name}」会被永久删除，无法恢复（保存前的备份里仍有它）。").into(),
                );
                ui.set_confirm_ok_text("永久删除".into());
            } else {
                ui.set_confirm_title("移到回收站？".into());
                ui.set_confirm_text(
                    format!("「{name}」会移到回收站，之后可以在回收站里找到它。").into(),
                );
                ui.set_confirm_ok_text("移到回收站".into());
            }
            st.confirm = Some(Confirm::Delete);
            ui.set_confirm(1);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_overwrite(move || {
            let ui = ui_w.unwrap();
            ui.set_confirm_title("覆盖保存？".into());
            ui.set_confirm_text(
                "磁盘上的文件已被其他程序修改。覆盖保存会用你的版本替换它；对方的版本会先备份到数据库旁的 .keyvault-backups 文件夹。"
                    .into(),
            );
            ui.set_confirm_ok_text("覆盖保存".into());
            state.borrow_mut().confirm = Some(Confirm::Overwrite);
            ui.set_confirm(2);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_confirm_cancel(move || {
            let ui = ui_w.unwrap();
            state.borrow_mut().confirm = None;
            ui.set_confirm(0);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_confirm_ok(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let what = st.confirm.take().unwrap_or(Confirm::None);
            ui.set_confirm(0);
            let Some(s) = st.session.as_mut() else { return };
            match what {
                Confirm::Delete => match s.delete_selected() {
                    Ok((outcome, saved)) => {
                        report_save(&ui, &saved);
                        if saved == SaveOutcome::Saved {
                            ui.set_status(
                                match outcome {
                                    DeleteOutcome::MovedToRecycleBin => "已移到回收站",
                                    DeleteOutcome::Deleted => "已永久删除",
                                }
                                .into(),
                            );
                        }
                    }
                    Err(e) => ui.set_status(e.to_string().into()),
                },
                Confirm::Overwrite => {
                    let outcome = s.save_overwrite();
                    report_save(&ui, &outcome);
                }
                Confirm::None => {}
            }
            reset_reveal(&mut st);
            refresh_lists(&ui, &mut st);
            refresh_detail(&ui, &st);
            refresh_banner(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_reload(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            match s.reload() {
                Ok(()) => {
                    ui.set_status("已重新加载".into());
                    // The session dropped its editor; close the form to match.
                    close_editor(&ui);
                }
                // A failed reload changes nothing: an open editor stays open in both the
                // session and the window, so the user can still save or cancel it.
                Err(e) => ui.set_status(format!("重新加载失败：{e}").into()),
            }
            reset_reveal(&mut st);
            refresh_lists(&ui, &mut st);
            refresh_detail(&ui, &st);
            refresh_banner(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_lock(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if st.session.as_ref().is_some_and(Session::unsaved) {
                ui.set_status("还有没保存的修改：请先重新加载或覆盖保存，再锁定".into());
                return;
            }
            *st = State::default();
            close_editor(&ui);
            clear_main(&ui);
            ui.set_page(0);
        });
    }
}

fn reset_reveal(st: &mut State) {
    st.reveal_password = false;
    st.revealed_fields.clear();
}

fn show_main(ui: &AppWindow, state: &Shared) {
    let mut st = state.borrow_mut();
    let name = st
        .session
        .as_ref()
        .and_then(|s| s.vault().path().file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    ui.set_db_name(name.into());
    ui.set_search_text(SharedString::new());
    ui.set_status(SharedString::new());
    ui.set_page(1);
    refresh_lists(ui, &mut st);
    refresh_detail(ui, &st);
    refresh_banner(ui, &st);
}

fn clear_main(ui: &AppWindow) {
    ui.set_groups(ModelRc::default());
    ui.set_entries(ModelRc::default());
    ui.set_has_entry(false);
    ui.set_d_password(SharedString::new());
    ui.set_d_fields(ModelRc::default());
    ui.set_d_attachments(ModelRc::default());
    ui.set_d_history(ModelRc::default());
    ui.set_banner(0);
    ui.set_read_only_note(SharedString::new());
    ui.set_unsaved(false);
    ui.set_status(SharedString::new());
}

fn refresh_lists(ui: &AppWindow, st: &mut State) {
    let Some(s) = st.session.as_ref() else { return };
    let groups = s.groups();
    let current = s.current_group();
    ui.set_current_group(
        groups
            .iter()
            .position(|g| g.id == current)
            .map_or(-1, |i| i as i32),
    );
    let items: Vec<GroupItem> = groups
        .iter()
        .map(|g| GroupItem {
            name: g.name.clone().into(),
            depth: g.depth as i32,
            count: g.entry_count as i32,
            is_bin: g.is_recycle_bin,
        })
        .collect();
    ui.set_groups(ModelRc::new(VecModel::from(items)));
    st.group_ids = groups.iter().map(|g| g.id).collect();

    let rows = s.entries();
    let selected = s.selected();
    ui.set_current_entry(
        rows.iter()
            .position(|r| Some(r.id) == selected)
            .map_or(-1, |i| i as i32),
    );
    let items: Vec<EntryItem> = rows
        .iter()
        .map(|r| EntryItem {
            title: r.title.clone().into(),
            username: r.username.clone().into(),
            path: r.group_path.clone().into(),
            initial: initial(&r.title).into(),
            accent: accent(&r.title),
        })
        .collect();
    ui.set_entries(ModelRc::new(VecModel::from(items)));
    ui.set_searching(s.searching());
    st.entry_ids = rows.iter().map(|r| r.id).collect();
}

fn refresh_detail(ui: &AppWindow, st: &State) {
    let detail = st.session.as_ref().and_then(Session::selected_detail);
    let Some(s) = st.session.as_ref() else { return };
    ui.set_unsaved(s.unsaved());
    let Some(d) = detail else {
        ui.set_has_entry(false);
        ui.set_d_password(SharedString::new());
        ui.set_d_fields(ModelRc::default());
        ui.set_d_attachments(ModelRc::default());
        ui.set_d_history(ModelRc::default());
        return;
    };
    ui.set_has_entry(true);
    ui.set_d_title(d.title.clone().into());
    ui.set_d_initial(initial(&d.title).into());
    ui.set_d_accent(accent(&d.title));
    ui.set_d_path(s.group_path(d.group).into());
    ui.set_d_username(d.username.clone().into());
    let pw = if d.password.is_empty() {
        ""
    } else if st.reveal_password {
        d.password.as_str()
    } else {
        MASK
    };
    ui.set_d_password(pw.into());
    ui.set_d_password_revealed(st.reveal_password);
    ui.set_d_url(d.url.clone().into());
    ui.set_d_notes(d.notes.clone().into());
    ui.set_d_tags(join_tags(&d.tags).into());
    ui.set_d_created(fmt_time(d.created).into());
    ui.set_d_modified(fmt_time(d.modified).into());
    ui.set_d_expires(
        d.expires
            .map(|t| fmt_time(Some(t)))
            .unwrap_or_default()
            .into(),
    );
    ui.set_d_in_bin(s.vault().in_recycle_bin(d.group));
    let fields: Vec<FieldItem> = d
        .custom_fields
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let revealed = !f.protected || st.revealed_fields.contains(&i);
            FieldItem {
                key: f.key.clone().into(),
                value: if revealed || f.value.is_empty() {
                    f.value.as_str().into()
                } else {
                    MASK.into()
                },
                protected: f.protected,
                revealed,
            }
        })
        .collect();
    ui.set_d_fields(ModelRc::new(VecModel::from(fields)));
    let atts: Vec<AttachmentItem> = d
        .attachments
        .iter()
        .map(|a| AttachmentItem {
            name: a.name.clone().into(),
            size: fmt_size(a.size).into(),
        })
        .collect();
    ui.set_d_attachments(ModelRc::new(VecModel::from(atts)));
    let hist: Vec<HistoryItem> = s
        .selected_history()
        .iter()
        .map(|h| HistoryItem {
            when: fmt_time(h.modified).into(),
            title: h.title.clone().into(),
            username: h.username.clone().into(),
        })
        .collect();
    ui.set_d_history(ModelRc::new(VecModel::from(hist)));
}

/// Fill the edit form from the session's editor.
fn load_editor(ui: &AppWindow, st: &State) {
    let Some(ed) = st.session.as_ref().and_then(Session::editor) else {
        return;
    };
    let d = ed.draft();
    ui.set_e_is_new(matches!(ed.target(), EditTarget::New(_)));
    ui.set_e_title(d.title.clone().into());
    ui.set_e_username(d.username.clone().into());
    ui.set_e_password(d.password.as_str().into());
    ui.set_e_url(d.url.clone().into());
    ui.set_e_notes(d.notes.clone().into());
    ui.set_e_tags(join_tags(&d.tags).into());
    ui.set_e_error(SharedString::new());
    ui.set_e_advanced_open(false);
    refresh_edit_fields(ui, st);
    ui.set_editing(true);
}

fn refresh_edit_fields(ui: &AppWindow, st: &State) {
    let Some(ed) = st.session.as_ref().and_then(Session::editor) else {
        return;
    };
    let items: Vec<EditField> = ed
        .draft()
        .custom_fields
        .iter()
        .map(|f| EditField {
            key: f.key.clone().into(),
            value: f.value.as_str().into(),
            protected: f.protected,
        })
        .collect();
    ui.set_e_fields(ModelRc::new(VecModel::from(items)));
}

fn close_editor(ui: &AppWindow) {
    ui.set_editing(false);
    ui.set_e_password(SharedString::new());
    ui.set_e_fields(ModelRc::default());
    ui.set_e_error(SharedString::new());
}

fn refresh_banner(ui: &AppWindow, st: &State) {
    let Some(s) = st.session.as_ref() else {
        ui.set_banner(0);
        ui.set_read_only_note(SharedString::new());
        return;
    };
    ui.set_read_only_note(s.read_only_reason().unwrap_or_default().into());
    let banner = match s.disk_state() {
        Ok(DiskState::Unchanged) | Err(_) => 0,
        Ok(DiskState::Modified) => 1,
        Ok(DiskState::Missing) => 2,
    };
    ui.set_banner(banner);
    ui.set_unsaved(s.unsaved());
}

fn report_save(ui: &AppWindow, outcome: &SaveOutcome) {
    let msg = match outcome {
        SaveOutcome::Saved => format!("已保存（{}）", Local::now().format("%H:%M:%S")),
        SaveOutcome::Conflict(DiskState::Missing) => {
            "没有保存：数据库文件已被移动或删除，修改暂时只在内存里".to_string()
        }
        SaveOutcome::Conflict(_) => {
            "没有保存：文件已被其他程序修改，请重新加载或覆盖保存".to_string()
        }
        SaveOutcome::Failed(e) => format!("保存失败：{e}"),
    };
    ui.set_status(msg.into());
}

fn initial(title: &str) -> String {
    title
        .trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".into())
}

/// A stable colour per title for the entry avatar.
fn accent(title: &str) -> Color {
    const PALETTE: [u32; 8] = [
        0x2f6fed, 0x0e9f6e, 0xd97706, 0x9333ea, 0xdb2777, 0x0891b2, 0x4b5563, 0xdc2626,
    ];
    let h = title
        .chars()
        .fold(0u32, |a, c| a.wrapping_mul(31).wrapping_add(c as u32));
    Color::from_argb_encoded(0xff00_0000 | PALETTE[(h % 8) as usize])
}

/// KeePass stores times in UTC; show them in local time.
fn fmt_time(t: Option<NaiveDateTime>) -> String {
    t.map(|t| {
        Local
            .from_utc_datetime(&t)
            .format("%Y-%m-%d %H:%M")
            .to_string()
    })
    .unwrap_or_else(|| "—".into())
}

fn fmt_size(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / 1024.0 / 1024.0)
    }
}

#[cfg(test)]
mod tests {
    use super::new_db_paths;
    use std::path::PathBuf;

    #[test]
    fn new_db_paths_add_extensions_and_default_keyfile() {
        let (db, kf) = new_db_paths(r" D:\密码\我的库 ", "").unwrap();
        assert_eq!(db, PathBuf::from(r"D:\密码\我的库.kdbx"));
        assert_eq!(kf, PathBuf::from(r"D:\密码\我的库.keyx"));
        let (db, kf) = new_db_paths(r"a.kdbx", r"E:\备份\k.keyx").unwrap();
        assert_eq!(db, PathBuf::from("a.kdbx"));
        assert_eq!(kf, PathBuf::from(r"E:\备份\k.keyx"));
        assert!(new_db_paths("  ", "").is_err());
    }
}
