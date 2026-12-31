//! Slint glue: renders [`Session`] into the window and forwards user actions to it.
//!
//! Secrets: the password of the selected entry and protected custom fields are only handed to
//! Slint while the user has them revealed; otherwise the window gets a mask. Slint keeps its
//! own copies of whatever is shown or typed (`SharedString`), which are outside our control.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chrono::{Local, NaiveDateTime, TimeZone};
use keyvault_core::{DeleteOutcome, DiskState, EntryId, GroupId, VaultError, WRITE_FORMAT};
use slint::{Color, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::Zeroizing;

use crate::clipboard::{ClearOutcome, SecretClipboard, SystemClipboard};
use crate::idle::IdleTracker;
use crate::session::{
    format_expiry_date, join_tags, AgentReport, CopyField, EditTarget, EntryKind, Expiry,
    SaveOutcome, Session, Template, FIELD_HOST, FIELD_PORT, FIELD_SSH_KEY,
};
use crate::settings::{GeneratorSettings, Settings};
use crate::{AppWindow, AttachmentItem, EditField, EntryItem, FieldItem, GroupItem, HistoryItem};

const MASK: &str = "••••••••";
/// How often the database file is checked for changes by other programs.
const DISK_POLL: Duration = Duration::from_secs(2);
/// How often the idle time is checked for auto-lock.
const IDLE_POLL: Duration = Duration::from_secs(1);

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
    /// Entry behind each item of the editor's SSH key drop-down (`None` = no key).
    ssh_choice_ids: Vec<Option<EntryId>>,
}

type Shared = Rc<RefCell<State>>;

/// What outlives a lock: settings, the clipboard (with the secret to clear) and idle time.
/// [`State`] is reset on every lock; this is not.
struct Ctx {
    settings: RefCell<Settings>,
    settings_path: Option<PathBuf>,
    clipboard: RefCell<SecretClipboard<SystemClipboard>>,
    /// Clears the clipboard after the configured delay.
    clip_timer: Timer,
    idle: Cell<IdleTracker>,
    /// The auto-lock was skipped because of unsaved changes (reported once per idle period).
    lock_skipped: Cell<bool>,
}

/// The application window and its state.
pub struct App {
    ui: AppWindow,
    state: Shared,
    ctx: Rc<Ctx>,
    _disk_timer: Timer,
    _idle_timer: Timer,
    _unlock_timer: Rc<Timer>,
    tint: Cell<bool>,
}

impl App {
    /// The window with the user's settings (`%APPDATA%\keyvault\settings.toml`).
    pub fn new() -> Result<Self, slint::PlatformError> {
        Self::with_settings_path(Settings::default_path())
    }

    /// The window with settings read from and saved to `path` (`None`: defaults, not saved).
    /// The screenshot tool passes a temporary file so it never touches the user's settings.
    pub fn with_settings_path(path: Option<PathBuf>) -> Result<Self, slint::PlatformError> {
        let ui = AppWindow::new()?;
        let (settings, warning) = match &path {
            Some(p) => Settings::load(p),
            None => (Settings::default(), None),
        };
        ui.set_lock_note(warning.unwrap_or_default().into());
        let ctx = Rc::new(Ctx {
            settings: RefCell::new(settings),
            settings_path: path,
            clipboard: RefCell::new(SecretClipboard::new(SystemClipboard)),
            clip_timer: Timer::default(),
            idle: Cell::new(IdleTracker::new(Instant::now())),
            lock_skipped: Cell::new(false),
        });
        ui.set_format_note(
            format!(
                "保存时写成 {WRITE_FORMAT} 格式，需要 KeePassXC 2.7 或更高版本才能打开。每次保存前会在数据库旁的 .keyvault-backups 里备份。"
            )
            .into(),
        );
        let state: Shared = Rc::new(RefCell::new(State::default()));
        let unlock_timer = Rc::new(Timer::default());
        wire(&ui, &state, &ctx, &unlock_timer);
        watch_input(&ui, &ctx);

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
        let idle_timer = Timer::default();
        {
            let ui = ui.as_weak();
            let state = state.clone();
            let ctx = Rc::downgrade(&ctx);
            idle_timer.start(TimerMode::Repeated, IDLE_POLL, move || {
                if let (Some(ui), Some(ctx)) = (ui.upgrade(), ctx.upgrade()) {
                    check_idle(&ui, &state, &ctx, Instant::now());
                }
            });
        }
        Ok(Self {
            ui,
            state,
            ctx,
            _disk_timer: disk_timer,
            _idle_timer: idle_timer,
            _unlock_timer: unlock_timer,
            tint: Cell::new(true),
        })
    }

    /// Run the auto-lock check as if the clock read `now` (the screenshot tool uses this to
    /// show the auto-lock without waiting for it).
    pub fn check_idle_at(&self, now: Instant) {
        check_idle(&self.ui, &self.state, &self.ctx, now);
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
        self.open_session(s);
        Ok(())
    }

    /// Redraw the editor's field lists from the session (the screenshot tool fills template
    /// fields through callbacks, which do not redraw while the user types).
    pub fn refresh_editor(&self) {
        refresh_edit_fields(&self.ui, &self.state.borrow());
    }

    /// Show an already unlocked session (the screenshot tool uses this with a fake agent).
    pub fn open_session(&self, s: Session) {
        self.state.borrow_mut().session = Some(s);
        self.ui.set_unlock_password(SharedString::new());
        show_main(&self.ui, &self.state, &self.ctx);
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
        // Quitting: take the keys this session added out of the SSH agent, and a copied
        // secret off the clipboard.
        if let Some(s) = self.state.borrow_mut().session.as_mut() {
            s.unload_agent_keys();
        }
        let _ = self.ctx.clipboard.borrow_mut().clear_if_ours();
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

/// Every keyboard, mouse button, wheel, IME or touch event in the window counts as activity
/// for auto-lock (pointer movement alone does not).
fn watch_input(ui: &AppWindow, ctx: &Rc<Ctx>) {
    use slint::winit_030::winit::event::WindowEvent;
    use slint::winit_030::{EventResult, WinitWindowAccessor};
    let ctx = Rc::downgrade(ctx);
    ui.window().on_winit_window_event(move |_, event| {
        let input = matches!(
            event,
            WindowEvent::KeyboardInput { .. }
                | WindowEvent::MouseInput { .. }
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::Ime(_)
                | WindowEvent::Touch(_)
        );
        if input {
            if let Some(ctx) = ctx.upgrade() {
                touch(&ctx);
            }
        }
        EventResult::Propagate
    });
}

fn touch(ctx: &Ctx) {
    let mut idle = ctx.idle.get();
    idle.touch(Instant::now());
    ctx.idle.set(idle);
    ctx.lock_skipped.set(false);
}

/// Lock when the window has been idle for the configured time. Unsaved changes (a save that
/// was refused because another program changed the file) would be lost, so then the lock is
/// skipped and the user is told, as KeePassXC does when it cannot save before locking.
fn check_idle(ui: &AppWindow, state: &Shared, ctx: &Ctx, now: Instant) {
    let minutes = ctx.settings.borrow().auto_lock_minutes;
    let timeout = Duration::from_secs(u64::from(minutes) * 60);
    if !ctx.idle.get().due(now, timeout) {
        return;
    }
    let mut st = state.borrow_mut();
    let Some(s) = st.session.as_ref() else { return };
    if s.unsaved() {
        if !ctx.lock_skipped.replace(true) {
            ui.set_status(
                format!("已闲置 {minutes} 分钟，但还有没保存的修改，所以没有自动锁定：请重新加载或覆盖保存").into(),
            );
        }
        return;
    }
    let editing = s.editor().is_some();
    lock_now(ui, &mut st, ctx);
    let mut note = format!("闲置 {minutes} 分钟，已自动锁定");
    if editing {
        note.push_str("；正在编辑的条目没有保存");
    }
    ui.set_lock_note(note.into());
}

/// Lock: remove this session's keys from the SSH agent, drop the session (its plaintext is
/// zeroized), clear a copied secret from the clipboard and every text the window shows.
fn lock_now(ui: &AppWindow, st: &mut State, ctx: &Ctx) {
    if let Some(s) = st.session.as_mut() {
        s.unload_agent_keys();
    }
    *st = State::default();
    ctx.clip_timer.stop();
    let _ = ctx.clipboard.borrow_mut().clear_if_ours();
    close_editor(ui);
    clear_main(ui);
    ui.set_page(0);
}

/// Copy a secret: out of clipboard history, cleared after the configured delay.
fn copy_secret(ui: &AppWindow, ctx: &Rc<Ctx>, text: &str, what: &str) {
    if let Err(e) = ctx.clipboard.borrow_mut().copy_secret(text) {
        ui.set_status(format!("复制失败：{e}").into());
        return;
    }
    let secs = ctx.settings.borrow().clipboard_clear_seconds;
    ui.set_status(format!("已复制{what}（不进剪贴板历史），{secs} 秒后清空剪贴板").into());
    let ui_w = ui.as_weak();
    let ctx_w: Weak<Ctx> = Rc::downgrade(ctx);
    ctx.clip_timer.start(
        TimerMode::SingleShot,
        Duration::from_secs(u64::from(secs)),
        move || {
            let Some(ctx) = ctx_w.upgrade() else { return };
            let r = ctx.clipboard.borrow_mut().clear_if_ours();
            let Some(ui) = ui_w.upgrade() else { return };
            match r {
                Ok(ClearOutcome::Cleared) if ui.get_page() == 1 => {
                    ui.set_status("已清空剪贴板".into())
                }
                Err(e) => ui.set_status(format!("没能清空剪贴板：{e}").into()),
                _ => {}
            }
        },
    );
}

/// Copy non-secret text (public key, command). It replaces a pending secret, so the clear
/// timer has nothing left to do.
fn copy_plain(ctx: &Ctx, text: &str) -> Result<(), String> {
    ctx.clipboard.borrow_mut().copy_plain(text)?;
    ctx.clip_timer.stop();
    Ok(())
}

fn generator_options(ui: &AppWindow) -> keyvault_core::PasswordOptions {
    keyvault_core::PasswordOptions {
        length: ui.get_gen_length().max(0) as usize,
        lowercase: ui.get_gen_lower(),
        uppercase: ui.get_gen_upper(),
        digits: ui.get_gen_digits(),
        symbols: ui.get_gen_symbols(),
        exclude_ambiguous: ui.get_gen_exclude_ambiguous(),
    }
}

fn regenerate(ui: &AppWindow) {
    let o = generator_options(ui);
    match keyvault_core::generate_password(&o) {
        Ok(p) => {
            ui.set_gen_password(p.as_str().into());
            ui.set_gen_error(SharedString::new());
            ui.set_gen_strength(
                format!(
                    "强度：约 {:.0} 位（{} 种字符，{} 位长）",
                    o.entropy_bits(),
                    o.alphabet_size(),
                    o.length
                )
                .into(),
            );
        }
        Err(e) => {
            ui.set_gen_password(SharedString::new());
            ui.set_gen_error(e.to_string().into());
        }
    }
}

fn close_generator(ui: &AppWindow) {
    ui.set_gen_open(false);
    ui.set_gen_password(SharedString::new());
}

fn load_settings_form(ui: &AppWindow, ctx: &Ctx) {
    let s = ctx.settings.borrow();
    ui.set_s_clip_seconds(s.clipboard_clear_seconds as i32);
    ui.set_s_lock_minutes(s.auto_lock_minutes as i32);
    let g = &s.generator;
    ui.set_s_gen_length(g.length as i32);
    ui.set_s_gen_lower(g.lowercase);
    ui.set_s_gen_upper(g.uppercase);
    ui.set_s_gen_digits(g.digits);
    ui.set_s_gen_symbols(g.symbols);
    ui.set_s_gen_exclude_ambiguous(g.exclude_ambiguous);
    ui.set_s_path(
        ctx.settings_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
            .into(),
    );
    ui.set_s_error(SharedString::new());
}

fn settings_from_form(ui: &AppWindow) -> Settings {
    let n = |v: i32| v.max(0) as u32;
    Settings {
        clipboard_clear_seconds: n(ui.get_s_clip_seconds()),
        auto_lock_minutes: n(ui.get_s_lock_minutes()),
        generator: GeneratorSettings {
            length: n(ui.get_s_gen_length()),
            lowercase: ui.get_s_gen_lower(),
            uppercase: ui.get_s_gen_upper(),
            digits: ui.get_s_gen_digits(),
            symbols: ui.get_s_gen_symbols(),
            exclude_ambiguous: ui.get_s_gen_exclude_ambiguous(),
        },
    }
}

fn wire(ui: &AppWindow, state: &Shared, ctx: &Rc<Ctx>, unlock_timer: &Rc<Timer>) {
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
        let ctx = ctx.clone();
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
                let r = Session::unlock(Path::new(&path), &password, keyfile.as_deref()).map(
                    |mut s| {
                        // Keys marked "add when the database is opened" go to the SSH agent.
                        let report = s.load_agent_keys();
                        (s, report)
                    },
                );
                let _ = tx.send(r);
            });
            let ui_w = ui.as_weak();
            let state = state.clone();
            let ctx = ctx.clone();
            let timer2 = timer.clone();
            timer.start(TimerMode::Repeated, Duration::from_millis(50), move || {
                let Ok(r) = rx.try_recv() else { return };
                timer2.stop();
                let Some(ui) = ui_w.upgrade() else { return };
                ui.set_unlocking(false);
                match r {
                    Ok((s, report)) => {
                        state.borrow_mut().session = Some(s);
                        ui.set_unlock_password(SharedString::new());
                        show_main(&ui, &state, &ctx);
                        ui.set_status(unlock_status(&state.borrow(), &report).into());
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
        let ctx = ctx.clone();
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
            let ctx = ctx.clone();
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
                        show_main(&ui, &state, &ctx);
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
        ui.on_new_from(move |kind| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            if s.editor().is_some() {
                ui.set_status("请先保存或取消正在编辑的条目".into());
                return;
            }
            if kind == 4 {
                if let Some(r) = s.read_only_reason() {
                    ui.set_status(r.into());
                    return;
                }
                ui.set_ssh_title("SSH 密钥".into());
                ui.set_ssh_comment(default_key_comment().into());
                ui.set_ssh_add_at_open(true);
                ui.set_ssh_error(SharedString::new());
                ui.set_ssh_open(true);
                return;
            }
            let r = match kind {
                1 => s.begin_new_template(Template::Website),
                2 => s.begin_new_template(Template::GitToken),
                3 => s.begin_new_template(Template::Server),
                _ => s.begin_new(),
            };
            if let Err(e) = r {
                ui.set_status(e.to_string().into());
                return;
            }
            load_editor(&ui, &mut st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        let ctx = ctx.clone();
        ui.on_ssh_create(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            let r = s.create_ssh_key(
                &ui.get_ssh_title(),
                &ui.get_ssh_comment(),
                ui.get_ssh_add_at_open(),
            );
            let created = match r {
                Ok(c) => c,
                Err(e) => {
                    ui.set_ssh_error(e.to_string().into());
                    return;
                }
            };
            ui.set_ssh_open(false);
            let mut parts = vec!["已新建 SSH 密钥".to_string()];
            match copy_plain(&ctx, &created.public_openssh) {
                Ok(()) => parts.push("公钥已复制到剪贴板".into()),
                Err(e) => parts.push(format!("公钥没能复制：{e}")),
            }
            match &created.agent {
                Some(Ok(())) => parts.push("已加入 SSH 代理（ssh-add -l 可以看到）".into()),
                Some(Err(e)) => parts.push(e.to_string()),
                None => {}
            }
            if created.save == SaveOutcome::Saved {
                ui.set_status(parts.join("；").into());
            } else {
                report_save(&ui, &created.save);
            }
            reset_reveal(&mut st);
            refresh_lists(&ui, &mut st);
            refresh_detail(&ui, &st);
            refresh_banner(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let ctx = ctx.clone();
        ui.on_copy_text(move |text| {
            let ui = ui_w.unwrap();
            match copy_plain(&ctx, &text) {
                Ok(()) => ui.set_status("已复制到剪贴板".into()),
                Err(e) => ui.set_status(format!("复制失败：{e}").into()),
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        let ctx = ctx.clone();
        ui.on_copy_field(move |which, index| {
            let ui = ui_w.unwrap();
            let field = match which {
                0 => CopyField::Username,
                1 => CopyField::Password,
                2 => CopyField::Url,
                _ => CopyField::Custom(index.max(0) as usize),
            };
            let value = state
                .borrow()
                .session
                .as_ref()
                .and_then(|s| s.copy_value(field));
            if let Some((value, label)) = value {
                copy_secret(&ui, &ctx, &value, &label);
            }
        });
    }

    // ---- Password generator ----
    {
        let ui_w = ui.as_weak();
        let ctx = ctx.clone();
        ui.on_open_generator(move |for_editor| {
            let ui = ui_w.unwrap();
            let o = ctx.settings.borrow().generator.options();
            ui.set_gen_length(o.length as i32);
            ui.set_gen_lower(o.lowercase);
            ui.set_gen_upper(o.uppercase);
            ui.set_gen_digits(o.digits);
            ui.set_gen_symbols(o.symbols);
            ui.set_gen_exclude_ambiguous(o.exclude_ambiguous);
            ui.set_gen_for_editor(for_editor);
            regenerate(&ui);
            ui.set_gen_open(true);
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_gen_regenerate(move || regenerate(&ui_w.unwrap()));
    }
    {
        let ui_w = ui.as_weak();
        let ctx = ctx.clone();
        ui.on_gen_copy(move || {
            let ui = ui_w.unwrap();
            let p = Zeroizing::new(ui.get_gen_password().to_string());
            if !p.is_empty() {
                copy_secret(&ui, &ctx, &p, "生成的密码");
            }
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_gen_use(move || {
            let ui = ui_w.unwrap();
            if ui.get_editing() {
                ui.set_e_password(ui.get_gen_password());
                ui.set_status("已填入生成的密码，保存后生效".into());
            }
            close_generator(&ui);
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_gen_close(move || close_generator(&ui_w.unwrap()));
    }

    // ---- Settings ----
    {
        let ui_w = ui.as_weak();
        let ctx = ctx.clone();
        ui.on_open_settings(move || {
            let ui = ui_w.unwrap();
            load_settings_form(&ui, &ctx);
            ui.set_settings_open(true);
        });
    }
    {
        let ui_w = ui.as_weak();
        ui.on_s_cancel(move || ui_w.unwrap().set_settings_open(false));
    }
    {
        let ui_w = ui.as_weak();
        let ctx = ctx.clone();
        ui.on_s_save(move || {
            let ui = ui_w.unwrap();
            let new = settings_from_form(&ui);
            let r = match &ctx.settings_path {
                Some(p) => new.save(p),
                None => new.validate(),
            };
            if let Err(e) = r {
                ui.set_s_error(e.into());
                return;
            }
            *ctx.settings.borrow_mut() = new;
            ui.set_settings_open(false);
            ui.set_status("设置已保存".into());
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_agent_add(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            let Some(id) = s.selected() else { return };
            match s.add_to_agent(id) {
                Ok(()) => ui.set_status("已加入 SSH 代理".into()),
                Err(e) => ui.set_status(e.to_string().into()),
            }
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_agent_remove(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            let Some(id) = s.selected() else { return };
            match s.remove_from_agent(id) {
                Ok(()) => ui.set_status("已从 SSH 代理移出".into()),
                Err(e) => ui.set_status(e.to_string().into()),
            }
            refresh_detail(&ui, &st);
        });
    }
    {
        let ui_w = ui.as_weak();
        let state = state.clone();
        ui.on_set_add_at_open(move |on| {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            let Some(s) = st.session.as_mut() else { return };
            let Some(id) = s.selected() else { return };
            match s.set_add_at_open(id, on) {
                Ok(outcome) => report_save(&ui, &outcome),
                Err(e) => ui.set_status(e.to_string().into()),
            }
            refresh_detail(&ui, &st);
            refresh_banner(&ui, &st);
        });
    }
    {
        let state = state.clone();
        ui.on_e_primary_edited(move |key, value| {
            if let Some(e) = state
                .borrow_mut()
                .session
                .as_mut()
                .and_then(Session::editor_mut)
            {
                e.set_custom(&key, &value);
            }
        });
    }
    {
        let state = state.clone();
        ui.on_e_ssh_selected(move |i| {
            let mut st = state.borrow_mut();
            let id = st.ssh_choice_ids.get(i as usize).copied().flatten();
            if let Some(e) = st.session.as_mut().and_then(Session::editor_mut) {
                e.set_ssh_key_link(id);
            }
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
            load_editor(&ui, &mut st);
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
            // Drop a message about the draft ("已填入生成的密码…") that no longer applies.
            ui.set_status(SharedString::new());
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
                if let Err(e) = ed.set_expiry_text(&ui.get_e_expiry()) {
                    ui.set_e_error(e.into());
                    return;
                }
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
        let ctx = ctx.clone();
        ui.on_lock(move || {
            let ui = ui_w.unwrap();
            let mut st = state.borrow_mut();
            if st.session.as_ref().is_some_and(Session::unsaved) {
                ui.set_status("还有没保存的修改：请先重新加载或覆盖保存，再锁定".into());
                return;
            }
            lock_now(&ui, &mut st, &ctx);
            ui.set_lock_note(SharedString::new());
        });
    }
}

fn reset_reveal(st: &mut State) {
    st.reveal_password = false;
    st.revealed_fields.clear();
}

fn show_main(ui: &AppWindow, state: &Shared, ctx: &Ctx) {
    touch(ctx);
    ui.set_lock_note(SharedString::new());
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

/// Forget everything the main page showed (on lock). Slint keeps the last value of every
/// property, so each text that could hold entry data is reset, dialogs included.
fn clear_main(ui: &AppWindow) {
    let empty = SharedString::new;
    ui.set_db_name(empty());
    ui.set_groups(ModelRc::default());
    ui.set_entries(ModelRc::default());
    ui.set_current_group(-1);
    ui.set_current_entry(-1);
    ui.set_search_text(empty());
    ui.set_searching(false);
    clear_detail(ui);
    ui.set_advanced_open(false);
    // Editor (close_editor clears the password and field lists).
    ui.set_e_title(empty());
    ui.set_e_username(empty());
    ui.set_e_password(empty());
    ui.set_e_url(empty());
    ui.set_e_notes(empty());
    ui.set_e_tags(empty());
    ui.set_e_expiry(empty());
    ui.set_e_ssh_choices(ModelRc::default());
    ui.set_e_advanced_open(false);
    // Dialogs.
    ui.set_chooser_open(false);
    ui.set_ssh_open(false);
    ui.set_ssh_title(empty());
    ui.set_ssh_comment(empty());
    ui.set_ssh_error(empty());
    close_generator(ui);
    ui.set_settings_open(false);
    ui.set_confirm(0);
    ui.set_confirm_title(empty());
    ui.set_confirm_text(empty());
    ui.set_banner(0);
    ui.set_read_only_note(empty());
    ui.set_unsaved(false);
    ui.set_status(empty());
}

/// Empty the detail card.
fn clear_detail(ui: &AppWindow) {
    let empty = SharedString::new;
    ui.set_has_entry(false);
    ui.set_d_title(empty());
    ui.set_d_initial(empty());
    ui.set_d_path(empty());
    ui.set_d_username(empty());
    ui.set_d_password(empty());
    ui.set_d_password_revealed(false);
    ui.set_d_url(empty());
    ui.set_d_notes(empty());
    ui.set_d_tags(empty());
    ui.set_d_created(empty());
    ui.set_d_modified(empty());
    ui.set_d_expires(empty());
    ui.set_d_expiry_text(empty());
    ui.set_d_primary(ModelRc::default());
    ui.set_d_fields(ModelRc::default());
    ui.set_d_attachments(ModelRc::default());
    ui.set_d_history(ModelRc::default());
    ui.set_d_ssh_command(empty());
    ui.set_d_ssh_public(empty());
    ui.set_d_ssh_fingerprint(empty());
    ui.set_d_ssh_error(empty());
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
            warn: r.expiry.warn(),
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
        clear_detail(ui);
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
    ui.set_d_expires(format_expiry_date(d.expires).into());
    ui.set_d_in_bin(s.vault().in_recycle_bin(d.group));
    let kind = EntryKind::of(&d);
    ui.set_d_kind(kind_code(kind));
    ui.set_d_password_label(password_label(kind).into());
    let expiry = Expiry::of(d.expires, keyvault_core::keepass::db::Times::now());
    ui.set_d_expiry_warn(expiry.warn());
    ui.set_d_expiry_text(expiry.text().into());
    let mut primary = Vec::new();
    let mut rest = Vec::new();
    for (i, f) in d.custom_fields.iter().enumerate() {
        let revealed = !f.protected || st.revealed_fields.contains(&i);
        let ssh_link = f.key == FIELD_SSH_KEY && kind.is_primary_field(&f.key);
        let value: SharedString = if ssh_link {
            // A linked SSH key entry: show its title instead of the reference.
            s.resolve_link(&f.value)
                .unwrap_or_else(|| f.value.to_string())
                .into()
        } else if revealed || f.value.is_empty() {
            f.value.as_str().into()
        } else {
            MASK.into()
        };
        let item = FieldItem {
            index: i as i32,
            key: f.key.clone().into(),
            value,
            protected: f.protected,
            revealed,
            copyable: !ssh_link,
        };
        if kind.is_primary_field(&f.key) {
            primary.push(item);
        } else {
            rest.push(item);
        }
    }
    // In the template's order (主机, 端口, SSH 密钥), not sorted by name.
    if let EntryKind::Template(t) = kind {
        let pos = |k: &str| t.fields().iter().position(|(f, _)| *f == k);
        primary.sort_by_key(|f| pos(f.key.as_str()));
    }
    ui.set_d_primary(ModelRc::new(VecModel::from(primary)));
    ui.set_d_fields(ModelRc::new(VecModel::from(rest)));
    ui.set_d_ssh_command(ssh_command(kind, &d).into());
    if kind == EntryKind::SshKey {
        match s.vault().ssh_public_info(d.id) {
            Ok(info) => {
                ui.set_d_ssh_public(info.public_openssh.into());
                ui.set_d_ssh_fingerprint(info.fingerprint.into());
                ui.set_d_ssh_error(SharedString::new());
            }
            Err(e) => {
                ui.set_d_ssh_public(SharedString::new());
                ui.set_d_ssh_fingerprint(SharedString::new());
                ui.set_d_ssh_error(e.to_string().into());
            }
        }
        ui.set_d_ssh_in_agent(s.in_agent(d.id));
        ui.set_d_ssh_add_at_open(
            s.vault()
                .ssh_settings(d.id)
                .is_ok_and(|x| x.allow_use && x.add_at_open),
        );
    }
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
fn load_editor(ui: &AppWindow, st: &mut State) {
    let Some(s) = st.session.as_ref() else { return };
    let Some(ed) = s.editor() else {
        return;
    };
    let d = ed.draft();
    let is_ssh =
        matches!(ed.target(), EditTarget::Existing(id) if s.vault().ssh_settings(id).is_ok());
    let kind = if is_ssh {
        EntryKind::SshKey
    } else {
        ed.template().map_or(EntryKind::Plain, EntryKind::Template)
    };
    ui.set_e_kind(kind_code(kind));
    ui.set_e_password_label(password_label(kind).into());
    ui.set_e_expiry(ed.expiry_text().into());
    // SSH key drop-down for server entries: "不使用" first, then every SSH key entry.
    let link = ed.ssh_key_link();
    let mut ids = vec![None];
    let mut names: Vec<SharedString> = vec!["不使用 SSH 密钥".into()];
    for (id, title) in s.ssh_key_choices() {
        ids.push(Some(id));
        names.push(if title.is_empty() {
            "（无标题）".into()
        } else {
            title.into()
        });
    }
    let current = link
        .and_then(|l| ids.iter().position(|i| *i == Some(l)))
        .unwrap_or(0);
    ui.set_e_ssh_choices(ModelRc::new(VecModel::from(names)));
    ui.set_e_ssh_choice(current as i32);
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
    st.ssh_choice_ids = ids;
}

fn refresh_edit_fields(ui: &AppWindow, st: &State) {
    let Some(ed) = st.session.as_ref().and_then(Session::editor) else {
        return;
    };
    // Template fields are edited in the main form, the others under "advanced". The server's
    // SSH key link has its own drop-down.
    let items: Vec<EditField> = ed
        .draft()
        .custom_fields
        .iter()
        .enumerate()
        .filter(|(_, f)| !ed.is_primary_field(&f.key))
        .map(|(i, f)| EditField {
            index: i as i32,
            key: f.key.clone().into(),
            value: f.value.as_str().into(),
            protected: f.protected,
        })
        .collect();
    ui.set_e_fields(ModelRc::new(VecModel::from(items)));
    let primary: Vec<EditField> = ed
        .template()
        .map(|t| t.fields())
        .unwrap_or_default()
        .iter()
        .filter(|(k, _)| *k != FIELD_SSH_KEY)
        .map(|(k, _)| EditField {
            index: -1,
            key: (*k).into(),
            value: ed.custom(k).into(),
            protected: false,
        })
        .collect();
    ui.set_e_primary(ModelRc::new(VecModel::from(primary)));
}

fn close_editor(ui: &AppWindow) {
    ui.set_editing(false);
    ui.set_e_password(SharedString::new());
    ui.set_e_fields(ModelRc::default());
    ui.set_e_primary(ModelRc::default());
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

/// Status line after unlocking: what the SSH agent did and which entries expire soon.
fn unlock_status(st: &State, report: &AgentReport) -> String {
    let mut parts = Vec::new();
    if !report.is_empty() {
        parts.push(report.summary("加入"));
    }
    if let Some(s) = st.session.as_ref() {
        let expiring = s.expiring_entries();
        if let Some((_, title, x)) = expiring.first() {
            let name = if title.is_empty() {
                "（无标题）"
            } else {
                title
            };
            parts.push(if expiring.len() == 1 {
                format!("「{name}」{}", x.text())
            } else {
                format!(
                    "{} 个条目快过期或已过期（如「{name}」{}）",
                    expiring.len(),
                    x.text()
                )
            });
        }
    }
    parts.join("；")
}

/// `d-kind` / `e-kind` in app.slint.
fn kind_code(k: EntryKind) -> i32 {
    match k {
        EntryKind::Plain => 0,
        EntryKind::Template(Template::Website) => 1,
        EntryKind::Template(Template::GitToken) => 2,
        EntryKind::Template(Template::Server) => 3,
        EntryKind::SshKey => 4,
    }
}

fn password_label(k: EntryKind) -> &'static str {
    match k {
        EntryKind::Template(Template::GitToken) => "令牌",
        EntryKind::SshKey => "私钥口令",
        _ => "密码",
    }
}

/// `ssh -p 2222 user@host` for server entries with a host (port 22 is left out).
fn ssh_command(k: EntryKind, d: &keyvault_core::EntryDetail) -> String {
    if k != EntryKind::Template(Template::Server) {
        return String::new();
    }
    let field = |key: &str| {
        d.custom_fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.trim().to_string())
            .unwrap_or_default()
    };
    let host = field(FIELD_HOST);
    if host.is_empty() {
        return String::new();
    }
    let port = field(FIELD_PORT);
    let port = if port.is_empty() || port == "22" {
        String::new()
    } else {
        format!("-p {port} ")
    };
    let user = d.username.trim();
    if user.is_empty() {
        format!("ssh {port}{host}")
    } else {
        format!("ssh {port}{user}@{host}")
    }
}

/// `USERNAME@computername`, a default comment for a new key.
fn default_key_comment() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    match (user.is_empty(), host.is_empty()) {
        (false, false) => format!("{user}@{}", host.to_lowercase()),
        (false, true) => user,
        _ => "keyvault".into(),
    }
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
