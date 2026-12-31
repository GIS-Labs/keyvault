//! Drive the real window through the main screens with a throwaway sample database and save
//! a PNG of each: `cargo run -p keyvault-app --example screenshots -- <out-dir> [--no-tint]`.
//! On Windows it also captures the whole window with its title bar (`after-*`, or `before-*`
//! with `--no-tint`, which leaves the system default title bar).
//! All data is fake and lives in a temp directory that is deleted afterwards.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use keyvault_app::session::Session;
use keyvault_app::{snapshot, App, AppWindow};
use keyvault_core::agent::{AgentError, Constraints, Identity, KeyAgent};
use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::{make_key, CustomField, EntryDraft, Vault};
use slint::{ComponentHandle, LogicalSize, Timer, TimerMode};
use zeroize::Zeroizing;

const PW: &str = "sample-only";

/// The same wiping allocator as the `keyvault` binary, so the screenshots exercise it too.
#[global_allocator]
static ALLOC: keyvault_app::zalloc::ZeroizingAlloc = keyvault_app::zalloc::ZeroizingAlloc;

fn entry(title: &str, user: &str, url: &str, notes: &str, fields: Vec<CustomField>) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        username: user.into(),
        password: Zeroizing::new("Sample-Passw0rd!".into()),
        url: url.into(),
        notes: notes.into(),
        tags: vec![],
        custom_fields: fields,
        ..EntryDraft::default()
    }
}

fn sample_db(path: &Path) {
    let mut cfg = DatabaseConfig::default();
    cfg.kdf_config = KdfConfig::Aes { rounds: 1000 };
    let mut db = Database::with_config(cfg);
    db.root_mut().edit(|g| g.name = "示例库".into());
    let mut v = Vault::create(path, db, make_key(Some(PW), None).unwrap()).unwrap();
    let root = v.group_tree().id;
    let work = v.add_group(root, "工作").unwrap();
    let servers = v.add_group(work, "服务器").unwrap();
    let personal = v.add_group(root, "个人").unwrap();
    let mut gh = entry(
        "GitHub 令牌",
        "gis-bot",
        "https://github.com",
        "CI 用的机器人账号。\n示例数据，非真实令牌。",
        vec![
            CustomField::new("平台", "GitHub", false),
            CustomField::new("令牌", "ghp_example_not_real", true),
            CustomField::new("权限范围", "repo, workflow", false),
            CustomField::new("过期日期", "2027-03-31", false),
        ],
    );
    gh.tags = vec!["git".into(), "ci".into()];
    let id = v.add_entry(work, &gh).unwrap();
    v.add_attachment(id, "说明.txt", "示例附件".as_bytes().to_vec(), false)
        .unwrap();
    gh.notes = "CI 用的机器人账号。\n示例数据，非真实令牌。已轮换。".into();
    v.update_entry(id, &gh).unwrap();
    v.add_entry(
        work,
        &entry(
            "GitLab 令牌",
            "gis-ci",
            "https://gitlab.example.invalid",
            "只读 API。",
            vec![],
        ),
    )
    .unwrap();
    v.add_entry(
        work,
        &entry(
            "企业邮箱",
            "zhou@example.invalid",
            "https://mail.example.invalid",
            "",
            vec![],
        ),
    )
    .unwrap();
    v.add_entry(
        servers,
        &entry(
            "生产服务器",
            "deploy",
            "ssh://deploy@example.invalid",
            "",
            vec![],
        ),
    )
    .unwrap();
    v.add_entry(
        personal,
        &entry(
            "家里 NAS",
            "admin",
            "http://nas.local",
            "周末备份。",
            vec![],
        ),
    )
    .unwrap();
    v.save().unwrap();
}

/// Another program saves the file (for the external-change banner).
fn external_edit(path: &Path) {
    let mut v = Vault::open(path, Some(PW), None).unwrap();
    let root = v.group_tree().id;
    v.add_group(root, "KeePassXC 新建的分组").unwrap();
    v.save().unwrap();
}

/// Stands in for the SSH agent so the screenshots never touch the user's real agent.
struct ScreenshotAgent;

impl KeyAgent for ScreenshotAgent {
    fn add(
        &self,
        _: &keyvault_core::ssh_key::PrivateKey,
        _: &str,
        _: Constraints,
    ) -> Result<(), AgentError> {
        Ok(())
    }
    fn remove(&self, _: &keyvault_core::ssh_key::PublicKey) -> Result<(), AgentError> {
        Ok(())
    }
    fn list(&self) -> Result<Vec<Identity>, AgentError> {
        Ok(vec![])
    }
}

/// The local date `days` from today, as typed in the expiry field.
fn date_in(days: i64) -> String {
    (chrono::Local::now() + chrono::Duration::days(days))
        .format("%Y-%m-%d")
        .to_string()
}

type Step = Box<dyn Fn(&App, &AppWindow, &Path)>;

/// PNG of the whole window, title bar included (Windows only; the Slint snapshot only covers
/// the client area). Uses PrintWindow, which renders only this window, even when other
/// windows cover it, so nothing else on the screen ends up in the picture.
#[cfg(windows)]
fn capture_frame(ui: &AppWindow, path: &Path) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::Storage::Xps::PrintWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowRect, PW_RENDERFULLCONTENT};

    let handle = ui.window().window_handle();
    let h = handle.window_handle().unwrap();
    let RawWindowHandle::Win32(w) = h.as_raw() else {
        return;
    };
    let hwnd = w.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    let zero = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let (mut outer, mut visible) = (zero, zero);
    // SAFETY: plain Win32 calls on our own window; buffers are sized from the queried rects.
    unsafe {
        GetWindowRect(hwnd, &mut outer);
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS as u32,
            (&mut visible as *mut RECT).cast(),
            std::mem::size_of::<RECT>() as u32,
        );
        let (ow, oh) = (outer.right - outer.left, outer.bottom - outer.top);
        let screen = GetDC(std::ptr::null_mut());
        let mem = CreateCompatibleDC(screen);
        let bmp = CreateCompatibleBitmap(screen, ow, oh);
        let old = SelectObject(mem, bmp);
        PrintWindow(hwnd, mem, PW_RENDERFULLCONTENT);
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = ow;
        info.bmiHeader.biHeight = -oh; // top-down rows
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut px = vec![0u8; (ow * oh * 4) as usize];
        GetDIBits(
            mem,
            bmp,
            0,
            oh as u32,
            px.as_mut_ptr().cast(),
            &mut info,
            DIB_RGB_COLORS,
        );
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(std::ptr::null_mut(), screen);

        // Crop the invisible resize borders: keep the visible frame only.
        let (dx, dy) = (visible.left - outer.left, visible.top - outer.top);
        let (vw, vh) = (visible.right - visible.left, visible.bottom - visible.top);
        let mut out = Vec::with_capacity((vw * vh * 4) as usize);
        for y in dy..dy + vh {
            let row = &px[((y * ow + dx) * 4) as usize..((y * ow + dx + vw) * 4) as usize];
            for p in row.chunks(4) {
                out.extend([p[2], p[1], p[0], 0xff]); // BGRA to RGBA
            }
        }
        let file = std::fs::File::create(path).unwrap();
        let mut enc = png::Encoder::new(std::io::BufWriter::new(file), vw as u32, vh as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&out).unwrap();
    }
    println!("{}", path.display());
}

#[cfg(not(windows))]
fn capture_frame(_: &AppWindow, _: &Path) {}

/// Post a mouse click to the window (an empty spot of the sidebar), as the user would do it:
/// it reaches the window through the normal message queue, like real input.
#[cfg(windows)]
fn post_click(ui: &AppWindow) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_LBUTTONDOWN, WM_LBUTTONUP};
    let handle = ui.window().window_handle();
    let h = handle.window_handle().unwrap();
    let RawWindowHandle::Win32(w) = h.as_raw() else {
        return;
    };
    let hwnd = w.hwnd.get() as windows_sys::Win32::Foundation::HWND;
    let pos = (600isize << 16) | 120; // x = 120, y = 600 (client pixels)
                                      // SAFETY: posting plain mouse messages to our own window.
    unsafe {
        PostMessageW(hwnd, WM_LBUTTONDOWN, 1, pos);
        PostMessageW(hwnd, WM_LBUTTONUP, 0, pos);
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let out = PathBuf::from(args.next().unwrap_or_else(|| "screenshots".into()));
    // `--no-tint`: only the two title bar captures, with the system's default title bar.
    let tint = args.next().as_deref() != Some("--no-tint");
    let prefix = if tint { "after" } else { "before" };
    std::fs::create_dir_all(&out).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("示例库.kdbx");
    sample_db(&db);
    let new_db = dir.path().join("新建的库.kdbx");

    // Settings in the temp directory: the user's own settings file is never read or written.
    let app = Rc::new(App::with_settings_path(Some(dir.path().join("settings.toml"))).unwrap());
    app.set_title_bar_tint(tint);
    let ui = app.window().clone_strong();
    ui.window().set_size(LogicalSize::new(1180.0, 760.0));
    app.set_database_path(&db);
    ui.set_unlock_password("sample-only".into());

    let shot = |name: &'static str| -> Step {
        Box::new(move |_, ui, out| {
            let p = out.join(name);
            snapshot(ui, &p).unwrap();
            println!("{}", p.display());
        })
    };
    let frame = move |name: &'static str| -> Step {
        Box::new(move |_, ui, out| capture_frame(ui, &out.join(format!("{prefix}-{name}"))))
    };
    let open_sample = || -> Step {
        Box::new(|app, ui, _| {
            app.unlock_now(PW, None).unwrap();
            ui.invoke_select_group(1); // 工作
            ui.invoke_select_entry(0); // GitHub 令牌
        })
    };
    let wait = || -> Step { Box::new(|_, _, _| {}) };

    let steps: Vec<Step> = if !tint {
        vec![
            wait(),
            frame("titlebar-unlock.png"),
            open_sample(),
            frame("titlebar-main.png"),
        ]
    } else {
        let db2 = db.clone();
        let db3 = db.clone();
        let db4 = db.clone();
        vec![
            wait(),
            frame("titlebar-unlock.png"),
            shot("01-unlock.png"),
            Box::new(|_, ui, _| ui.invoke_new_database()),
            Box::new(move |_, ui, _| {
                ui.set_c_path(new_db.display().to_string().into());
                ui.set_c_password("sample-only".into());
                ui.set_c_confirm("sample-only".into());
                ui.set_c_with_keyfile(true);
            }),
            shot("02-new-database.png"),
            Box::new(|_, ui, _| ui.invoke_c_create()),
            wait(),
            wait(),
            shot("03-new-database-created.png"),
            Box::new(move |_, ui, _| {
                ui.invoke_lock();
                ui.set_db_path(db3.display().to_string().into());
                ui.set_keyfile_path("".into());
            }),
            open_sample(),
            frame("titlebar-main.png"),
            shot("04-main.png"),
            Box::new(|_, ui, _| {
                ui.set_advanced_open(true);
                ui.invoke_toggle_password();
            }),
            shot("05-advanced.png"),
            Box::new(|_, ui, _| {
                ui.invoke_edit_entry();
                ui.set_e_advanced_open(true);
            }),
            shot("06-edit.png"),
            Box::new(|_, ui, _| {
                ui.invoke_cancel_edit();
                ui.set_search_text("example".into());
                ui.invoke_search_edited("example".into());
            }),
            shot("07-search.png"),
            Box::new(move |_, ui, _| {
                ui.set_search_text("".into());
                ui.invoke_search_edited("".into());
                ui.invoke_select_group(1);
                ui.invoke_select_entry(0);
                external_edit(&db2);
            }),
            wait(), // the disk poll runs every 2 s
            wait(),
            shot("08-external-change.png"),
            Box::new(|_, ui, _| {
                ui.invoke_reload();
                ui.invoke_select_entry(1);
                ui.invoke_delete_entry();
            }),
            shot("09-delete-confirm.png"),
            Box::new(|_, ui, _| {
                ui.invoke_confirm_ok();
                ui.invoke_select_group(5); // 回收站 (after 个人 and the new group)
            }),
            shot("10-recycle-bin.png"),
            // ---- Templates and SSH keys (a fake agent; the real one is left alone) ----
            Box::new(move |app, ui, _| {
                ui.invoke_lock();
                let v = Vault::open(&db4, Some(PW), None).unwrap();
                app.open_session(Session::with_agent(v, Box::new(ScreenshotAgent)));
                ui.invoke_select_group(1); // 工作
                ui.set_chooser_open(true);
            }),
            shot("11-new-chooser.png"),
            Box::new(|_, ui, _| {
                ui.set_chooser_open(false);
                ui.invoke_new_from(4);
                ui.set_ssh_title("GitHub SSH".into());
                ui.set_ssh_comment("zhou@example".into());
            }),
            shot("12-new-ssh-key.png"),
            Box::new(|_, ui, _| ui.invoke_ssh_create()),
            shot("13-ssh-key.png"),
            Box::new(|app, ui, _| {
                ui.invoke_new_from(2);
                ui.set_e_title("Gitee 令牌".into());
                ui.set_e_username("gis-bot".into());
                ui.set_e_password("gitee_example_not_real".into());
                ui.invoke_e_primary_edited("平台".into(), "Gitee".into());
                ui.invoke_e_primary_edited("权限范围".into(), "projects, pull_requests".into());
                ui.set_e_expiry(date_in(12).into());
                app.refresh_editor();
            }),
            shot("14-git-token-edit.png"),
            Box::new(|_, ui, _| ui.invoke_save_edit()),
            shot("15-git-token.png"),
            Box::new(|app, ui, _| {
                ui.invoke_new_from(3);
                ui.set_e_title("生产服务器（新）".into());
                ui.invoke_e_primary_edited("主机".into(), "10.0.0.5".into());
                ui.invoke_e_primary_edited("端口".into(), "2222".into());
                ui.set_e_ssh_choice(1);
                ui.invoke_e_ssh_selected(1);
                app.refresh_editor();
            }),
            shot("16-server-edit.png"),
            Box::new(|_, ui, _| ui.invoke_save_edit()),
            shot("17-server.png"),
            // ---- Security basics: generator, settings, auto-lock ----
            Box::new(|_, ui, _| {
                ui.invoke_new_from(1);
                ui.set_e_title("示例网站".into());
                ui.invoke_open_generator(true);
            }),
            shot("18-generator.png"),
            Box::new(|_, ui, _| {
                ui.set_gen_symbols(false);
                ui.set_gen_exclude_ambiguous(true);
                ui.set_gen_length(16);
                ui.invoke_gen_regenerate();
            }),
            shot("19-generator-options.png"),
            Box::new(|_, ui, _| {
                ui.invoke_gen_use();
                ui.invoke_cancel_edit();
                ui.invoke_select_group(1);
                ui.invoke_select_entry(0);
            }),
            shot("20-copy-buttons.png"),
            Box::new(|_, ui, _| ui.invoke_open_settings()),
            shot("21-settings.png"),
            Box::new(|_, ui, _| {
                ui.invoke_s_cancel();
                #[cfg(windows)]
                post_click(ui);
            }),
            #[cfg(windows)]
            Box::new(|app, ui, _| {
                // The click (one step, ~1 s, ago) reset the idle time: 292 s from now the
                // window is not idle for the 5 minute default yet. Without the click it would
                // be, as the session was opened about a dozen steps (> 8 s) earlier.
                app.check_idle_at(Instant::now() + Duration::from_secs(292));
                assert_eq!(
                    ui.get_page(),
                    1,
                    "input in the window did not reset the idle time"
                );
                println!("auto-lock: input in the window restarts the countdown");
            }),
            Box::new(|app, ui, _| {
                // Open the editor and the generator, then let the auto-lock fire as if the
                // window had been idle for six minutes.
                ui.invoke_edit_entry();
                ui.invoke_open_generator(true);
                app.check_idle_at(Instant::now() + Duration::from_secs(6 * 60));
                // Nothing the main page showed may be left in the window.
                assert_eq!(ui.get_page(), 0);
                for (name, v) in [
                    ("d-title", ui.get_d_title()),
                    ("d-username", ui.get_d_username()),
                    ("d-password", ui.get_d_password()),
                    ("d-url", ui.get_d_url()),
                    ("d-notes", ui.get_d_notes()),
                    ("e-title", ui.get_e_title()),
                    ("e-password", ui.get_e_password()),
                    ("e-notes", ui.get_e_notes()),
                    ("gen-password", ui.get_gen_password()),
                    ("search-text", ui.get_search_text()),
                    ("db-name", ui.get_db_name()),
                ] {
                    assert!(v.is_empty(), "{name} still holds text after the auto-lock");
                }
                use slint::Model;
                assert_eq!(ui.get_entries().row_count(), 0);
                assert_eq!(ui.get_groups().row_count(), 0);
                assert_eq!(ui.get_d_fields().row_count(), 0);
                assert_eq!(ui.get_d_primary().row_count(), 0);
                assert!(!ui.get_gen_open() && !ui.get_editing());
                println!("auto-lock: window cleared");
            }),
            shot("22-auto-locked.png"),
        ]
    };

    let i = Rc::new(Cell::new(0usize));
    let timer = Timer::default();
    {
        let app = app.clone();
        let ui = ui.clone_strong();
        timer.start(
            TimerMode::Repeated,
            Duration::from_millis(1200),
            move || {
                let n = i.get();
                if n >= steps.len() {
                    let _ = slint::quit_event_loop();
                    return;
                }
                steps[n](&app, &ui, &out);
                i.set(n + 1);
            },
        );
    }
    app.run().unwrap();
}
