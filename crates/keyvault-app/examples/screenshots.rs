//! Drive the real window through the main screens with a throwaway sample database and save
//! a PNG of each: `cargo run -p keyvault-app --example screenshots -- <out-dir>`.
//! All data is fake and lives in a temp directory that is deleted afterwards.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use keyvault_app::{snapshot, App, AppWindow};
use keyvault_core::keepass::config::{DatabaseConfig, KdfConfig};
use keyvault_core::keepass::Database;
use keyvault_core::{make_key, CustomField, EntryDraft, Vault};
use slint::{ComponentHandle, LogicalSize, Timer, TimerMode};
use zeroize::Zeroizing;

const PW: &str = "sample-only";

fn entry(title: &str, user: &str, url: &str, notes: &str, fields: Vec<CustomField>) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        username: user.into(),
        password: Zeroizing::new("Sample-Passw0rd!".into()),
        url: url.into(),
        notes: notes.into(),
        tags: vec![],
        custom_fields: fields,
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

type Step = Box<dyn Fn(&App, &AppWindow, &Path)>;

fn main() {
    let out = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "screenshots".into()),
    );
    std::fs::create_dir_all(&out).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("示例库.kdbx");
    sample_db(&db);

    let app = Rc::new(App::new().unwrap());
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
    let db2 = db.clone();
    let steps: Vec<Step> = vec![
        shot("1-unlock.png"),
        Box::new(|app, ui, _| {
            app.unlock_now(PW, None).unwrap();
            ui.invoke_select_group(1); // 工作
            ui.invoke_select_entry(0); // GitHub 令牌
        }),
        shot("2-main.png"),
        Box::new(|_, ui, _| {
            ui.set_advanced_open(true);
            ui.invoke_toggle_password();
        }),
        shot("3-advanced.png"),
        Box::new(|_, ui, _| {
            ui.invoke_edit_entry();
            ui.set_e_advanced_open(true);
        }),
        shot("4-edit.png"),
        Box::new(|_, ui, _| {
            ui.invoke_cancel_edit();
            ui.set_search_text("example".into());
            ui.invoke_search_edited("example".into());
        }),
        shot("5-search.png"),
        Box::new(move |_, ui, _| {
            ui.set_search_text("".into());
            ui.invoke_search_edited("".into());
            ui.invoke_select_group(1);
            ui.invoke_select_entry(0);
            external_edit(&db2);
        }),
        Box::new(|_, _, _| {}), // wait for the 2 s disk poll
        Box::new(|_, _, _| {}),
        shot("6-external-change.png"),
        Box::new(|_, ui, _| {
            ui.invoke_reload();
            ui.invoke_select_entry(1);
            ui.invoke_delete_entry();
        }),
        shot("7-delete-confirm.png"),
        Box::new(|_, ui, _| {
            ui.invoke_confirm_ok();
            ui.invoke_select_group(5); // 回收站 (after 个人 and the new group)
        }),
        shot("8-recycle-bin.png"),
    ];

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
