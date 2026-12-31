//! keyvault: a KeePass-compatible password manager. Usage: `keyvault [database.kdbx]`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Every heap block is wiped before it is freed (see `keyvault_app::zalloc` for what this
/// covers and what it cannot).
#[global_allocator]
static ALLOC: keyvault_app::zalloc::ZeroizingAlloc = keyvault_app::zalloc::ZeroizingAlloc;

fn main() -> Result<(), slint::PlatformError> {
    let app = keyvault_app::App::new()?;
    if let Some(path) = std::env::args_os().nth(1) {
        app.set_database_path(std::path::Path::new(&path));
    }
    app.run()
}
