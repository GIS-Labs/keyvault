//! keyvault desktop UI. [`session`] holds the UI-independent state and logic (unit-tested);
//! [`ui`] binds it to the Slint window defined in `ui/app.slint`. [`clipboard`], [`idle`] and
//! [`settings`] hold the security basics (clipboard clearing, auto-lock, generator defaults);
//! [`zalloc`] is the wiping global allocator the `keyvault` binary installs.

slint::include_modules!();

pub mod clipboard;
pub mod idle;
pub mod session;
pub mod settings;
pub mod ui;
pub mod zalloc;

pub use ui::{snapshot, App};
