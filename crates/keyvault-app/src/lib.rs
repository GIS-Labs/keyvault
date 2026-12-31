//! keyvault desktop UI. [`session`] holds the UI-independent state and logic (unit-tested);
//! [`ui`] binds it to the Slint window defined in `ui/app.slint`.

slint::include_modules!();

pub mod session;
pub mod ui;

pub use ui::{snapshot, App};
