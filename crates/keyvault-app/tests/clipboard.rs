//! The real Windows clipboard: a secret copy carries the formats that keep it out of the
//! clipboard history (Win+V), the cloud clipboard and clipboard monitors, and is cleared again;
//! a plain copy carries none of them.
//!
//! It uses the user's clipboard, so it only runs with `KEYVAULT_CLIPBOARD_TEST=1` (skipped
//! otherwise). Text that was on the clipboard before is put back at the end.

#[cfg(windows)]
#[test]
fn secret_copies_are_kept_out_of_history_and_cleared() {
    use keyvault_app::clipboard::{
        ClearOutcome, ClipboardBackend, SecretClipboard, SystemClipboard,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    };

    if std::env::var_os("KEYVAULT_CLIPBOARD_TEST").is_none() {
        eprintln!("skipped: set KEYVAULT_CLIPBOARD_TEST=1 to use the real clipboard");
        return;
    }

    /// Which of the exclusion formats the clipboard currently has.
    fn exclusions() -> Vec<&'static str> {
        const NAMES: [&str; 3] = [
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
            "ExcludeClipboardContentFromMonitorProcessing",
        ];
        // SAFETY: plain Win32 clipboard calls; the clipboard is opened and closed here.
        unsafe {
            assert_ne!(OpenClipboard(std::ptr::null_mut()), 0, "OpenClipboard");
            let found = NAMES
                .into_iter()
                .filter(|n| {
                    let wide: Vec<u16> = n.encode_utf16().chain([0]).collect();
                    let f = RegisterClipboardFormatW(wide.as_ptr());
                    IsClipboardFormatAvailable(f) != 0
                })
                .collect();
            CloseClipboard();
            found
        }
    }

    let mut sys = SystemClipboard;
    let before = sys.get_text().ok().flatten();
    let mut c = SecretClipboard::new(SystemClipboard);

    c.copy_secret("keyvault-clipboard-test-secret").unwrap();
    assert_eq!(exclusions().len(), 3, "all three exclusion formats are set");
    assert_eq!(
        sys.get_text().unwrap().as_deref().map(String::as_str),
        Some("keyvault-clipboard-test-secret")
    );
    assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Cleared);
    assert_eq!(
        sys.get_text().unwrap(),
        None,
        "the clipboard is empty again"
    );

    c.copy_plain("keyvault-clipboard-test-public").unwrap();
    assert!(exclusions().is_empty(), "a plain copy is a normal copy");

    c.copy_secret("keyvault-clipboard-test-secret").unwrap();
    sys.set_text("copied by the user", false).unwrap();
    assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Replaced);
    assert_eq!(
        sys.get_text().unwrap().as_deref().map(String::as_str),
        Some("copied by the user")
    );

    match before {
        Some(t) => sys.set_text(&t, false).unwrap(),
        None => sys.clear().unwrap(),
    }
}
