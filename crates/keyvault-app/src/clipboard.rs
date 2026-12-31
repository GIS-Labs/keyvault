//! Copying to the system clipboard.
//!
//! Values copied from an entry (password, username, URL, custom fields, generated passwords)
//! are "secret" copies: on Windows they carry the formats that keep them out of the clipboard
//! history (Win+V), the cloud clipboard and clipboard monitors
//! (`CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`,
//! `ExcludeClipboardContentFromMonitorProcessing`), and they are cleared again after a delay —
//! but only if the clipboard still holds what keyvault put there, so text the user copied
//! elsewhere in the meantime is left alone. Public keys and commands are plain copies.

use std::time::Duration;

use zeroize::Zeroizing;

/// Access to the clipboard (the real one, or a fake in tests).
pub trait ClipboardBackend {
    /// Put `text` on the clipboard; `secret` keeps it out of history, cloud and monitors.
    fn set_text(&mut self, text: &str, secret: bool) -> Result<(), String>;
    /// The current text, `Ok(None)` when the clipboard holds no text.
    fn get_text(&mut self) -> Result<Option<Zeroizing<String>>, String>;
    fn clear(&mut self) -> Result<(), String>;
}

/// The system clipboard through `arboard`.
#[derive(Debug, Default)]
pub struct SystemClipboard;

/// Another program may hold the clipboard for a moment: retry briefly.
fn retry<T>(mut f: impl FnMut() -> Result<T, arboard::Error>) -> Result<T, String> {
    let mut last = String::new();
    for _ in 0..10 {
        match f() {
            Ok(v) => return Ok(v),
            Err(arboard::Error::ClipboardOccupied) => {
                last = "剪贴板正被其他程序占用，请稍后再试".into();
            }
            Err(e) => return Err(e.to_string()),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(last)
}

impl ClipboardBackend for SystemClipboard {
    fn set_text(&mut self, text: &str, secret: bool) -> Result<(), String> {
        retry(|| {
            let mut c = arboard::Clipboard::new()?;
            let set = c.set();
            #[cfg(windows)]
            let set = if secret {
                use arboard::SetExtWindows;
                set.exclude_from_history()
                    .exclude_from_cloud()
                    .exclude_from_monitoring()
            } else {
                set
            };
            #[cfg(not(windows))]
            let _ = secret;
            set.text(text)
        })
    }

    fn get_text(&mut self) -> Result<Option<Zeroizing<String>>, String> {
        retry(|| match arboard::Clipboard::new()?.get_text() {
            Ok(t) => Ok(Some(Zeroizing::new(t))),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(e) => Err(e),
        })
    }

    fn clear(&mut self) -> Result<(), String> {
        retry(|| arboard::Clipboard::new()?.clear())
    }
}

/// What happened when a pending secret copy was due to be cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearOutcome {
    /// Nothing of ours was pending.
    Nothing,
    /// The clipboard still held our value and was cleared.
    Cleared,
    /// The user copied something else since; it was left alone.
    Replaced,
}

/// The clipboard plus the secret keyvault last put on it (to clear it later).
pub struct SecretClipboard<B: ClipboardBackend> {
    backend: B,
    pending: Option<Zeroizing<String>>,
}

impl<B: ClipboardBackend> SecretClipboard<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            pending: None,
        }
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Whether a secret copy is waiting to be cleared.
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Copy a value from an entry: kept out of history / cloud, cleared later by
    /// [`clear_if_ours`](Self::clear_if_ours).
    pub fn copy_secret(&mut self, text: &str) -> Result<(), String> {
        self.backend.set_text(text, true)?;
        self.pending = Some(Zeroizing::new(text.to_string()));
        Ok(())
    }

    /// Copy non-secret text (a public key, a command). It replaces any pending secret on the
    /// clipboard, so nothing is left to clear.
    pub fn copy_plain(&mut self, text: &str) -> Result<(), String> {
        self.backend.set_text(text, false)?;
        self.pending = None;
        Ok(())
    }

    /// Clear the clipboard if it still holds the secret we copied (timer, lock, quit).
    pub fn clear_if_ours(&mut self) -> Result<ClearOutcome, String> {
        let Some(ours) = self.pending.take() else {
            return Ok(ClearOutcome::Nothing);
        };
        let current = match self.backend.get_text() {
            Ok(t) => t,
            Err(e) => {
                // Could not look: keep it pending so the next attempt (lock, quit) retries.
                self.pending = Some(ours);
                return Err(e);
            }
        };
        if current.as_deref().map(String::as_str) != Some(ours.as_str()) {
            return Ok(ClearOutcome::Replaced);
        }
        if let Err(e) = self.backend.clear() {
            self.pending = Some(ours);
            return Err(e);
        }
        Ok(ClearOutcome::Cleared)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An in-memory clipboard that records whether the last text was a secret copy.
    #[derive(Debug, Default)]
    pub struct FakeClipboard {
        pub text: Option<String>,
        pub secret: bool,
        pub busy: bool,
    }

    impl ClipboardBackend for FakeClipboard {
        fn set_text(&mut self, text: &str, secret: bool) -> Result<(), String> {
            if self.busy {
                return Err("busy".into());
            }
            self.text = Some(text.into());
            self.secret = secret;
            Ok(())
        }
        fn get_text(&mut self) -> Result<Option<Zeroizing<String>>, String> {
            if self.busy {
                return Err("busy".into());
            }
            Ok(self.text.clone().map(Zeroizing::new))
        }
        fn clear(&mut self) -> Result<(), String> {
            self.text = None;
            self.secret = false;
            Ok(())
        }
    }

    #[test]
    fn secret_copy_is_marked_and_cleared() {
        let mut c = SecretClipboard::new(FakeClipboard::default());
        c.copy_secret("p@ss").unwrap();
        assert!(c.backend_mut().secret);
        assert!(c.has_pending());
        assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Cleared);
        assert_eq!(c.backend_mut().text, None);
        assert!(!c.has_pending());
        assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Nothing);
    }

    #[test]
    fn text_copied_elsewhere_is_left_alone() {
        let mut c = SecretClipboard::new(FakeClipboard::default());
        c.copy_secret("p@ss").unwrap();
        c.backend_mut().text = Some("用户自己复制的".into());
        assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Replaced);
        assert_eq!(c.backend_mut().text.as_deref(), Some("用户自己复制的"));
    }

    #[test]
    fn plain_copy_is_not_secret_and_replaces_the_pending_secret() {
        let mut c = SecretClipboard::new(FakeClipboard::default());
        c.copy_secret("p@ss").unwrap();
        c.copy_plain("ssh-ed25519 AAAA").unwrap();
        assert!(!c.backend_mut().secret);
        assert!(!c.has_pending());
        assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Nothing);
        assert_eq!(c.backend_mut().text.as_deref(), Some("ssh-ed25519 AAAA"));
    }

    #[test]
    fn a_busy_clipboard_keeps_the_secret_pending_for_a_retry() {
        let mut c = SecretClipboard::new(FakeClipboard::default());
        c.copy_secret("p@ss").unwrap();
        c.backend_mut().busy = true;
        assert!(c.clear_if_ours().is_err());
        assert!(c.has_pending());
        c.backend_mut().busy = false;
        assert_eq!(c.clear_if_ours().unwrap(), ClearOutcome::Cleared);
    }
}
