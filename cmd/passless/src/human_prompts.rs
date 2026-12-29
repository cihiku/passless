//! The questions the human authenticator asks the user, behind one seam.
//!
//! Production uses [`DesktopPrompts`] (desktop notifications). Tests install a scripted
//! implementation, so in-process tests never open a notification and never depend on
//! environment variables.

use crate::notification::{
    NotificationResult, interaction_mode_is_automatic, show_credential_protection_notification,
    show_error_notification, show_refusal_notification, show_user_presence_notification,
    show_verification_notification,
};
use crate::prompt_command::{self, Account, Answer};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::json;

/// Questions asked of the user on the human CTAP path.
pub trait HumanPrompts: Send {
    /// CTAP user presence (touch).
    fn user_presence(
        &mut self,
        operation: &str,
        relying_party: Option<&str>,
        user: Option<&str>,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String>;

    /// CTAP built-in user verification. Only `Denied` may count as a failed attempt: closing
    /// the prompt or letting it time out is `Dismissed`.
    fn user_verification(
        &mut self,
        operation: &str,
        relying_party: Option<&str>,
        user: Option<&str>,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String>;

    /// Consent to lower the protection of stored credentials, or to delete one that cannot be opened.
    /// `body` is daemon-derived text.
    /// Closing the prompt or letting it time out is `Dismissed`, which refuses just like `Denied`.
    fn confirm_credential_change(
        &mut self,
        summary: &str,
        body: &str,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String>;

    /// Whether [`Self::choose_account`] and [`Self::choose_place`] can ask.
    fn can_choose_account(&self) -> bool {
        false
    }

    /// Which of `accounts` to sign in with, or, if there is none, tell so. `None`: only the client can ask.
    fn choose_account(
        &mut self,
        _site: &str,
        _accounts: &[Account],
        _timeout_seconds: u32,
    ) -> Option<Answer> {
        None
    }

    /// Which of `places` to save a new passkey of `user` in. `None`: nobody can ask.
    fn choose_place(
        &mut self,
        _site: &str,
        _user: Option<&str>,
        _places: &[Account],
        _timeout_seconds: u32,
    ) -> Option<Answer> {
        None
    }

    /// Whether prompts are approved without user interaction
    /// (`PASSLESS_INTERACTION_MODE=automatic`). `Err` when the setting cannot be read.
    fn interaction_is_automatic(&self) -> Result<bool, String>;

    /// Tell the user about a problem, mostly of the storage, that they must fix themselves. Nothing
    /// to answer. The default does nothing, so scripted test prompts stay silent.
    fn storage_problem(&mut self, _title: &str, _body: &str) {}

    /// Tell why a request fails, and wait until the user closes that, for `timeout_seconds` at most and
    /// while `is_wanted`. Where nobody can close it, it does not wait.
    fn refusal(
        &mut self,
        title: &str,
        reason: &str,
        _timeout_seconds: u32,
        _is_wanted: &dyn Fn() -> bool,
    ) {
        self.storage_problem(title, reason);
    }
}

/// Desktop notifications. A question is withdrawn, as `Dismissed`, when the flag is set: the client has
/// cancelled the request.
#[derive(Default)]
pub struct DesktopPrompts {
    cancelled: Arc<AtomicBool>,
}

impl DesktopPrompts {
    fn is_wanted(&self) -> bool {
        !self.cancelled.load(Ordering::Relaxed)
    }
}

impl HumanPrompts for DesktopPrompts {
    fn user_presence(
        &mut self,
        operation: &str,
        relying_party: Option<&str>,
        user: Option<&str>,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String> {
        show_user_presence_notification(operation, relying_party, user, timeout_seconds, &|| {
            self.is_wanted()
        })
    }

    fn user_verification(
        &mut self,
        operation: &str,
        relying_party: Option<&str>,
        user: Option<&str>,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String> {
        show_verification_notification(operation, relying_party, user, timeout_seconds, &|| {
            self.is_wanted()
        })
    }

    fn confirm_credential_change(
        &mut self,
        summary: &str,
        body: &str,
        timeout_seconds: u32,
    ) -> Result<NotificationResult, String> {
        // The E2E harness (debug builds only) auto-accepts every prompt it cannot show.
        #[cfg(debug_assertions)]
        {
            if std::env::var("PASSLESS_E2E_AUTO_ACCEPT_UV").is_ok() {
                return Ok(NotificationResult::Accepted);
            }
        }
        show_credential_protection_notification(summary, body, timeout_seconds, &|| {
            self.is_wanted()
        })
    }

    fn can_choose_account(&self) -> bool {
        prompt_command::is_set() && self.interaction_is_automatic() == Ok(false)
    }

    fn choose_account(
        &mut self,
        site: &str,
        accounts: &[Account],
        timeout_seconds: u32,
    ) -> Option<Answer> {
        if !self.can_choose_account() {
            return None;
        }
        let question = json!({ "operation": "Sign in", "site": site, "accounts": accounts });
        prompt_command::ask(question, accounts.len(), timeout_seconds, &|| {
            self.is_wanted()
        })
    }

    fn choose_place(
        &mut self,
        site: &str,
        user: Option<&str>,
        places: &[Account],
        timeout_seconds: u32,
    ) -> Option<Answer> {
        if !self.can_choose_account() {
            return None;
        }
        let question = json!({
            "operation": "Register a passkey", "site": site, "user": user, "places": places,
        });
        prompt_command::ask(question, places.len(), timeout_seconds, &|| {
            self.is_wanted()
        })
    }

    fn interaction_is_automatic(&self) -> Result<bool, String> {
        interaction_mode_is_automatic()
    }

    fn storage_problem(&mut self, title: &str, body: &str) {
        if let Err(e) = show_error_notification(title, body) {
            log::warn!("{}", e);
        }
    }

    fn refusal(
        &mut self,
        title: &str,
        reason: &str,
        timeout_seconds: u32,
        is_wanted: &dyn Fn() -> bool,
    ) {
        if self.interaction_is_automatic() != Ok(false) {
            return self.storage_problem(title, reason);
        }
        if let Err(e) = show_refusal_notification(title, reason, timeout_seconds, is_wanted) {
            log::warn!("{title}: {e}");
        }
    }
}

/// Shared by the callbacks and the service, so a test can swap the implementation.
pub type PromptHandle = Arc<Mutex<Box<dyn HumanPrompts>>>;

/// Prompts that show desktop notifications, until `cancelled` is set.
pub fn desktop_prompts(cancelled: Arc<AtomicBool>) -> PromptHandle {
    Arc::new(Mutex::new(Box::new(DesktopPrompts { cancelled })))
}

/// Lock the prompts, recovering a poisoned lock (a panicked prompt must not disable the path).
pub fn lock_prompts(handle: &PromptHandle) -> MutexGuard<'_, Box<dyn HumanPrompts>> {
    handle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
