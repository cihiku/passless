//! A program that asks the user in the place of a notification, such as a window in the middle of the screen.
//!
//! [`COMMAND_ENV`] names it. It gets the question as JSON in [`QUESTION_ENV`]: `operation`, `site`, `timeout`
//! in seconds (0: none), and `user` or, to choose one, a list of [`Account`]s. The `accounts` are to sign in
//! with; there are none if there is nothing to sign in with. The `places` are to save a new passkey. It answers with its exit code: [`YES`], plus the index of the account, or [`NO`]. Any other one is
//! no answer, and a notification asks.
//!
//! After two noes in a row, everything is a no for some seconds: the window of such a program can cover the
//! screen, and a page that asks in a loop could not be closed.

use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use log::{info, warn};
use serde::Serialize;
use serde_json::{Value, json};

const COMMAND_ENV: &str = "PASSLESS_PROMPT_COMMAND";
const QUESTION_ENV: &str = "PASSLESS_PROMPT";
/// Not codes that a program or a shell fails with: 1, 2, 64 to 78, 101, 126 and more.
const NO: i32 = 10;
const YES: i32 = 20;
pub const MOST_ACCOUNTS: usize = 40;
const LOOK_AGAIN: Duration = Duration::from_millis(50);
const PAUSE: Duration = Duration::from_secs(10);

/// When the user said no, and before that.
type Noes = [Option<Instant>; 2];
static NOES: Mutex<Noes> = Mutex::new([None; 2]);

#[derive(Debug, Clone, Default, Serialize)]
pub struct Account {
    pub name: String,
    /// The user of a place, which has a name of its own.
    pub user: String,
    /// When the passkey was made, in seconds since 1970. 0: unknown.
    pub created: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// With the index of the account, 0 if there was none to choose.
    Yes(usize),
    /// Also after `timeout_seconds`, and when the question is not wanted any more.
    No,
}

pub fn is_set() -> bool {
    std::env::var_os(COMMAND_ENV).is_some()
}

/// `None`: no program could ask.
pub fn ask(
    mut question: Value,
    accounts: usize,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Option<Answer> {
    let program = std::env::var_os(COMMAND_ENV)?;
    question["timeout"] = json!(timeout_seconds);
    if pauses(&NOES.lock().unwrap_or_else(PoisonError::into_inner)) {
        warn!("Refused without a question, after two noes");
        return Some(Answer::No);
    }
    let answer = ask_with(
        Command::new(program).env(QUESTION_ENV, question.to_string()),
        accounts,
        timeout_seconds,
        is_wanted,
    );
    let mut noes = NOES.lock().unwrap_or_else(PoisonError::into_inner);
    *noes = match answer {
        // Also if it was withdrawn: a page can do that itself.
        Some(Answer::No) => [Some(Instant::now()), noes[0]],
        _ => [None; 2],
    };
    answer
}

fn pauses(noes: &Noes) -> bool {
    let [Some(last), Some(before)] = noes else {
        return false;
    };
    last.duration_since(*before) < PAUSE && last.elapsed() < PAUSE
}

fn ask_with(
    command: &mut Command,
    accounts: usize,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Option<Answer> {
    if accounts > MOST_ACCOUNTS {
        return None;
    }
    let started = Instant::now();
    let mut program = command
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| warn!("Cannot start the program of {COMMAND_ENV}: {e}"))
        .ok()?;
    loop {
        match program.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                let index = |code: i32| usize::try_from(code - YES).ok();
                return match (status.code(), status.code().and_then(index)) {
                    (Some(NO), _) => Some(Answer::No),
                    (_, Some(index)) if index < accounts.max(1) => Some(Answer::Yes(index)),
                    _ => {
                        warn!("The program of {COMMAND_ENV} did not answer: {status}");
                        None
                    }
                };
            }
            Err(e) => warn!("The program of {COMMAND_ENV}: {e}"),
        }
        let limit = Duration::from_secs(timeout_seconds.into());
        let is_late = !limit.is_zero() && started.elapsed() >= limit;
        if is_late || !is_wanted() {
            info!("Withdrawing the question");
            let _ = program.kill();
            let _ = program.wait();
            return Some(Answer::No);
        }
        std::thread::sleep(LOOK_AGAIN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_noes_make_a_pause() {
        let ago = |seconds| Instant::now().checked_sub(Duration::from_secs(seconds));
        assert!(!pauses(&[None, None]));
        assert!(!pauses(&[ago(0), None]));
        assert!(pauses(&[ago(0), ago(3)]));
        assert!(pauses(&[ago(8), ago(17)]));
        assert!(!pauses(&[ago(0), ago(11)]), "not in a row");
        assert!(!pauses(&[ago(11), ago(12)]), "over");
    }

    #[test]
    fn the_exit_code_is_the_answer() {
        let ask = |script: &str, accounts, is_wanted: bool| {
            let started = Instant::now();
            let mut command = Command::new("sh");
            let answer = ask_with(command.args(["-c", script]), accounts, 1, &|| is_wanted);
            assert!(started.elapsed() < Duration::from_secs(5));
            answer
        };
        assert_eq!(ask("exit 20", 0, true), Some(Answer::Yes(0)));
        assert_eq!(ask("exit 23", 4, true), Some(Answer::Yes(3)));
        assert_eq!(ask("exit 10", 0, true), Some(Answer::No));
        assert_eq!(ask("exit 21", 0, true), None, "nothing to choose");
        assert_eq!(ask("exit 24", 4, true), None, "no such account");
        for failure in ["exit 0", "exit 1", "exit 101", "/nonexistent", "kill -9 $$"] {
            assert_eq!(ask(failure, 40, true), None, "{failure}");
        }
        assert_eq!(ask("exec sleep 9", 0, true), Some(Answer::No), "too late");
        assert_eq!(
            ask("exec sleep 9", 0, false),
            Some(Answer::No),
            "not wanted"
        );
        let mut missing = Command::new("/nonexistent");
        assert_eq!(ask_with(&mut missing, 0, 1, &|| true), None);
    }
}
