//! Runs the `nemesis` CLI and talks to it in JSON lines (see `nemesis.session`).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread;

use serde::Deserialize;
use serde_json::json;

/// What the operator asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct RunConfig {
    pub objective: String,
    pub roe: String,
    pub profile: &'static str,
    /// One model for every role. Empty leaves the choice to the profile.
    pub model: String,
    pub planner: &'static str,
    pub dry_run: bool,
    pub report: String,
}

impl RunConfig {
    /// `--name=value` keeps a value that starts with a dash from being read as an option.
    fn args(&self) -> Vec<String> {
        let mut args = vec![
            "run".to_owned(),
            "--events".to_owned(),
            format!("--roe={}", self.roe),
            format!("--objective={}", self.objective),
            format!("--profile={}", self.profile),
            format!("--planner={}", self.planner),
            format!("--out={}", self.report),
        ];
        if self.dry_run {
            args.push("--dry-run".to_owned());
        }
        args
    }
}

/// The version of the CLI, or `None` if it cannot be run.
pub fn version(program: &str) -> Option<String> {
    let output = Command::new(program)
        .arg("version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text.trim().strip_prefix("nemesis ")?;
    output.status.success().then(|| version.to_owned())
}

/// The approved Rules of Engagement and how the run was set up.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scope {
    pub engagement: String,
    pub operator: String,
    pub in_scope: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub notes: String,
    pub allow_exploitation: bool,
    pub max_intrusiveness: u8,
    pub model: String,
    /// Model calls use the operator's ChatGPT plan.
    pub chatgpt: bool,
    pub dry_run: bool,
}

/// What the CLI reports. Fields it may add later are ignored.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Scope(Scope),
    Confirm {
        kind: String,
        text: String,
    },
    AgentStarted {
        agent: String,
        reason: String,
    },
    AgentFinished {
        agent: String,
    },
    Thinking {
        agent: String,
    },
    CommandStarted {
        agent: String,
        tool: String,
        target: String,
        command: String,
        reason: String,
    },
    CommandFinished {
        agent: String,
        tool: Option<String>,
        target: String,
        command: String,
        outcome: String,
        allowed: bool,
        reason: String,
        output: String,
    },
    Finding {
        agent: String,
        severity: String,
        title: String,
        target: String,
    },
    Message {
        agent: String,
        text: String,
    },
    Done {
        report: String,
        commands: usize,
        blocked: usize,
    },
    #[serde(other)]
    Unknown,
}

enum Output {
    Event(Event),
    Error(String),
}

/// Drops control characters, which could otherwise garble the screen.
pub fn printable(text: &str) -> String {
    text.replace('\t', "    ")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// A `nemesis run` process.
pub struct Run {
    child: Child,
    stdin: Option<ChildStdin>,
    output: Receiver<Output>,
    /// What it wrote to stderr, which says why it failed if it did.
    pub errors: Vec<String>,
    pub exit: Option<ExitStatus>,
}

impl Run {
    pub fn start(program: &str, config: &RunConfig) -> io::Result<Self> {
        let mut command = Command::new(program);
        command
            .args(config.args())
            .env("PYTHONUNBUFFERED", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            // Attack mode's free shell has no per-command check, so this UI does not run it.
            .env("NEMESIS_ATTACK_MODE", "false")
            .env("COLUMNS", "1000") // no line breaks inside an error message
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !config.model.is_empty() {
            command.env("NEMESIS_MODEL", &config.model);
        }
        let mut child = command.spawn()?;
        let (sender, output) = sync_channel(1024);
        let errors = sender.clone();
        for_each_line(child.stdout.take().expect("stdout is piped"), move |line| {
            let output = match serde_json::from_str(&line) {
                Ok(event) => Output::Event(event),
                Err(e) => Output::Error(format!("unreadable event ({e}): {}", printable(&line))),
            };
            sender.send(output).is_ok()
        });
        for_each_line(child.stderr.take().expect("stderr is piped"), move |line| {
            errors.send(Output::Error(printable(&line))).is_ok()
        });
        Ok(Self {
            stdin: child.stdin.take(),
            child,
            output,
            errors: Vec::new(),
            exit: None,
        })
    }

    /// The events since the last call. Also notices when the process has ended.
    pub fn poll(&mut self) -> io::Result<Vec<Event>> {
        let mut events = Vec::new();
        while self.exit.is_none() {
            match self.output.try_recv() {
                Ok(Output::Event(event)) => events.push(event),
                Ok(Output::Error(line)) => self.errors.push(line),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.exit = self.child.try_wait()?;
                    break;
                }
            }
        }
        Ok(events)
    }

    /// Passes the operator's decision on to the CLI, which acts on it.
    pub fn answer(&mut self, yes: bool) -> io::Result<()> {
        self.send(&json!({"type": "answer", "yes": yes}))
    }

    pub fn say(&mut self, text: &str) -> io::Result<()> {
        self.send(&json!({"type": "message", "text": text}))
    }

    /// Asks for the report now, without the remaining checks.
    pub fn finish(&mut self) -> io::Result<()> {
        self.send(&json!({"type": "finish"}))
    }

    fn send(&mut self, message: &serde_json::Value) -> io::Result<()> {
        match &mut self.stdin {
            Some(stdin) => writeln!(stdin, "{message}"),
            None => Ok(()),
        }
    }

    /// Asks the CLI to stop, as Ctrl-C does, so that it closes the sandbox's firewall.
    pub fn interrupt(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            // SAFETY: plain syscall. The child has not been reaped, so its id is still its own.
            let sent = unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGINT) };
            if sent == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        #[cfg(not(unix))]
        self.child.kill()
    }

    pub fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }
}

impl Drop for Run {
    /// An engagement must not carry on unseen after the UI is gone.
    fn drop(&mut self) {
        let _ = self.interrupt();
    }
}

/// Calls `each` with every line on a thread of its own, until it returns false.
fn for_each_line(from: impl Read + Send + 'static, each: impl Fn(String) -> bool + Send + 'static) {
    thread::spawn(move || {
        let mut from = BufReader::new(from);
        let mut line = Vec::new();
        while matches!(from.read_until(b'\n', &mut line), Ok(n) if n > 0) {
            if !each(String::from_utf8_lossy(&line).trim_end().to_owned()) {
                break;
            }
            line.clear();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> RunConfig {
        RunConfig {
            objective: "--map the web tier".into(),
            roe: "roe.yaml".into(),
            profile: "eco",
            model: String::new(),
            planner: "sequential",
            dry_run: true,
            report: "report.md".into(),
        }
    }

    #[test]
    fn never_skips_the_authorization_question() {
        for dry_run in [true, false] {
            let args = RunConfig {
                dry_run,
                ..config()
            }
            .args();
            assert!(!args.iter().any(|a| a == "--yes"));
            assert_eq!(args.iter().any(|a| a == "--dry-run"), dry_run);
            assert!(args.contains(&"--objective=--map the web tier".to_owned()));
        }
    }

    #[test]
    fn events_may_gain_types_and_fields() {
        let parse = |line| serde_json::from_str::<Event>(line).unwrap();
        assert_eq!(parse(r#"{"type": "telemetry", "x": 1}"#), Event::Unknown);
        assert_eq!(
            parse(r#"{"type": "thinking", "agent": "recon", "x": 1}"#),
            Event::Thinking {
                agent: "recon".into()
            }
        );
    }

    #[test]
    fn control_characters_are_dropped() {
        assert_eq!(printable("로고\u{1b}[2J\tx"), "로고[2J    x");
    }

    #[cfg(unix)]
    mod process {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};
        use tempfile::TempDir;

        /// Collects events until `done`, answering each question with `answer`.
        fn follow(
            run: &mut Run,
            answer: bool,
            done: impl Fn(&Run, &[Event]) -> bool,
        ) -> Vec<Event> {
            let start = Instant::now();
            let mut seen = Vec::new();
            while !done(run, &seen) {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "{seen:?} {:?}",
                    run.errors
                );
                for event in run.poll().unwrap() {
                    if matches!(event, Event::Confirm { .. }) {
                        run.answer(answer).unwrap();
                    }
                    seen.push(event);
                }
                thread::sleep(Duration::from_millis(10));
            }
            seen
        }

        fn ended(run: &Run, _: &[Event]) -> bool {
            run.exit.is_some()
        }

        /// Starts a stand-in for the CLI. Retries while another test's fork still holds
        /// the new file open for writing.
        fn start(dir: &TempDir, script: &str) -> Run {
            let path = dir.path().join("nemesis");
            fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            loop {
                match Run::start(path.to_str().unwrap(), &config()) {
                    Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {}
                    run => return run.unwrap(),
                }
            }
        }

        #[test]
        fn passes_answers_and_messages_on() {
            let dir = TempDir::new().unwrap();
            let mut run = start(&dir, "head -n 2 >&2");
            run.answer(true).unwrap();
            run.say("a \"quoted\"\nline").unwrap();
            follow(&mut run, true, ended);
            assert_eq!(
                run.errors,
                [
                    r#"{"type":"answer","yes":true}"#,
                    r#"{"text":"a \"quoted\"\nline","type":"message"}"#
                ]
            );
        }

        #[test]
        fn never_starts_attack_mode() {
            let dir = TempDir::new().unwrap();
            let mut run = start(&dir, "echo \"$NEMESIS_ATTACK_MODE $*\" >&2");
            follow(&mut run, true, ended);
            assert!(run.errors[0].starts_with("false run") && !run.errors[0].contains("--attack"));
        }

        #[test]
        fn interrupts_so_that_the_cli_can_clean_up() {
            let dir = TempDir::new().unwrap();
            let mut run = start(
                &dir,
                "trap 'echo closed firewall >&2; exit 130' INT; echo ready >&2\n\
                 while :; do sleep 0.05; done",
            );
            follow(&mut run, true, |r, _| !r.errors.is_empty());
            run.interrupt().unwrap();
            follow(&mut run, true, ended);
            assert_eq!(run.errors, ["ready", "closed firewall"]);
            assert_eq!(run.exit.unwrap().code(), Some(130));
        }

        /// Fails if the CLI and the UI no longer agree on options or events. Needs Nemesis
        /// installed: `NEMESIS_BIN=nemesis cargo test -- --include-ignored`
        #[test]
        #[ignore = "needs the nemesis CLI"]
        fn drives_the_real_cli() {
            let program = std::env::var("NEMESIS_BIN").expect("NEMESIS_BIN is set");
            assert!(version(&program).is_some());
            assert!(version("/no/such/nemesis").is_none());
            let dir = TempDir::new().unwrap();
            let report = dir.path().join("report.md");
            let config = RunConfig {
                roe: concat!(env!("CARGO_MANIFEST_DIR"), "/../roe.example.yaml").into(),
                report: report.to_str().unwrap().into(),
                ..config()
            };

            let mut run = Run::start(&program, &config).unwrap();
            let events = follow(&mut run, false, ended);
            assert!(
                matches!(&events[0], Event::Scope(s) if s.in_scope.len() == 2),
                "{events:?}"
            );
            assert_eq!(events.len(), 2, "{events:?}");
            assert_eq!(run.exit.unwrap().code(), Some(1));
            assert!(!report.exists());

            let mut run = Run::start(&program, &config).unwrap();
            let is_done = |e: &Event| matches!(e, Event::Done { .. });
            let events = follow(&mut run, true, |r, seen| {
                r.exit.is_some() || seen.iter().any(is_done)
            });
            assert!(events.iter().any(is_done), "{events:?} {:?}", run.errors);
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, Event::CommandFinished { .. }))
            );
            assert!(!events.contains(&Event::Unknown));
            assert!(
                !run.errors.iter().any(|e| e.contains("unreadable event")),
                "{:?}",
                run.errors
            );
            assert!(report.exists());

            run.say("what did you find?").unwrap();
            follow(&mut run, true, |_, seen| {
                seen.iter()
                    .any(|e| matches!(e, Event::Message { agent, .. } if agent == "orchestrator"))
            });
        }
    }
}
