//! Runs the `nemesis` CLI and collects what it prints.

use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread;

/// How the CLI's authorization question ends. It prints no line break after it.
const PROMPT_END: &str = "[y/N]:";

/// What the operator asked for on the setup screen.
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
    let text = printable(&output.stdout);
    let version = text.trim().strip_prefix("nemesis ")?;
    output.status.success().then(|| version.to_owned())
}

enum Output {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

/// Splits a byte stream into printable lines.
#[derive(Default)]
struct LineBuffer(Vec<u8>);

impl LineBuffer {
    fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.0.extend_from_slice(bytes);
        let Some(end) = self.0.iter().rposition(|&b| b == b'\n') else {
            return Vec::new();
        };
        let rest = self.0.split_off(end + 1);
        let complete = std::mem::replace(&mut self.0, rest);
        complete[..end]
            .split(|&b| b == b'\n')
            .map(printable)
            .collect()
    }

    fn take(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.0);
        (!rest.is_empty()).then(|| printable(&rest))
    }
}

/// Drops control characters, which could otherwise garble the screen.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace('\t', "    ")
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// A `nemesis run` process.
pub struct Run {
    child: Child,
    stdin: Option<ChildStdin>,
    output: Receiver<Output>,
    stdout: LineBuffer,
    stderr: LineBuffer,
    pub lines: Vec<String>,
    /// The CLI has shown the scope and waits for the operator to confirm it.
    pub awaiting_confirmation: bool,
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
            .env("COLUMNS", "78")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !config.model.is_empty() {
            command.env("NEMESIS_MODEL", &config.model);
        }
        let mut child = command.spawn()?;
        let (sender, output) = channel();
        forward(
            child.stdout.take().expect("stdout is piped"),
            sender.clone(),
            Output::Stdout,
        );
        forward(
            child.stderr.take().expect("stderr is piped"),
            sender,
            Output::Stderr,
        );
        Ok(Self {
            stdin: child.stdin.take(),
            child,
            output,
            stdout: LineBuffer::default(),
            stderr: LineBuffer::default(),
            lines: Vec::new(),
            awaiting_confirmation: false,
            exit: None,
        })
    }

    /// Takes in new output and notices when the process has ended.
    pub fn poll(&mut self) -> io::Result<()> {
        if self.exit.is_some() {
            return Ok(());
        }
        loop {
            match self.output.try_recv() {
                Ok(Output::Stdout(bytes)) => self.lines.extend(self.stdout.push(&bytes)),
                Ok(Output::Stderr(bytes)) => self.lines.extend(self.stderr.push(&bytes)),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.exit = self.child.try_wait()?;
                    if self.exit.is_some() {
                        self.awaiting_confirmation = false;
                        self.lines.extend(self.stdout.take());
                        self.lines.extend(self.stderr.take());
                    }
                    return Ok(());
                }
            }
        }
        // `stdin` is gone once the question has been answered.
        if self.stdin.is_some()
            && String::from_utf8_lossy(&self.stdout.0)
                .trim_end()
                .ends_with(PROMPT_END)
        {
            self.awaiting_confirmation = true;
        }
        Ok(())
    }

    /// Passes the operator's answer on to the CLI, which decides what it means.
    pub fn answer(&mut self, authorized: bool) -> io::Result<()> {
        self.awaiting_confirmation = false;
        let Some(mut stdin) = self.stdin.take() else {
            return Ok(());
        };
        if let Some(question) = self.stdout.take() {
            self.lines.push(format!(
                "{} {}",
                question.trim_end(),
                if authorized { "y" } else { "n" }
            ));
        }
        stdin.write_all(if authorized { b"y\n" } else { b"n\n" })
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

fn forward(mut from: impl Read + Send + 'static, to: Sender<Output>, wrap: fn(Vec<u8>) -> Output) {
    thread::spawn(move || {
        let mut buffer = [0; 4096];
        loop {
            match from.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if to.send(wrap(buffer[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    pub fn config() -> RunConfig {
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
    fn splits_output_into_printable_lines() {
        let mut buffer = LineBuffer::default();
        let text = "로고\u{1b}[2J\nnext".as_bytes();
        assert!(buffer.push(&text[..2]).is_empty()); // ends inside a character
        assert_eq!(buffer.push(&text[2..]), ["로고[2J"]);
        assert_eq!(buffer.take().as_deref(), Some("next"));
        assert_eq!(buffer.take(), None);
    }

    #[cfg(unix)]
    mod process {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        pub fn wait(run: &mut Run, done: impl Fn(&Run) -> bool) {
            let start = Instant::now();
            while !done(run) {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "timed out: {:?}",
                    run.lines
                );
                run.poll().unwrap();
                thread::sleep(Duration::from_millis(10));
            }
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

        const ASK: &str = r#"echo scope; printf 'I am authorized [y/N]: '; read a; echo "got $a""#;

        #[test]
        fn waits_for_the_operator_and_passes_the_answer_on() {
            for (authorized, answer) in [(true, "got y"), (false, "got n")] {
                let dir = TempDir::new().unwrap();
                let mut run = start(&dir, ASK);
                wait(&mut run, |r| r.awaiting_confirmation);
                assert_eq!(run.lines, ["scope"]);
                run.answer(authorized).unwrap();
                wait(&mut run, |r| r.exit.is_some());
                assert_eq!(run.lines.last().unwrap(), answer);
                assert!(!run.awaiting_confirmation);
            }
        }

        #[test]
        fn interrupts_so_that_the_cli_can_clean_up() {
            let dir = TempDir::new().unwrap();
            let mut run = start(
                &dir,
                "trap 'echo closed firewall; exit 130' INT; echo ready; while :; do sleep 0.05; done",
            );
            wait(&mut run, |r| !r.lines.is_empty());
            run.interrupt().unwrap();
            wait(&mut run, |r| r.exit.is_some());
            assert_eq!(run.lines, ["ready", "closed firewall"]);
            assert_eq!(run.exit.unwrap().code(), Some(130));
        }

        #[test]
        fn shows_errors_from_the_cli() {
            let dir = TempDir::new().unwrap();
            let mut run = start(&dir, "echo 'bad option' >&2; exit 2");
            wait(&mut run, |r| r.exit.is_some());
            assert_eq!(run.lines, ["bad option"]);
            assert_eq!(run.exit.unwrap().code(), Some(2));
        }

        /// Fails if the CLI changes its options or its question. Needs Nemesis installed:
        /// `NEMESIS_BIN=nemesis cargo test -- --ignored`
        #[test]
        #[ignore = "needs the nemesis CLI"]
        fn drives_the_real_cli() {
            let program = std::env::var("NEMESIS_BIN").expect("NEMESIS_BIN is set");
            let dir = TempDir::new().unwrap();
            let report = dir.path().join("report.md");
            let config = RunConfig {
                roe: concat!(env!("CARGO_MANIFEST_DIR"), "/../roe.example.yaml").into(),
                report: report.to_str().unwrap().into(),
                ..config()
            };

            assert!(version(&program).is_some());
            assert!(version("/no/such/nemesis").is_none());

            let mut run = Run::start(&program, &config).unwrap();
            wait(&mut run, |r| r.awaiting_confirmation || r.exit.is_some());
            assert!(
                run.lines.iter().any(|l| l.contains("203.0.113.0/24")),
                "{:?}",
                run.lines
            );
            run.answer(false).unwrap();
            wait(&mut run, |r| r.exit.is_some());
            assert_eq!(run.exit.unwrap().code(), Some(1));
            assert!(!report.exists());

            let mut run = Run::start(&program, &config).unwrap();
            wait(&mut run, |r| r.awaiting_confirmation || r.exit.is_some());
            run.answer(true).unwrap();
            wait(&mut run, |r| r.exit.is_some());
            assert!(run.exit.unwrap().success(), "{:?}", run.lines);
            assert!(report.exists());
        }
    }
}
