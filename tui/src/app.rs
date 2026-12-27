//! Application state and key handling.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tui_input::backend::crossterm::EventHandler;
use tui_input::{Input, InputRequest};

use crate::engine::{self, Run, RunConfig};
use crate::settings::Settings;
use crate::transcript::{Entry, Transcript};

const HELP: &str = "/settings  scope file, model, planner, dry run or live\n\
                    /finish    skip the remaining checks and write the report\n\
                    /new       start another engagement\n\
                    /quit      leave\n\
                    Anything else is a message to the orchestrator.";

/// An engagement and the conversation about it.
pub struct Chat {
    pub run: Run,
    pub transcript: Transcript,
    pub dry_run: bool,
    pub stopping: bool,
    started: Instant,
    /// How long the engagement took, once it is over.
    took: Option<Duration>,
    /// Show each command and its output on the cards.
    pub expanded: bool,
    /// Lines scrolled up from the end. Zero follows new output.
    pub scroll: usize,
    /// Height of the conversation and how far it can scroll, as last drawn.
    pub page: usize,
    pub max_scroll: usize,
}

impl Chat {
    pub fn elapsed(&self) -> Duration {
        self.took.unwrap_or_else(|| self.started.elapsed())
    }

    /// The agents are still at work.
    pub fn is_active(&self) -> bool {
        self.took.is_none()
    }

    fn scroll_by(&mut self, lines: isize) {
        self.scroll = self
            .scroll
            .saturating_add_signed(lines)
            .min(self.max_scroll);
    }

    fn poll(&mut self) -> std::io::Result<()> {
        let had_ended = self.run.exit.is_some();
        for event in self.run.poll()? {
            if let engine::Event::Scope(scope) = &event {
                self.dry_run = scope.dry_run; // NEMESIS_DRY_RUN can turn it on as well
            }
            self.transcript.apply(event);
        }
        if self.transcript.done && self.took.is_none() {
            self.took = Some(self.started.elapsed());
        }
        if let Some(exit) = self.run.exit
            && !had_ended
        {
            self.took.get_or_insert(self.started.elapsed());
            self.transcript.close();
            if !self.transcript.done {
                let note = self.ending(exit.code());
                self.transcript.entries.push(note);
            }
        }
        Ok(())
    }

    /// Why the run ended without a report.
    fn ending(&self, code: Option<i32>) -> Entry {
        if self.transcript.declined() {
            return Entry::Note("Cancelled. Nothing was run.".into(), false);
        }
        if self.stopping {
            let text = "Stopped. Results are saved only when a run finishes, so there is no \
                        report. Next time, /finish ends a run early and keeps its report.";
            return Entry::Note(text.into(), false);
        }
        // The CLI prints the rules in a box first. Only what follows it is the reason.
        let errors = &self.run.errors;
        let after_box = errors
            .iter()
            .rposition(|l| l.starts_with('╰'))
            .map_or(0, |i| i + 1);
        let tail = &errors[after_box.max(errors.len().saturating_sub(12))..];
        let code = code.map_or("a signal".into(), |c| format!("exit code {c}"));
        Entry::Note(
            format!("The run failed ({code}).\n{}", tail.join("\n")),
            true,
        )
    }
}

/// What is known about the `nemesis` command.
pub enum Cli {
    Checking(JoinHandle<Option<String>>),
    Found(String),
    Missing,
}

pub enum Screen {
    Home,
    Settings,
    Chat(Box<Chat>),
}

pub struct App {
    nemesis: String,
    /// When the UI came up, which its animations run from.
    pub opened: Instant,
    pub cli: Cli,
    pub screen: Screen,
    pub settings: Settings,
    pub prompt: Input,
    /// Something to tell the operator until the next key, and whether it is a problem.
    pub notice: Option<(String, bool)>,
    pub quit: bool,
}

impl App {
    pub fn new(nemesis: String, roe: String) -> Self {
        let program = nemesis.clone();
        Self {
            cli: Cli::Checking(thread::spawn(move || engine::version(&program))),
            nemesis,
            opened: Instant::now(),
            screen: Screen::Home,
            settings: Settings::new(roe),
            prompt: Input::default(),
            notice: None,
            quit: false,
        }
    }

    pub fn tick(&mut self) {
        if matches!(&self.cli, Cli::Checking(check) if check.is_finished())
            && let Cli::Checking(check) = std::mem::replace(&mut self.cli, Cli::Missing)
            && let Ok(Some(version)) = check.join()
        {
            self.cli = Cli::Found(version);
        }
        if let Screen::Chat(chat) = &mut self.screen
            && let Err(e) = chat.poll()
        {
            self.notice = Some((format!("Lost track of the run: {e}"), true));
        }
    }

    pub fn on_event(&mut self, event: &Event) {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => self.on_key(*key),
            Event::Paste(text) => self.on_paste(text),
            _ => {}
        }
    }

    fn on_paste(&mut self, text: &str) {
        let input = match self.screen {
            Screen::Settings => self.settings.focused_input(),
            _ => Some(&mut self.prompt),
        };
        if let Some(input) = input {
            for c in text.trim().chars() {
                input.handle(InputRequest::InsertChar(if c.is_control() {
                    ' '
                } else {
                    c
                }));
            }
        }
    }

    fn on_key(&mut self, key: KeyEvent) {
        self.notice = None;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            return self.on_ctrl_c();
        }
        if matches!(self.screen, Screen::Settings) {
            if self.settings.on_key(key) {
                self.screen = Screen::Home;
            }
            return;
        }
        if let Screen::Chat(chat) = &mut self.screen {
            let page = chat.page.max(1) as isize;
            match key.code {
                KeyCode::Char('o') if ctrl => return chat.expanded = !chat.expanded,
                KeyCode::Up => return chat.scroll_by(1),
                KeyCode::Down => return chat.scroll_by(-1),
                KeyCode::PageUp => return chat.scroll_by(page),
                KeyCode::PageDown => return chat.scroll_by(-page),
                _ => {}
            }
            // A decision takes one key of its own, so that no message can be taken for one.
            if chat.run.exit.is_none() && chat.transcript.question().is_some() {
                let yes = match key.code {
                    // It may belong to a message that was being typed when the question came.
                    KeyCode::Char('y') if !ctrl && chat.transcript.just_asked() => {
                        self.notice = Some(("Too soon. Press y again to approve.".into(), false));
                        return;
                    }
                    KeyCode::Char('y') if !ctrl => true,
                    KeyCode::Char('n') if !ctrl => false,
                    KeyCode::Esc => false,
                    _ => return,
                };
                chat.transcript.answer(yes);
                chat.scroll = 0;
                let sent = chat.run.answer(yes);
                return self.report(sent);
            }
        }
        match key.code {
            KeyCode::Enter => {
                let text = self.prompt.value().trim().to_owned();
                if !text.is_empty() {
                    self.prompt.reset();
                    self.submit(&text);
                }
            }
            KeyCode::Tab if matches!(self.screen, Screen::Home) => self.screen = Screen::Settings,
            KeyCode::Esc => self.prompt.reset(),
            _ => {
                self.prompt.handle_event(&Event::Key(key));
            }
        }
    }

    fn on_ctrl_c(&mut self) {
        match &mut self.screen {
            Screen::Chat(chat) if chat.is_active() => {
                let sent = if chat.stopping {
                    chat.run.kill()
                } else {
                    chat.run.interrupt()
                };
                chat.stopping = true;
                self.report(sent);
            }
            _ => self.quit = true,
        }
    }

    /// Takes what the operator typed: a command, an objective or a message.
    fn submit(&mut self, text: &str) {
        let active = matches!(&self.screen, Screen::Chat(chat) if chat.is_active());
        match (text, &mut self.screen) {
            ("/quit" | "/exit", _) if active => {
                self.tell("The run is still going. Use /finish for a report, or Ctrl-C to stop.");
            }
            ("/quit" | "/exit", _) => self.quit = true,
            ("/help", _) => self.tell(HELP),
            ("/new" | "/settings", _) if active => {
                self.tell("Not during a run. Use /finish for a report, or Ctrl-C to stop.");
            }
            ("/new", _) => self.screen = Screen::Home,
            ("/settings", _) => self.screen = Screen::Settings,
            ("/finish", Screen::Chat(chat)) if active => {
                chat.transcript.note(
                    "Finishing: the report comes after the check that is running now.".into(),
                );
                let sent = chat.run.finish();
                self.report(sent);
            }
            ("/finish", _) => self.tell("There is no run to finish."),
            (command, _) if command.starts_with('/') => {
                self.tell(&format!(
                    "There is no {command}. Type /help for the commands."
                ));
            }
            (_, Screen::Chat(chat)) if chat.run.exit.is_none() => {
                chat.transcript
                    .entries
                    .push(Entry::Operator(text.to_owned()));
                chat.scroll = 0;
                let sent = chat.run.say(text);
                self.report(sent);
            }
            (_, Screen::Chat(_)) => self.tell("This run is over. Type /new for another one."),
            _ => self.start(text),
        }
    }

    fn start(&mut self, objective: &str) {
        let config: RunConfig = match self.settings.config(objective) {
            Ok(config) => config,
            Err(problem) => {
                self.notice = Some((problem.into(), true));
                self.screen = Screen::Settings;
                self.prompt = Input::new(objective.into());
                return;
            }
        };
        match Run::start(&self.nemesis, &config) {
            Ok(run) => {
                let mut transcript = Transcript::default();
                transcript
                    .entries
                    .push(Entry::Operator(objective.to_owned()));
                self.screen = Screen::Chat(Box::new(Chat {
                    run,
                    transcript,
                    dry_run: config.dry_run,
                    stopping: false,
                    started: Instant::now(),
                    took: None,
                    expanded: false,
                    scroll: 0,
                    page: 0,
                    max_scroll: 0,
                }));
            }
            Err(e) => {
                let text = format!(
                    "Could not start '{}': {e}. Activate the virtual environment Nemesis is \
                     installed in, or pass --nemesis.",
                    self.nemesis
                );
                self.notice = Some((text, true));
                self.prompt = Input::new(objective.into());
            }
        }
    }

    fn tell(&mut self, text: &str) {
        self.notice = Some((text.to_owned(), false));
    }

    fn report(&mut self, sent: std::io::Result<()>) {
        if let Err(e) = sent {
            self.notice = Some((format!("Could not reach the run: {e}"), true));
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn press(app: &mut App, code: KeyCode) {
        app.on_event(&Event::Key(KeyEvent::from(code)));
    }

    pub fn enter(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
        press(app, KeyCode::Enter);
    }

    /// `true` stands in for the CLI: it accepts any options and ends at once.
    pub fn app(nemesis: &str) -> App {
        App::new(nemesis.into(), "roe.yaml".into())
    }

    /// A conversation at the question before the active checks.
    #[cfg(unix)]
    pub fn at_question() -> App {
        let mut app = app("true"); // its exit goes unnoticed, as no test calls `tick`
        enter(&mut app, "map the lab");
        let Screen::Chat(chat) = &mut app.screen else {
            panic!("no run was started")
        };
        chat.transcript = crate::transcript::tests::sample();
        chat.transcript.asked = None; // long enough ago to be answered
        app
    }

    #[test]
    fn a_missing_cli_is_explained_and_the_objective_kept() {
        let mut app = app("/no/such/nemesis");
        enter(&mut app, "map the lab");
        assert!(app.notice.as_ref().unwrap().0.contains("/no/such/nemesis"));
        assert_eq!(app.prompt.value(), "map the lab");
        assert!(matches!(app.screen, Screen::Home));
    }

    #[test]
    fn a_missing_scope_file_leads_to_the_settings() {
        let mut app = App::new("true".into(), " ".into());
        enter(&mut app, "map the lab");
        assert!(matches!(app.screen, Screen::Settings) && app.notice.is_some());
    }

    #[test]
    fn commands_are_not_sent_as_objectives() {
        let mut app = app("/no/such/nemesis");
        enter(&mut app, "/setings");
        assert!(
            app.notice
                .as_ref()
                .unwrap()
                .0
                .contains("There is no /setings")
        );
        enter(&mut app, "/settings");
        assert!(matches!(app.screen, Screen::Settings));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Home));
        enter(&mut app, "/quit");
        assert!(app.quit);
    }

    #[test]
    fn a_pasted_line_break_does_not_submit() {
        let mut app = app("/no/such/nemesis");
        app.on_event(&Event::Paste("map\nthe tier\n".into()));
        assert_eq!(app.prompt.value(), "map the tier");
    }

    #[cfg(unix)]
    #[test]
    fn only_y_approves_and_other_keys_do_nothing() {
        for (key, answer) in [
            (KeyCode::Char('y'), Some(true)),
            (KeyCode::Char('n'), Some(false)),
            (KeyCode::Esc, Some(false)),
            (KeyCode::Enter, None),
            (KeyCode::Char('Y'), None),
            (KeyCode::Char(' '), None),
        ] {
            let mut app = at_question();
            press(&mut app, key);
            let Screen::Chat(chat) = &app.screen else {
                unreachable!()
            };
            let given = chat.transcript.entries.iter().find_map(|e| match e {
                Entry::Question { answer, .. } => Some(*answer),
                _ => None,
            });
            assert_eq!(given, Some(answer), "{key:?}");
            assert_eq!(app.prompt.value(), "");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_y_typed_as_the_question_appears_does_not_approve() {
        let mut app = at_question();
        let Screen::Chat(chat) = &mut app.screen else {
            unreachable!()
        };
        chat.transcript.asked = Some(Instant::now());
        press(&mut app, KeyCode::Char('y'));
        let Screen::Chat(chat) = &mut app.screen else {
            unreachable!()
        };
        assert!(chat.transcript.question().is_some() && app.notice.is_some());
        chat.transcript.asked = None;
        press(&mut app, KeyCode::Char('y'));
        let Screen::Chat(chat) = &app.screen else {
            unreachable!()
        };
        assert!(chat.transcript.question().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_run_cannot_be_left_behind_by_accident() {
        let mut app = at_question();
        press(&mut app, KeyCode::Char('n'));
        for command in ["/quit", "/new", "/settings"] {
            enter(&mut app, command);
            assert!(
                !app.quit && matches!(app.screen, Screen::Chat(_)),
                "{command}"
            );
        }
    }
}
