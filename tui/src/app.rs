//! Application state and key handling.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tui_input::backend::crossterm::EventHandler;
use tui_input::{Input, InputRequest};

use crate::engine::{self, Run, RunConfig};

/// A setting with a fixed set of values, each with a one-line explanation.
pub struct Choice {
    options: &'static [(&'static str, &'static str)],
    selected: usize,
}

impl Choice {
    fn new(options: &'static [(&'static str, &'static str)]) -> Self {
        Self {
            options,
            selected: 0,
        }
    }

    pub fn value(&self) -> &'static str {
        self.options[self.selected].0
    }

    pub fn help(&self) -> &'static str {
        self.options[self.selected].1
    }

    fn step(&mut self, forward: bool) {
        let n = self.options.len();
        self.selected = (self.selected + if forward { 1 } else { n - 1 }) % n;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Objective,
    Roe,
    Profile,
    Model,
    Planner,
    Mode,
    Report,
    Start,
}

impl Field {
    pub const ALL: [Self; 8] = [
        Self::Objective,
        Self::Roe,
        Self::Profile,
        Self::Model,
        Self::Planner,
        Self::Mode,
        Self::Report,
        Self::Start,
    ];

    fn step(self, forward: bool) -> Self {
        let last = Self::ALL.len() - 1;
        let i = self as usize;
        Self::ALL[if forward {
            (i + 1).min(last)
        } else {
            i.saturating_sub(1)
        }]
    }
}

pub const DRY_RUN: &str = "dry run";

pub struct Form {
    pub focus: Field,
    pub objective: Input,
    pub roe: Input,
    pub profile: Choice,
    pub model: Input,
    pub planner: Choice,
    pub mode: Choice,
    pub report: Input,
}

impl Form {
    fn new(roe: String) -> Self {
        Self {
            focus: Field::Objective,
            objective: Input::default(),
            roe: Input::new(roe),
            profile: Choice::new(&[
                (
                    "eco",
                    "Cheapest model tier for recon, strongest for every other agent.",
                ),
                ("max", "Strongest model tier for every agent."),
                ("test", "Cheapest model tier for every agent."),
            ]),
            model: Input::default(),
            planner: Choice::new(&[
                (
                    "sequential",
                    "Every permitted check runs, in a fixed order.",
                ),
                (
                    "model",
                    "The model picks the next phase and check from the permitted ones.",
                ),
            ]),
            mode: Choice::new(&[
                (
                    DRY_RUN,
                    "Checks and logs commands. Executes nothing and calls no model.",
                ),
                (
                    "live",
                    "Runs commands in the sandbox against the approved scope.",
                ),
            ]),
            report: Input::new("report.md".into()),
        }
    }

    pub fn input(&self, field: Field) -> Option<&Input> {
        match field {
            Field::Objective => Some(&self.objective),
            Field::Roe => Some(&self.roe),
            Field::Model => Some(&self.model),
            Field::Report => Some(&self.report),
            _ => None,
        }
    }

    fn focused_input(&mut self) -> Option<&mut Input> {
        match self.focus {
            Field::Objective => Some(&mut self.objective),
            Field::Roe => Some(&mut self.roe),
            Field::Model => Some(&mut self.model),
            Field::Report => Some(&mut self.report),
            _ => None,
        }
    }

    pub fn choice(&self, field: Field) -> Option<&Choice> {
        match field {
            Field::Profile => Some(&self.profile),
            Field::Planner => Some(&self.planner),
            Field::Mode => Some(&self.mode),
            _ => None,
        }
    }

    fn focused_choice(&mut self) -> Option<&mut Choice> {
        match self.focus {
            Field::Profile => Some(&mut self.profile),
            Field::Planner => Some(&mut self.planner),
            Field::Mode => Some(&mut self.mode),
            _ => None,
        }
    }

    /// The run these settings describe, or the field that still needs a value.
    fn config(&self) -> Result<RunConfig, Field> {
        let text = |field| {
            let value = self.input(field).map_or("", Input::value).trim();
            if value.is_empty() {
                Err(field)
            } else {
                Ok(value.to_owned())
            }
        };
        Ok(RunConfig {
            objective: text(Field::Objective)?,
            roe: text(Field::Roe)?,
            profile: self.profile.value(),
            model: self.model.value().trim().to_owned(),
            planner: self.planner.value(),
            dry_run: self.mode.value() == DRY_RUN,
            report: text(Field::Report)?,
        })
    }
}

/// The run on screen.
pub struct RunView {
    pub run: Run,
    pub dry_run: bool,
    pub report: String,
    pub stopping: bool,
    /// The operator did not confirm the scope.
    pub declined: bool,
    started: Instant,
    /// How long the run took, once it has ended.
    took: Option<Duration>,
    /// Lines scrolled up from the end of the log. Zero follows new output.
    pub scroll: usize,
    /// Height of the log and how far it can scroll, as last drawn.
    pub page: usize,
    pub max_scroll: usize,
}

impl RunView {
    pub fn elapsed(&self) -> Duration {
        self.took.unwrap_or_else(|| self.started.elapsed())
    }

    fn scroll_by(&mut self, lines: isize) {
        self.scroll = self
            .scroll
            .saturating_add_signed(lines)
            .min(self.max_scroll);
    }
}

pub enum Screen {
    Home,
    Setup,
    Run(Box<RunView>),
}

/// What is known about the `nemesis` command.
pub enum Cli {
    Checking(JoinHandle<Option<String>>),
    Found(String),
    Missing,
}

pub struct App {
    nemesis: String,
    /// When the UI came up, which the logo's animation runs from.
    pub opened: Instant,
    pub cli: Cli,
    pub screen: Screen,
    pub form: Form,
    /// A problem to show the operator until the next key.
    pub error: Option<String>,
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
            form: Form::new(roe),
            error: None,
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
        if let Screen::Run(view) = &mut self.screen {
            if let Err(e) = view.run.poll() {
                self.error = Some(format!("Lost track of the run: {e}"));
            }
            if view.run.exit.is_some() && view.took.is_none() {
                view.took = Some(view.started.elapsed());
            }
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
        if matches!(self.screen, Screen::Setup)
            && let Some(input) = self.form.focused_input()
        {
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
        self.error = None;
        let ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        match &mut self.screen {
            Screen::Run(view) if view.run.exit.is_none() => {
                if let Err(e) = on_running_key(view, key, ctrl_c) {
                    self.error = Some(format!("Could not reach the run: {e}"));
                }
            }
            _ if ctrl_c => self.quit = true,
            Screen::Home => match key.code {
                KeyCode::Enter => self.screen = Screen::Setup,
                KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
                _ => {}
            },
            Screen::Setup => self.on_setup_key(key),
            Screen::Run(view) => match key.code {
                KeyCode::Enter | KeyCode::Esc => self.screen = Screen::Setup,
                KeyCode::Char('q') => self.quit = true,
                _ => scroll(view, key.code),
            },
        }
    }

    fn on_setup_key(&mut self, key: KeyEvent) {
        let form = &mut self.form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Down | KeyCode::Tab => form.focus = form.focus.step(true),
            KeyCode::Up | KeyCode::BackTab => form.focus = form.focus.step(false),
            KeyCode::Enter if form.focus == Field::Start => self.start(),
            KeyCode::Enter => form.focus = form.focus.step(true),
            code => {
                if let Some(choice) = form.focused_choice() {
                    match code {
                        KeyCode::Right | KeyCode::Char(' ') => choice.step(true),
                        KeyCode::Left => choice.step(false),
                        _ => {}
                    }
                } else if let Some(input) = form.focused_input() {
                    input.handle_event(&Event::Key(key));
                }
            }
        }
    }

    fn start(&mut self) {
        let config = match self.form.config() {
            Ok(config) => config,
            Err(field) => {
                self.form.focus = field;
                self.error = Some("Fill in this field first.".into());
                return;
            }
        };
        match Run::start(&self.nemesis, &config) {
            Ok(run) => {
                self.screen = Screen::Run(Box::new(RunView {
                    run,
                    dry_run: config.dry_run,
                    report: config.report,
                    stopping: false,
                    declined: false,
                    started: Instant::now(),
                    took: None,
                    scroll: 0,
                    page: 0,
                    max_scroll: 0,
                }));
            }
            Err(e) => {
                self.error = Some(format!(
                    "Could not start '{}': {e}. Activate the virtual environment Nemesis is \
                     installed in, or pass --nemesis.",
                    self.nemesis
                ));
            }
        }
    }
}

fn on_running_key(view: &mut RunView, key: KeyEvent, ctrl_c: bool) -> std::io::Result<()> {
    if ctrl_c {
        if view.stopping {
            return view.run.kill();
        }
        view.stopping = true;
        return view.run.interrupt();
    }
    match key.code {
        KeyCode::Char('y') if view.run.awaiting_confirmation => view.run.answer(true),
        KeyCode::Char('n') | KeyCode::Esc if view.run.awaiting_confirmation => {
            view.declined = true;
            view.run.answer(false)
        }
        code => {
            scroll(view, code);
            Ok(())
        }
    }
}

fn scroll(view: &mut RunView, code: KeyCode) {
    let page = view.page.max(1) as isize;
    match code {
        KeyCode::Up => view.scroll_by(1),
        KeyCode::Down => view.scroll_by(-1),
        KeyCode::PageUp => view.scroll_by(page),
        KeyCode::PageDown => view.scroll_by(-page),
        KeyCode::Home => view.scroll = view.max_scroll,
        KeyCode::End => view.scroll = 0,
        _ => {}
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn press(app: &mut App, code: KeyCode) {
        app.on_event(&Event::Key(KeyEvent::from(code)));
    }

    pub fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn setup(nemesis: &str) -> App {
        let mut app = App::new(nemesis.into(), "roe.yaml".into());
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn opens_on_the_logo_and_enter_leads_to_the_form() {
        let mut app = App::new("nemesis".into(), "roe.yaml".into());
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.screen, Screen::Home));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.screen, Screen::Setup));
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.screen, Screen::Home));
        press(&mut app, KeyCode::Char('q'));
        assert!(app.quit);
    }

    #[test]
    fn a_run_is_dry_unless_the_operator_changes_it() {
        let mut app = setup("nemesis");
        type_text(&mut app, "웹 점검");
        assert!(app.form.config().unwrap().dry_run);
        app.form.focus = Field::Mode;
        press(&mut app, KeyCode::Right);
        let config = app.form.config().unwrap();
        assert!(!config.dry_run);
        assert_eq!(config.objective, "웹 점검");
    }

    #[test]
    fn start_moves_to_the_field_that_is_missing() {
        let mut app = setup("nemesis");
        app.form.focus = Field::Start;
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.form.focus, Field::Objective);
        assert!(app.error.is_some());
        assert!(matches!(app.screen, Screen::Setup));
    }

    #[test]
    fn a_missing_cli_is_explained() {
        let mut app = setup("/no/such/nemesis");
        type_text(&mut app, "x");
        app.form.focus = Field::Start;
        press(&mut app, KeyCode::Enter);
        assert!(app.error.unwrap().contains("/no/such/nemesis"));
    }

    #[test]
    fn a_pasted_line_break_does_not_submit() {
        let mut app = setup("nemesis");
        app.on_event(&Event::Paste("map\nthe tier\n".into()));
        assert_eq!(app.form.objective.value(), "map the tier");
        assert_eq!(app.form.focus, Field::Objective);
    }
}
