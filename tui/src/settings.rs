//! The settings a run starts with, and the keys that change them.

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent};
use tui_input::Input;
use tui_input::backend::crossterm::EventHandler;

use crate::engine::RunConfig;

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
    Roe,
    Mode,
    Planner,
    Profile,
    Model,
    Report,
}

impl Field {
    pub const ALL: [Self; 6] = [
        Self::Roe,
        Self::Mode,
        Self::Planner,
        Self::Profile,
        Self::Model,
        Self::Report,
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

pub struct Settings {
    pub focus: Field,
    pub roe: Input,
    pub mode: Choice,
    pub planner: Choice,
    pub profile: Choice,
    pub model: Input,
    pub report: Input,
}

impl Settings {
    pub fn new(roe: String) -> Self {
        Self {
            focus: Field::Roe,
            roe: Input::new(roe),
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
            planner: Choice::new(&[
                (
                    "model",
                    "The model picks the next phase and check from the permitted ones. Your messages guide it.",
                ),
                (
                    "sequential",
                    "Every permitted check runs, in a fixed order.",
                ),
            ]),
            profile: Choice::new(&[
                (
                    "eco",
                    "Cheapest model tier for recon, strongest for every other agent.",
                ),
                ("max", "Strongest model tier for every agent."),
                ("test", "Cheapest model tier for every agent."),
            ]),
            model: Input::default(),
            report: Input::new("report.md".into()),
        }
    }

    pub fn input(&self, field: Field) -> Option<&Input> {
        match field {
            Field::Roe => Some(&self.roe),
            Field::Model => Some(&self.model),
            Field::Report => Some(&self.report),
            _ => None,
        }
    }

    pub fn focused_input(&mut self) -> Option<&mut Input> {
        match self.focus {
            Field::Roe => Some(&mut self.roe),
            Field::Model => Some(&mut self.model),
            Field::Report => Some(&mut self.report),
            _ => None,
        }
    }

    pub fn choice(&self, field: Field) -> Option<&Choice> {
        match field {
            Field::Mode => Some(&self.mode),
            Field::Planner => Some(&self.planner),
            Field::Profile => Some(&self.profile),
            _ => None,
        }
    }

    fn focused_choice(&mut self) -> Option<&mut Choice> {
        match self.focus {
            Field::Mode => Some(&mut self.mode),
            Field::Planner => Some(&mut self.planner),
            Field::Profile => Some(&mut self.profile),
            _ => None,
        }
    }

    /// Handles a key. Returns true when the operator is done with the settings.
    pub fn on_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => return true,
            KeyCode::Down | KeyCode::Tab => self.focus = self.focus.step(true),
            KeyCode::Up | KeyCode::BackTab => self.focus = self.focus.step(false),
            code => {
                if let Some(choice) = self.focused_choice() {
                    match code {
                        KeyCode::Right | KeyCode::Char(' ') => choice.step(true),
                        KeyCode::Left => choice.step(false),
                        _ => {}
                    }
                } else if let Some(input) = self.focused_input() {
                    input.handle_event(&Event::Key(key));
                }
            }
        }
        false
    }

    /// The run these settings describe, or what is missing. Moves to the missing field.
    pub fn config(&mut self, objective: &str) -> Result<RunConfig, &'static str> {
        let [roe, model, report] =
            [&self.roe, &self.model, &self.report].map(|input| input.value().trim().to_owned());
        if roe.is_empty() {
            self.focus = Field::Roe;
            return Err("Name the file with your Rules of Engagement first.");
        }
        if report.is_empty() {
            self.focus = Field::Report;
            return Err("Name a file for the report first.");
        }
        Ok(RunConfig {
            objective: objective.to_owned(),
            roe,
            profile: self.profile.value(),
            model,
            planner: self.planner.value(),
            dry_run: self.mode.value() == DRY_RUN,
            report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_is_dry_unless_the_operator_changes_it() {
        let mut settings = Settings::new("roe.yaml".into());
        assert!(settings.config("x").unwrap().dry_run);
        settings.focus = Field::Mode;
        assert!(!settings.on_key(KeyCode::Right.into()));
        assert!(!settings.config("x").unwrap().dry_run);
    }

    #[test]
    fn missing_values_are_named() {
        let mut settings = Settings::new("roe.yaml".into());
        settings.report = Input::default();
        assert!(settings.config("x").is_err());
        assert_eq!(settings.focus, Field::Report);
    }
}
