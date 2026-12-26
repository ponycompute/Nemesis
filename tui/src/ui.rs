//! Draws the screens.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::{App, Cli, DRY_RUN, Field, Form, RunView, Screen};
use crate::logo;

/// The logo's red, from the 256-color palette because not every terminal has true color.
pub const RED: Color = Color::Indexed(160);
/// Width of the label column on the setup screen.
const LABELS: u16 = 14;

/// The keys that work right now: the key and what it does.
type Hints = &'static [(&'static str, &'static str)];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let [top, body, bottom] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(frame.area());
    header(frame, top, app);
    let hints: Hints = match &mut app.screen {
        Screen::Home => {
            home(frame, body, app.opened.elapsed());
            &[("↵", "New engagement"), ("q", "Quit")]
        }
        Screen::Setup => {
            setup(frame, body, &app.form, app.error.as_deref());
            &[
                ("↑↓", "Navigate"),
                ("←→", "Change"),
                ("↵", "Next"),
                ("esc", "Back"),
            ]
        }
        Screen::Run(view) => run(frame, body, view, app.error.as_deref()),
    };
    footer(frame, bottom, hints);
}

fn header(frame: &mut Frame, area: Rect, app: &App) {
    let block = Block::new()
        .borders(Borders::TOP | Borders::BOTTOM)
        .border_style(Style::new().dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let engine = match &app.cli {
        Cli::Checking(_) => "Engine …".dim(),
        Cli::Found(version) => format!("Engine v{version}").dim(),
        Cli::Missing => "Engine not found".fg(RED),
    };
    let title = Line::from(vec![" ▶ ".fg(RED), "Nemesis".bold(), "  │  ".dim(), engine]);
    frame.render_widget(title, inner);
    if let Screen::Run(view) = &app.screen {
        let seconds = view.elapsed().as_secs();
        let mode = if view.dry_run {
            DRY_RUN.into()
        } else {
            "live".fg(RED).bold()
        };
        let time = format!("  {}:{:02} ", seconds / 60, seconds % 60);
        let dot = if view.run.exit.is_none() {
            "● ".fg(RED)
        } else {
            "● ".dim()
        };
        frame.render_widget(
            Line::from(vec![dot, mode, time.into()]).right_aligned(),
            inner,
        );
    }
}

fn footer(frame: &mut Frame, area: Rect, hints: Hints) {
    let block = Block::new()
        .borders(Borders::TOP)
        .border_style(Style::new().dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let keys = hints
        .iter()
        .flat_map(|(key, does)| [format!(" [{key}]").fg(RED), format!(" {does}  ").into()]);
    let keys = Line::from(keys.collect::<Vec<_>>());
    let version = Line::from(concat!("│  Nemesis TUI v", env!("CARGO_PKG_VERSION"), " ").dim());
    if keys.width() + version.width() < usize::from(inner.width) {
        frame.render_widget(version.right_aligned(), inner);
    }
    frame.render_widget(keys, inner);
}

fn home(frame: &mut Frame, area: Rect, since: Duration) {
    let (lines, width) = match logo::fitting(area.width, area.height) {
        Some(logo) => (logo.lines(since), logo.width),
        None => (
            vec![Line::from(vec!["✦ ".fg(RED), "N E M E S I S".bold()])],
            15,
        ),
    };
    let height = lines.len() as u16;
    let middle = area.centered(Constraint::Length(width), Constraint::Length(height));
    frame.render_widget(Paragraph::new(lines), middle);
}

fn label(field: Field) -> &'static str {
    match field {
        Field::Objective => "Objective",
        Field::Roe => "RoE file",
        Field::Profile => "Profile",
        Field::Model => "Model",
        Field::Planner => "Planner",
        Field::Mode => "Mode",
        Field::Report => "Report file",
        Field::Start => "",
    }
}

fn help(form: &Form) -> &'static str {
    match form.focus {
        Field::Objective => "What the engagement should accomplish.",
        Field::Roe => "Rules of Engagement: the targets you are authorized to test.",
        Field::Model => {
            "One LiteLLM model for every agent, such as ollama_chat/qwen3. \
             Leave empty to use NEMESIS_MODEL if it is set, or else the profile's models."
        }
        Field::Report => "Replaced if it exists. The full record is saved next to it as .json.",
        Field::Start => "You will see the approved scope and confirm it before anything runs.",
        field => form.choice(field).map_or("", |choice| choice.help()),
    }
}

fn setup(frame: &mut Frame, area: Rect, form: &Form, error: Option<&str>) {
    let block = Block::bordered()
        .title(" New engagement ")
        .border_style(Style::new().dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let rows = Layout::vertical([Constraint::Length(1); Field::ALL.len()]).split(inner);
    for (field, row) in Field::ALL.into_iter().zip(rows.iter()) {
        setting(frame, *row, form, field);
    }

    let used = Field::ALL.len() as u16 + 1;
    let below = Rect {
        x: inner.x + 1,
        y: inner.y + used.min(inner.height),
        width: inner.width.saturating_sub(2),
        height: inner.height.saturating_sub(used),
    };
    let note = error.map_or_else(|| Text::from(help(form)).dim(), |e| Text::from(e).fg(RED));
    frame.render_widget(Paragraph::new(note).wrap(Wrap { trim: true }), below);
}

fn setting(frame: &mut Frame, row: Rect, form: &Form, field: Field) {
    let focused = form.focus == field;
    let [name, value] =
        Layout::horizontal([Constraint::Length(LABELS), Constraint::Min(0)]).areas(row);
    let marker = if focused { "▸ ".fg(RED) } else { "  ".into() };
    let style = if focused {
        Style::new().bold()
    } else {
        Style::new().dim()
    };
    frame.render_widget(
        Line::from(vec![marker, Span::styled(label(field), style)]),
        name,
    );

    if let Some(input) = form.input(field) {
        let width = usize::from(value.width.saturating_sub(1));
        let scroll = input.visual_scroll(width);
        frame.render_widget(
            Paragraph::new(input.value()).scroll((0, scroll as u16)),
            value,
        );
        if focused && value.width > 0 {
            let column = input.visual_cursor().saturating_sub(scroll) as u16;
            frame.set_cursor_position((value.x + column.min(value.width - 1), value.y));
        }
    } else if let Some(choice) = form.choice(field) {
        let live = field == Field::Mode && choice.value() != DRY_RUN;
        let text = if live {
            choice.value().fg(RED).bold()
        } else {
            choice.value().into()
        };
        let line = if focused {
            Line::from(vec!["◂ ".dim(), text, " ▸".dim()])
        } else {
            Line::from(text)
        };
        frame.render_widget(line, value);
    } else {
        let style = if focused {
            Style::new().fg(RED).reversed().bold()
        } else {
            Style::new()
        };
        frame.render_widget(Line::from(Span::styled(" Start ", style)), value);
    }
}

/// Draws the run and returns the key hints that go with its state.
fn run(frame: &mut Frame, area: Rect, view: &mut RunView, error: Option<&str>) -> Hints {
    let (status, hints) = status(view);
    let status = error.map_or(status, |e| Line::from(e.to_owned().fg(RED)));
    let status = Paragraph::new(status).wrap(Wrap { trim: true });
    let [top, log] = Layout::vertical([
        Constraint::Length(status.line_count(area.width.saturating_sub(2)) as u16 + 1),
        Constraint::Min(0),
    ])
    .areas(area);
    frame.render_widget(
        status,
        Rect {
            x: top.x + 1,
            width: top.width.saturating_sub(2),
            ..top
        },
    );

    let block = Block::bordered()
        .title(" Log ")
        .border_style(Style::new().dim());
    let inner = block.inner(log);
    let lines: Vec<Line> = view
        .run
        .lines
        .iter()
        .map(|l| Line::from(l.as_str()))
        .collect();
    let text = Paragraph::new(lines).wrap(Wrap { trim: false });
    let total = text.line_count(inner.width);
    view.page = usize::from(inner.height);
    view.max_scroll = total.saturating_sub(view.page);
    view.scroll = view.scroll.min(view.max_scroll);
    let from_top = u16::try_from(view.max_scroll - view.scroll).unwrap_or(u16::MAX);
    frame.render_widget(text.scroll((from_top, 0)).block(block), log);
    hints
}

fn status(view: &RunView) -> (Line<'static>, Hints) {
    const DONE: Hints = &[("↵", "New engagement"), ("↑↓", "Scroll"), ("q", "Quit")];
    let strong = Modifier::BOLD;
    if let Some(exit) = view.run.exit {
        let line = if exit.success() {
            Line::from(format!("✓ Finished. Report: {}", view.report)).add_modifier(strong)
        } else if view.declined {
            Line::from("Cancelled. Nothing was run.")
        } else if view.stopping {
            Line::from(
                "Stopped. Results are saved only when a run finishes, so there is no report.",
            )
        } else {
            let code = exit
                .code()
                .map_or_else(|| exit.to_string(), |c| format!("exit code {c}"));
            Line::from(format!("Did not finish ({code}). The log says why.")).fg(RED)
        };
        (line, DONE)
    } else if view.stopping {
        (
            Line::from("Stopping…"),
            &[(
                "ctrl-c",
                "Force stop, leaving the sandbox's network access open",
            )],
        )
    } else if view.run.awaiting_confirmation {
        let question = "Are you authorized to test the scope below, and do you accept these rules?";
        (
            Line::from(question).fg(RED).add_modifier(strong),
            &[("y", "Yes, start"), ("n", "No, cancel"), ("↑↓", "Scroll")],
        )
    } else {
        (
            Line::from("Running…"),
            &[("↑↓", "Scroll"), ("ctrl-c", "Stop")],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::time::Instant;

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal.backend().to_string()
    }

    fn app() -> App {
        App::new("nemesis".into(), "roe.yaml".into())
    }

    #[test]
    fn home_shows_the_largest_logo_or_the_name_when_there_is_no_room() {
        let mut app = app();
        app.opened = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        for (width, height) in [(160, 40), (120, 30), (80, 24)] {
            assert!(screen(&mut app, width, height).contains('█'));
        }
        let small = screen(&mut app, 40, 10);
        assert!(
            small.contains("N E M E S I S") && !small.contains('█'),
            "{small}"
        );
    }

    #[test]
    fn setup_shows_every_setting() {
        let mut app = app();
        app.screen = Screen::Setup;
        let shown = screen(&mut app, 80, 24);
        for text in [
            "Objective",
            "roe.yaml",
            "eco",
            "Model",
            "sequential",
            "dry run",
            "Start",
        ] {
            assert!(shown.contains(text), "{text} is missing:\n{shown}");
        }
    }

    #[test]
    fn survives_any_terminal_size() {
        let mut app = app();
        for (width, height) in [(1, 1), (10, 3), (15, 5), (300, 100)] {
            app.screen = Screen::Home;
            screen(&mut app, width, height);
            app.screen = Screen::Setup;
            screen(&mut app, width, height);
        }
    }
}
