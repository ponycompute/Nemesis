//! Draws the screens.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph, Wrap};
use textwrap::Options;
use tui_input::Input;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{App, Chat, Cli, Screen};
use crate::engine::{Scope, printable};
use crate::logo;
use crate::settings::{DRY_RUN, Field, Settings};
use crate::transcript::{Card, Check, Entry, Transcript};

/// The logo's red, from the 256-color palette because not every terminal has true color.
pub const RED: Color = Color::Indexed(160);
/// For borders. The terminal's own dark gray is invisible in some themes.
const GRAY: Color = Color::Indexed(240);
/// Behind what the operator typed.
const SHADE: Color = Color::Indexed(235);
/// Width of the label column in the settings.
const LABELS: u16 = 14;
/// Lines of an agent's text on a collapsed card, and of a command's output on an open one.
const TEXT_LINES: usize = 4;
const OUTPUT_LINES: usize = 12;

/// The keys that work right now: the key and what it does.
type Hints = &'static [(&'static str, &'static str)];

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let notice = app.notice.as_ref().map(|(text, problem)| {
        let style = if *problem {
            Style::new().fg(RED)
        } else {
            Style::new()
        };
        let width = usize::from(area.width.saturating_sub(2)).max(1);
        wrapped(text, width, " ", " ", style)
    });
    let notice = notice.unwrap_or_default();
    let rows = if matches!(app.screen, Screen::Chat(_)) {
        2
    } else {
        1
    };
    let [top, body, note, status, prompt, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(notice.len() as u16),
        Constraint::Length(rows),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .areas(area);
    header(frame, top, app);
    frame.render_widget(Paragraph::new(notice), note);
    let spinner = spinner(app.opened.elapsed());
    let label = label(app);
    let hints: Hints = match &mut app.screen {
        Screen::Home => {
            home(frame, body, app.opened.elapsed());
            frame.render_widget(upcoming(&app.settings), status);
            prompt_box(
                frame,
                prompt,
                &app.prompt,
                "What should the engagement find out?",
                label,
            );
            &[
                ("Enter", "start"),
                ("Tab", "settings"),
                ("/help", "commands"),
                ("^C", "quit"),
            ]
        }
        Screen::Settings => {
            settings(frame, body, &app.settings);
            frame.render_widget(upcoming(&app.settings), status);
            &[("↑↓", "navigate"), ("←→", "change"), ("Enter", "done")]
        }
        Screen::Chat(chat) => {
            conversation(frame, body, chat, spinner);
            standing(frame, status, chat);
            if chat.run.exit.is_none() && chat.transcript.question().is_some() {
                decision(frame, prompt, label);
                &[("y", "yes"), ("n", "no"), ("↑↓", "scroll"), ("^C", "stop")]
            } else if chat.stopping && chat.is_active() {
                prompt_box(frame, prompt, &app.prompt, "Stopping…", label);
                &[(
                    "^C",
                    "force stop, leaving the sandbox's network access open",
                )]
            } else if chat.is_active() {
                prompt_box(
                    frame,
                    prompt,
                    &app.prompt,
                    "Message the orchestrator…",
                    label,
                );
                &[
                    ("Enter", "send"),
                    ("^O", "details"),
                    ("↑↓", "scroll"),
                    ("/finish", "report now"),
                    ("^C", "stop"),
                ]
            } else {
                prompt_box(
                    frame,
                    prompt,
                    &app.prompt,
                    "Ask about the results, or /new…",
                    label,
                );
                &[
                    ("Enter", "send"),
                    ("^O", "details"),
                    ("↑↓", "scroll"),
                    ("/new", "restart"),
                    ("^C", "quit"),
                ]
            }
        }
    };
    footer(frame, bottom, hints);
}

fn header(frame: &mut Frame, area: Rect, app: &App) {
    let engine = match &app.cli {
        Cli::Checking(_) => "engine … ".dim(),
        Cli::Found(version) => format!("engine {version} ").dim(),
        Cli::Missing => "engine not found ".fg(RED),
    };
    let about = match &app.screen {
        Screen::Chat(chat) => {
            let scope = chat.transcript.scope.as_ref();
            scope.map_or("", |scope| scope.engagement.as_str())
        }
        _ => "authorized security testing",
    };
    let title = Line::from(vec![
        " Nemesis".bold(),
        format!("  {}", printable(about)).dim(),
    ]);
    let line = spread(title, engine.into(), usize::from(area.width));
    frame.render_widget(line, area);
}

/// What sits on the prompt's border: the models in use, and whether commands run for real.
fn label(app: &App) -> Line<'static> {
    let model = app.settings.model.value().trim();
    let configured = if model.is_empty() {
        app.settings.profile.value()
    } else {
        model
    };
    let (model, plan, dry_run) = match &app.screen {
        Screen::Chat(chat) => {
            let scope = chat.transcript.scope.as_ref();
            let model = scope.map(|scope| scope.model.trim());
            (
                model.filter(|m| !m.is_empty()).unwrap_or(configured),
                scope.is_some_and(|scope| scope.chatgpt) && !chat.dry_run,
                chat.dry_run,
            )
        }
        _ => (configured, false, app.settings.mode.value() == DRY_RUN),
    };
    let plan = if plan { "Using ChatGPT plan · " } else { "" };
    Line::from(vec![
        format!(" {} · {plan}", printable(model)).dim(),
        mode(dry_run),
        " ".into(),
    ])
    .fg(Color::Reset) // not the border's color
}

fn footer(frame: &mut Frame, area: Rect, hints: Hints) {
    let mut line = vec![" ".into()];
    for (i, (key, does)) in hints.iter().enumerate() {
        if i > 0 {
            line.push(" │ ".dim());
        }
        line.extend([key.bold(), format!(":{does}").dim()]);
    }
    frame.render_widget(Line::from(line), area);
}

fn mode(dry_run: bool) -> Span<'static> {
    if dry_run {
        DRY_RUN.into()
    } else {
        "live".fg(RED).bold()
    }
}

fn clock(time: Duration) -> String {
    format!("{}:{:02}", time.as_secs() / 60, time.as_secs() % 60)
}

fn spinner(time: Duration) -> char {
    const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    FRAMES[(time.as_millis() / 100) as usize % FRAMES.len()]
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

/// What the next run will use.
fn upcoming(settings: &Settings) -> Line<'static> {
    Line::from(vec![
        " Rules ".dim(),
        settings.roe.value().to_owned().into(),
        "  │  Planner ".dim(),
        settings.planner.value().into(),
        "  │  Report ".dim(),
        settings.report.value().to_owned().into(),
    ])
}

/// The rules in force and the evidence so far. Always on screen during a run.
fn standing(frame: &mut Frame, area: Rect, chat: &Chat) {
    let width = usize::from(area.width);
    let turn = Line::from(format!("[run: {}] ", clock(chat.elapsed())).dim());
    let lines = match &chat.transcript.scope {
        Some(scope) => {
            let limits = limits(scope, chat.transcript.severities());
            vec![
                targets(scope, width.saturating_sub(1)),
                spread(limits, turn, width),
            ]
        }
        None => vec![
            Line::default(),
            spread(" Loading the rules…".dim().into(), turn, width),
        ],
    };
    frame.render_widget(Paragraph::new(lines), area);
}

fn targets(scope: &Scope, width: usize) -> Line<'static> {
    let mut line = Line::from(vec![" Scope ".dim(), scope.in_scope.join(", ").into()]);
    if !scope.out_of_scope.is_empty() {
        // A long scope must not push the exclusions off the screen.
        let excluded = vec!["  │  Excluded ".dim(), scope.out_of_scope.join(", ").into()];
        let excluded = clipped(excluded.into(), width / 2);
        line = clipped(line, width.saturating_sub(excluded.width()));
        line.extend(excluded);
    }
    clipped(line, width)
}

fn limits(scope: &Scope, evidence: Vec<(&'static str, usize)>) -> Line<'static> {
    let mut line = vec![" Evidence ".dim()];
    if evidence.is_empty() {
        line.push("none yet".into());
    }
    for (i, (severity, count)) in evidence.into_iter().enumerate() {
        let gap = if i > 0 { "  " } else { "" };
        line.push(Span::styled(
            format!("{gap}{count} {severity}"),
            severity_style(severity),
        ));
    }
    line.extend([
        "  │  Exploitation ".dim(),
        if scope.allow_exploitation {
            "allowed".fg(RED)
        } else {
            "off".into()
        },
        "  │  Intensity ".dim(),
        format!("≤{}", scope.max_intrusiveness).into(),
    ]);
    Line::from(line)
}

fn severity_style(severity: &str) -> Style {
    match severity {
        "critical" | "high" => Style::new().fg(RED).bold(),
        "medium" => Style::new().fg(Color::Yellow),
        "low" => Style::new().fg(Color::Cyan),
        _ => Style::new().dim(),
    }
}

fn prompt_box(
    frame: &mut Frame,
    area: Rect,
    input: &Input,
    placeholder: &'static str,
    label: Line<'static>,
) {
    let inner = framed(frame, area, Style::new().fg(GRAY), label);
    let [mark, text] = Layout::horizontal([Constraint::Length(3), Constraint::Min(0)]).areas(inner);
    frame.render_widget(" ❯ ".fg(RED), mark);
    if input.value().is_empty() {
        frame.render_widget(placeholder.dim(), text);
    }
    text_input(frame, text, input, true);
}

/// Stands in for the prompt while a yes or no is due, so that nothing typed is lost in it.
fn decision(frame: &mut Frame, area: Rect, label: Line<'static>) {
    let inner = framed(frame, area, Style::new().fg(RED), label);
    let line = vec![
        " ❯ ".fg(RED),
        "Your decision:  ".bold(),
        "y".fg(RED).bold(),
        " yes   ".into(),
        "n".fg(RED).bold(),
        " no".into(),
    ];
    frame.render_widget(Line::from(line), inner);
}

fn framed(frame: &mut Frame, area: Rect, style: Style, label: Line<'static>) -> Rect {
    let block = Block::bordered()
        .border_style(style)
        .title_bottom(label.right_aligned());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

fn text_input(frame: &mut Frame, area: Rect, input: &Input, focused: bool) {
    let scroll = input.visual_scroll(usize::from(area.width.saturating_sub(1)));
    let text = Paragraph::new(input.value()).scroll((0, scroll as u16));
    if !input.value().is_empty() {
        frame.render_widget(text, area);
    }
    if focused && area.width > 0 && area.height > 0 {
        let column = input.visual_cursor().saturating_sub(scroll) as u16;
        frame.set_cursor_position((area.x + column.min(area.width - 1), area.y));
    }
}

fn settings(frame: &mut Frame, area: Rect, settings: &Settings) {
    let block = Block::bordered()
        .title(" Settings ")
        .border_style(Style::new().dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let rows = Layout::vertical([Constraint::Length(1); Field::ALL.len()]).split(inner);
    for (field, row) in Field::ALL.into_iter().zip(rows.iter()) {
        setting(frame, *row, settings, field);
    }
    let used = Field::ALL.len() as u16 + 1;
    let below = Rect {
        x: inner.x + 1,
        y: inner.y + used.min(inner.height),
        width: inner.width.saturating_sub(2),
        height: inner.height.saturating_sub(used),
    };
    let help = match settings.focus {
        Field::Roe => "Rules of Engagement: the targets you are authorized to test.",
        Field::Model => {
            "One model for every agent. Leave empty to use NEMESIS_MODEL if it is set, or else \
             the profile's models."
        }
        Field::Report => "Replaced if it exists. The full record is saved next to it as .json.",
        field => settings.choice(field).map_or("", |choice| choice.help()),
    };
    frame.render_widget(
        Paragraph::new(Text::from(help).dim()).wrap(Wrap { trim: true }),
        below,
    );
}

fn setting(frame: &mut Frame, row: Rect, settings: &Settings, field: Field) {
    let label = match field {
        Field::Roe => "RoE file",
        Field::Mode => "Mode",
        Field::Planner => "Planner",
        Field::Profile => "Profile",
        Field::Model => "Model",
        Field::Report => "Report file",
    };
    let focused = settings.focus == field;
    let [name, value] =
        Layout::horizontal([Constraint::Length(LABELS), Constraint::Min(0)]).areas(row);
    let marker = if focused { "▸ ".fg(RED) } else { "  ".into() };
    let style = if focused {
        Style::new().bold()
    } else {
        Style::new().dim()
    };
    frame.render_widget(Line::from(vec![marker, Span::styled(label, style)]), name);

    if let Some(input) = settings.input(field) {
        text_input(frame, value, input, focused);
    } else if let Some(choice) = settings.choice(field) {
        let text = match field {
            Field::Mode => mode(choice.value() == DRY_RUN),
            _ => choice.value().into(),
        };
        let line = if focused {
            vec!["◂ ".dim(), text, " ▸".dim()]
        } else {
            vec![text]
        };
        frame.render_widget(Line::from(line), value);
    }
}

fn conversation(frame: &mut Frame, area: Rect, chat: &mut Chat, spinner: char) {
    let width = usize::from(area.width.saturating_sub(1)).max(1);
    let lines = transcript_lines(&chat.transcript, width, chat.expanded, spinner);
    chat.page = usize::from(area.height);
    chat.max_scroll = lines.len().saturating_sub(chat.page);
    chat.scroll = chat.scroll.min(chat.max_scroll);
    let first = chat.max_scroll - chat.scroll;
    let shown: Vec<Line> = lines.into_iter().skip(first).take(chat.page).collect();
    frame.render_widget(Paragraph::new(shown), area);
}

fn transcript_lines(
    transcript: &Transcript,
    width: usize,
    expanded: bool,
    spinner: char,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for entry in &transcript.entries {
        match entry {
            Entry::Operator(text) => {
                // A shaded box across the whole width, so that the turns stand out.
                let shade = Style::new().bg(SHADE);
                let text = marked(
                    text,
                    width.saturating_sub(1),
                    " ❯ ".fg(RED),
                    Style::new().bold(),
                );
                let blank = std::iter::once(Line::default());
                for line in blank.clone().chain(text).chain(blank) {
                    lines.push(spread(line, Line::default(), width).patch_style(shade));
                }
            }
            Entry::Orchestrator(text) => {
                lines.extend(marked(text, width, "   ".into(), Style::new()));
            }
            Entry::Card(card) => {
                let thinking = matches!(&transcript.thinking, Some((a, _)) if *a == card.agent);
                lines.extend(card_lines(card, width, expanded, spinner, thinking));
            }
            Entry::Scope(scope) => lines.extend(scope_lines(scope, width)),
            Entry::Question { text, answer, .. } => {
                let state = match answer {
                    Some(true) => "[yes]".fg(Color::Green),
                    Some(false) => "[no]".fg(RED),
                    None => "[waiting for you]".fg(RED).bold(),
                };
                let mut text = marked(
                    text,
                    width.saturating_sub(state.width() + 1),
                    " ◆ ".fg(RED),
                    Style::new().bold(),
                );
                let first = spread(text.remove(0), state.into(), width);
                lines.push(first);
                lines.extend(text);
            }
            Entry::Note(text, problem) => {
                let style = if *problem {
                    Style::new().fg(RED)
                } else {
                    Style::new().dim()
                };
                lines.extend(wrapped(text, width, " ◆ ", "   ", style));
            }
        }
        lines.push(Line::default());
    }
    if let Some((agent, since)) = &transcript.thinking
        && agent == "orchestrator"
    {
        let text = format!(" {spinner} Thinking  {}", clock(since.elapsed()));
        lines.push(text.dim().into());
    }
    lines.into_iter().map(|line| clipped(line, width)).collect()
}

fn scope_lines(scope: &Scope, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        " ◆ ".fg(RED),
        "Rules of Engagement  ".bold(),
        printable(&scope.engagement).into(),
    ])];
    let exploitation = if scope.allow_exploitation {
        "allowed"
    } else {
        "off"
    };
    let rows = [
        ("In scope", scope.in_scope.join(", ")),
        ("Excluded", scope.out_of_scope.join(", ")),
        (
            "Limits",
            format!(
                "exploitation {exploitation}, intensity up to {}",
                scope.max_intrusiveness
            ),
        ),
        ("Operator", scope.operator.clone()),
        ("Model", scope.model.clone()),
        ("Notes", scope.notes.trim().to_owned()),
    ];
    for (name, value) in rows.iter().filter(|(_, value)| !value.is_empty()) {
        for (i, line) in wrapped(value, width.saturating_sub(13).max(1), "", "", Style::new())
            .into_iter()
            .enumerate()
        {
            let name = if i == 0 { name } else { "" };
            let mut spans = vec![" │ ".dim(), format!("{name:<10}").dim()];
            spans.extend(line.spans);
            lines.push(spans.into());
        }
    }
    lines
}

fn agent_name(agent: &str) -> &str {
    match agent {
        "recon" => "Recon",
        "exploit" => "Exploit",
        "post_exploit" => "Post-exploit",
        "reporter" => "Report",
        other => other,
    }
}

/// An agent's work: its state, a row for each check, the evidence, and what it concluded.
fn card_lines(
    card: &Card,
    width: usize,
    expanded: bool,
    spinner: char,
    thinking: bool,
) -> Vec<Line<'static>> {
    let (mark, state) = match card.took {
        None => (format!(" {spinner} ").fg(RED), "running".fg(RED)),
        Some(_) if card.cut_short => (" ◆ ".dim(), "stopped".dim()),
        Some(_) => (" ◆ ".fg(Color::Green), "done".fg(Color::Green)),
    };
    let time = clock(card.took.unwrap_or(card.started.elapsed()));
    let state = vec!["[".dim(), state, format!(" {time}]").dim()];
    let mut title = vec![mark, agent_name(&card.agent).to_owned().bold()];
    if !expanded {
        title.push(format!("  {}", card.reason).dim());
    }
    let mut lines = vec![spread(title.into(), state.into(), width)];
    if expanded && !card.reason.is_empty() {
        lines.extend(wrapped(
            &card.reason,
            width,
            "   ",
            "   ",
            Style::new().dim(),
        ));
    }
    for check in &card.checks {
        lines.extend(check_lines(check, width, expanded, spinner));
    }
    for finding in &card.findings {
        let style = severity_style(&finding.severity);
        lines.push(Line::from(vec![
            Span::styled(" │ ", style),
            Span::styled(format!("{} ", finding.severity.to_uppercase()), style),
            finding.title.clone().into(),
            format!("  {}", finding.target).dim(),
        ]));
    }
    let text = card.text.trim();
    if !text.is_empty() {
        let mut said = marked(text, width, "   ".into(), Style::new());
        let whole = expanded || card.agent == "reporter";
        if !whole && said.len() > TEXT_LINES + 1 {
            let more = said.len() - TEXT_LINES;
            said.truncate(TEXT_LINES);
            said.push(format!("   … {more} more lines (^O)").dim().into());
        }
        lines.extend(said);
    } else if thinking {
        lines.push(format!("   {spinner} Thinking").dim().into());
    }
    lines
}

fn check_lines(check: &Check, width: usize, expanded: bool, spinner: char) -> Vec<Line<'static>> {
    let time = |time| format!(" {}]", clock(time)).dim();
    let (color, state) = match &check.result {
        None => (
            RED,
            vec![
                format!("[{spinner} running").fg(RED),
                time(check.started.elapsed()),
            ],
        ),
        Some(r) if !r.allowed => (Color::Yellow, vec!["[blocked]".fg(Color::Yellow)]),
        Some(r) if r.completed => (
            Color::Green,
            vec!["[".dim(), "done".fg(Color::Green), time(r.took)],
        ),
        Some(_) => (GRAY, vec!["[not completed]".dim()]),
    };
    let bar = || Span::styled(" │ ", Style::new().fg(color));
    let mut title = vec![
        bar(),
        check.tool.clone().into(),
        format!("  {}", check.target).dim(),
    ];
    if let Some(result) = check.result.as_ref().filter(|r| !r.completed) {
        title.push(format!("  {}", result.text).dim());
    }
    let mut lines = vec![spread(title.into(), state.into(), width)];
    if !expanded {
        return lines;
    }
    let room = width.saturating_sub(3).max(1);
    let mut details = wrapped(&check.why, room, "  ", "  ", Style::new().dim());
    details.extend(wrapped(&check.command, room, "  $ ", "    ", Style::new()));
    if let Some(result) = &check.result {
        let hidden = result.output.len().saturating_sub(OUTPUT_LINES);
        if hidden > 0 {
            details.push(
                format!("  … {hidden} earlier lines, in the record")
                    .dim()
                    .into(),
            );
        }
        details.extend(
            result.output[hidden..]
                .iter()
                .map(|l| format!("  {l}").dim().into()),
        );
    }
    for mut line in details {
        line.spans.insert(0, bar());
        lines.push(line);
    }
    lines
}

/// Text from a model, with its Markdown headings and emphasis turned into styles.
fn prose(text: &str, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let paragraph = printable(paragraph).replace("**", "");
        let heading = paragraph.trim_start_matches('#');
        if heading.len() < paragraph.len() && heading.starts_with(' ') {
            lines.extend(wrapped(heading.trim(), width, "", "", Style::new().bold()));
        } else {
            let indent = paragraph.len() - paragraph.trim_start().len();
            let item = paragraph.trim_start().starts_with(['-', '*']);
            let rest = " ".repeat((indent + if item { 2 } else { 0 }).min(width / 2));
            lines.extend(wrapped(&paragraph, width, "", &rest, Style::new()));
        }
    }
    lines
}

/// Text whose first line starts with a mark, and whose other lines line up below it.
fn marked(text: &str, width: usize, mark: Span<'static>, style: Style) -> Vec<Line<'static>> {
    let indent = mark.width();
    let mut lines = prose(text, width.saturating_sub(indent).max(1));
    if lines.is_empty() {
        lines.push(Line::default());
    }
    for (i, line) in lines.iter_mut().enumerate() {
        for span in &mut line.spans {
            span.style = style.patch(span.style);
        }
        line.spans.insert(
            0,
            if i == 0 {
                mark.clone()
            } else {
                " ".repeat(indent).into()
            },
        );
    }
    lines
}

fn wrapped(text: &str, width: usize, first: &str, rest: &str, style: Style) -> Vec<Line<'static>> {
    let options = Options::new(width.max(1))
        .initial_indent(first)
        .subsequent_indent(rest);
    let mut lines = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let options = if i == 0 {
            options.clone()
        } else {
            options.clone().initial_indent(rest)
        };
        lines.extend(
            textwrap::wrap(line, options)
                .into_iter()
                .map(|l| Line::styled(l.into_owned(), style)),
        );
    }
    lines
}

/// One line with `right` at its end. `left` is cut if both do not fit.
fn spread(left: Line<'static>, right: Line<'static>, width: usize) -> Line<'static> {
    let mut line = clipped(left, width.saturating_sub(right.width() + 1));
    let gap = width.saturating_sub(line.width() + right.width());
    line.push_span(" ".repeat(gap));
    line.extend(right);
    line
}

/// One line cut to `width` columns, with an ellipsis if something is missing.
fn clipped(line: Line<'static>, width: usize) -> Line<'static> {
    if line.width() <= width {
        return line;
    }
    let mut left = width.saturating_sub(1);
    let mut kept = Vec::new();
    for span in line.spans {
        if span.width() <= left {
            left -= span.content.width();
            kept.push(span);
            continue;
        }
        let mut text = String::new();
        for c in span.content.chars() {
            let columns = c.width().unwrap_or(0);
            if columns > left {
                break;
            }
            left -= columns;
            text.push(c);
        }
        kept.push(Span::styled(text + "…", span.style));
        break;
    }
    Line::from(kept).style(line.style)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::app;
    use crate::transcript::tests::{event, sample};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::time::Instant;

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal.backend().to_string()
    }

    fn text(transcript: &Transcript, width: usize, expanded: bool) -> String {
        let lines = transcript_lines(transcript, width, expanded, '*');
        assert!(
            lines.iter().all(|l| l.width() <= width),
            "a line is too wide for {width}"
        );
        lines.iter().map(|l| l.to_string() + "\n").collect()
    }

    #[test]
    fn home_shows_the_largest_logo_or_the_name_when_there_is_no_room() {
        let mut app = app("true");
        app.opened = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        for (width, height) in [(160, 40), (120, 31), (80, 24)] {
            let shown = screen(&mut app, width, height);
            assert!(shown.contains('█') && shown.contains("What should the engagement"));
        }
        let small = screen(&mut app, 40, 12);
        assert!(
            small.contains("N E M E S I S") && !small.contains('█'),
            "{small}"
        );
    }

    #[test]
    fn settings_show_every_value() {
        let mut app = app("true");
        app.screen = Screen::Settings;
        let shown = screen(&mut app, 80, 24);
        for text in ["roe.yaml", "dry run", "model", "eco", "report.md"] {
            assert!(shown.contains(text), "{text} is missing:\n{shown}");
        }
    }

    #[test]
    fn a_card_shows_each_check_and_its_evidence() {
        let shown = text(&sample(), 80, false);
        for part in [
            " ◆ Recon  Map the hosts first.",
            "[done 0:00]",
            " │ port_scan  203.0.113.5",
            " │ web_scan  203.0.113.5  blocked: intensity 3",
            "[blocked]",
            " │ HIGH Heartbleed  203.0.113.5:443",
            "   One TLS host is worth a closer look.",
            " * Exploit",
            "[running 0:00]",
            "◆ Run the active checks?",
            "[waiting for you]",
        ] {
            assert!(shown.contains(part), "{part} is missing:\n{shown}");
        }
        assert!(!shown.contains("443/tcp"));
        let open = text(&sample(), 80, true);
        assert!(open.contains("$ nmap -sV 203.0.113.5") && open.contains("443/tcp open https"));
    }

    #[test]
    fn long_and_wide_text_fits_any_width() {
        let mut transcript = sample();
        let long =
            "**중요** 대상 호스트의 인증서가 만료되었습니다 https://example.com/a/very/long/path";
        transcript.apply(event(&format!(
            r##"{{"type":"message","agent":"exploit","text":"# 요약\n- {long}\n  - {long}"}}"##
        )));
        for width in [20, 33, 80, 200] {
            for expanded in [false, true] {
                text(&transcript, width, expanded);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_rules_and_the_evidence_stay_on_screen() {
        let mut app = crate::app::tests::at_question();
        let shown = screen(&mut app, 100, 14); // too short for the whole conversation
        for part in [
            "1 high",
            "Exploitation allowed",
            "≤3",
            "203.0.113.0/24",
            "Excluded 203.0.113.1",
        ] {
            assert!(shown.contains(part), "{part} is missing:\n{shown}");
        }
        assert!(shown.contains("Your decision"));
    }

    #[test]
    fn a_long_scope_is_visibly_cut_and_leaves_the_exclusions_on_screen() {
        let mut transcript = sample();
        let scope = transcript.scope.as_mut().unwrap();
        scope.in_scope = (0..30).map(|i| format!("host{i}.example.com")).collect();
        let shown = targets(scope, 80).to_string();
        assert!(
            shown.contains('…') && shown.contains("Excluded 203.0.113.1"),
            "{shown}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn survives_any_terminal_size() {
        let mut home = app("true");
        let mut chat = crate::app::tests::at_question();
        for (width, height) in [(1, 1), (10, 3), (15, 5), (300, 100)] {
            home.screen = Screen::Home;
            screen(&mut home, width, height);
            home.screen = Screen::Settings;
            screen(&mut home, width, height);
            screen(&mut chat, width, height);
        }
    }
}
