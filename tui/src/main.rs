//! Terminal UI for Nemesis.
//!
//! It starts the `nemesis` CLI and shows what it prints. It runs no tools itself and
//! never passes `--yes`, so the CLI's scope, intensity and authorization gates all apply.

mod app;
mod engine;
mod logo;
mod ui;

use std::io::{self, stdout};
use std::time::Duration;

use clap::Parser;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste};
use ratatui::crossterm::execute;

use app::App;

/// Terminal UI for Nemesis: set up an engagement, confirm its scope and follow the run.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Rules of Engagement file to start with.
    #[arg(long, default_value = "roe.yaml")]
    roe: String,

    /// The `nemesis` command to run.
    #[arg(long, env = "NEMESIS_BIN", default_value = "nemesis")]
    nemesis: String,

    /// Skip the logo at startup.
    #[arg(long)]
    no_splash: bool,
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    let mut app = App::new(args.nemesis, args.roe, !args.no_splash);
    ratatui::run(|terminal| {
        // Without this, a pasted line break would count as pressing Enter.
        execute!(stdout(), EnableBracketedPaste)?;
        let result = run(terminal, &mut app);
        execute!(stdout(), DisableBracketedPaste)?;
        result
    })
}

fn run(terminal: &mut DefaultTerminal, app: &mut App) -> io::Result<()> {
    while !app.quit {
        app.tick();
        terminal.draw(|frame| ui::draw(frame, app))?;
        if event::poll(Duration::from_millis(50))? {
            app.on_event(&event::read()?);
        }
    }
    Ok(())
}
