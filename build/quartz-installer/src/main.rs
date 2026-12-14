mod config;
mod system;
mod ui;

use crossterm::{
    event::{self, Event, KeyEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io;
use std::time::Duration;
use ui::{App, draw};

fn main() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();
    let res = run_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Err(err) = res {
        eprintln!("Installer UI error: {err}");
        std::process::exit(1);
    }
    if let Some(Err(err)) = app.install_done {
        eprintln!("Installation failed: {err}");
        std::process::exit(1);
    }
    Ok(())
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    loop {
        if let Some(disk) = app.pending_cfdisk_disk.take() {
            disable_raw_mode()?;
            execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
            terminal.show_cursor()?;

            let cfdisk_bin = if std::path::Path::new("/sbin/cfdisk").exists() {
                "/sbin/cfdisk"
            } else if std::path::Path::new("/usr/sbin/cfdisk").exists() {
                "/usr/sbin/cfdisk"
            } else {
                "cfdisk"
            };
            let _ = std::process::Command::new(cfdisk_bin)
                .args(["--color=always", &disk])
                .status();

            enable_raw_mode()?;
            execute!(terminal.backend_mut(), EnterAlternateScreen)?;
            terminal.clear()?;
            app.refresh_partitions();
        }

        app.poll_install();
        if app.tick == 15 {
            terminal.clear()?;
        }
        terminal.draw(|f| draw(f, app))?;

        if app.should_quit {
            break;
        }
        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => app.handle_key(key),
                Event::Resize(_, _) => {
                    terminal.clear()?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}
