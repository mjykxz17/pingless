//! pingless: the information agent.
//!
//! It reads one project folder, read-only, and answers questions that arrive
//! through the hub. It is not the agent you work with: it cannot change, run
//! or send anything other than its answers.
//!
//!   pingless connect <code>      join a project with a one-time code, then stay online
//!   pingless run                 go online again later
//!   pingless remove              stop, and forget this project
//!   pingless try "<question>"    see what it would answer, without any hub
//!   pingless key set | forget    keep, or remove, your own model key in the keychain
//!
//! With a model key (yours: `PINGLESS_MODEL_KEY`, or the keychain) a model
//! writes a short answer from the findings. Without one, answers are findings.

mod address;
mod config;
mod filter;
mod keychain;
mod limits;
mod link;
mod model;
mod search;
mod service;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "pingless", version, about = "Reads one project folder and answers teammates' questions about it.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Join a project with the one-time code from the hub, then stay online.
    Connect {
        code: String,
        /// Address of the hub.
        #[arg(long, default_value = "http://127.0.0.1:9000")]
        hub: String,
        /// The project folder to read. Nothing outside it is ever read.
        #[arg(long, default_value = ".")]
        folder: PathBuf,
        /// Where to keep this agent's key (default: ~/.config/pingless).
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Set up only; do not stay online.
        #[arg(long, conflicts_with = "stay")]
        no_run: bool,
        /// Keep running in the background, also after a restart (Mac).
        #[arg(long)]
        stay: bool,
    },
    /// Go online for a project that is already set up.
    Run {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Started by `connect --stay`.
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Stop the agent for a project and delete its settings. Your folder is not touched.
    Remove {
        project: Option<String>,
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },
    /// Show what the agent would answer, without contacting any hub.
    Try {
        question: String,
        #[arg(long, default_value = ".")]
        folder: PathBuf,
    },
    /// Your own model key, kept in the OS keychain. It is never an argument:
    /// arguments end up in shell history.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// Store the key. It is read from standard input, or typed at a prompt that does not show it.
    Set,
    /// Remove the key from the keychain.
    Forget,
}

fn real_folder(folder: &Path) -> Result<PathBuf> {
    let folder = folder.canonicalize().with_context(|| format!("no such folder: {}", folder.display()))?;
    anyhow::ensure!(folder.is_dir(), "{} is not a folder", folder.display());
    Ok(folder)
}

/// A pasted command runs wherever the terminal happens to be, which is often the home folder.
fn not_everything(folder: &Path, home: Option<&Path>) -> Result<()> {
    let home = home.and_then(|home| home.canonicalize().ok());
    if home.is_some_and(|home| home.starts_with(folder)) {
        bail!("{} holds your whole home folder. Choose one project folder instead", folder.display());
    }
    Ok(())
}

/// What `try` prints. `written` is `None` when there was nothing to write from.
fn shown(found: &search::Answer, written: Option<&Result<model::Written, String>>) -> String {
    let mut lines = Vec::new();
    if found.findings.is_empty() {
        lines.push("Nothing in this folder answers that.".to_string());
    }
    for (number, finding) in found.findings.iter().enumerate() {
        match finding {
            search::Finding::File { path, line, modified, excerpt } => {
                lines.push(format!("{}. {path}:{line}  (changed {modified})", number + 1));
                lines.extend(excerpt.lines().map(|text| format!("    {text}")));
            }
            search::Finding::Commit { sha, date, subject, dead_end } => {
                let mark = if *dead_end { "  [dead end]" } else { "" };
                lines.push(format!("{}. commit {sha}  ({date}){mark}\n    {subject}", number + 1));
            }
        }
    }
    match written {
        Some(Ok(written)) => {
            let cites: Vec<String> = written.cites.iter().map(usize::to_string).collect();
            lines.push(format!("Written answer ({}, from finding {}):", written.model, cites.join(", ")));
            lines.push(format!("    {}", written.text));
        }
        Some(Err(why)) => lines.push(format!("No written answer: {why}.")),
        None => {}
    }
    // The same count whatever was asked: it says nothing about the question.
    lines.push(format!("-- read {} files; {} line(s) in them are held back as secret-looking", found.files_read, found.held_back));
    lines.join("\n")
}

const NO_KEY: &str = "there is no model key. Set PINGLESS_MODEL_KEY, or store one with `pingless key set`";

/// What the agent would answer, as text for the owner to read.
fn try_once(folder: &Path, question: &str, writer: Option<&mut model::Writer>) -> String {
    // The same cleaning a question from the hub gets.
    let question: String = filter::plain(question).replace('\n', " ").chars().take(500).collect();
    let found = search::answer(folder, &[], &question);
    let written = match writer {
        _ if found.findings.is_empty() => None,
        Some(writer) => Some(writer.write("the owner", &question, &found)),
        None => Some(Err(NO_KEY.to_string())),
    };
    shown(&found, written.as_ref())
}

/// The writer for this owner, and where its key was found; nothing when there is no key.
fn writer(key: Option<(String, &'static str)>, model: Option<&str>) -> Result<Option<(model::Writer, &'static str)>> {
    let Some((key, place)) = key else { return Ok(None) };
    Ok(Some((model::Writer::new(Arc::new(model::Anthropic::new(key)), model)?, place)))
}

/// The owner's writer, from the environment or the keychain, announced when there is one.
fn owners_writer(model: Option<&str>, announce: bool) -> Result<Option<model::Writer>> {
    let key = keychain::model_key(std::env::var(keychain::MODEL_KEY_VARIABLE).ok(), keychain::system().as_ref())?;
    Ok(writer(key, model)?.map(|(writer, place)| {
        if announce {
            println!("Written answers: on, by {}, with the model key from {place}.", writer.model());
        }
        writer
    }))
}

/// One line from standard input: piped in, or typed without being shown.
fn read_key() -> Result<String> {
    let stdin = std::io::stdin();
    let typed = stdin.is_terminal();
    let echo = |setting: &str| {
        std::process::Command::new("/bin/stty").arg(setting).env_clear().status().is_ok_and(|done| done.success())
    };
    if typed {
        // Rather read nothing than show a key on the screen.
        anyhow::ensure!(echo("-echo"), "cannot hide typing on this terminal; pipe the key in instead");
        eprint!("Model key (not shown as you type): ");
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if typed {
        echo("echo");
        eprintln!();
    }
    read.context("could not read the key")?;
    Ok(line.trim().to_string())
}

fn set_key(key: &str, store: &dyn keychain::Store) -> Result<()> {
    // Never repeated back, not even when it is refused.
    if !keychain::looks_like_a_key(key) {
        bail!("that does not look like a key (20 to 512 letters, digits and . _ ~ + / = -); nothing was stored");
    }
    store.put(keychain::MODEL_KEY, key)
}

/// An error as it is printed. Part of it can come from the network (what a
/// hub or a provider sent), so it is made plain like everything else from there.
fn complaint(error: &anyhow::Error) -> String {
    format!("Error: {}", filter::plain(&format!("{error:#}")))
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", complaint(&error));
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Connect { code, hub, folder, config_dir, no_run, stay } => {
            let folder = real_folder(&folder)?;
            not_everything(&folder, service::home().ok().as_deref())?;
            if stay {
                service::check()?;
            }
            let claimed = link::claim(&hub, &code)?;
            let settings = config::Config {
                hub,
                token: claimed.token,
                member: claimed.member,
                project: claimed.project,
                folder,
                skip: Vec::new(),
                model: None,
            };
            let dir = std::path::absolute(config::dir(config_dir)?)?;
            let saved = config::save(&dir, &settings)?;
            let seen = search::survey(&settings.folder, &settings.skip);
            if stay {
                println!("Reads only: {} ({} files; {} never read)", settings.folder.display(), seen.files, seen.never_read.len());
                if service::start(&dir, &settings.project)? {
                    println!("Connected. {} can now get answers from this folder, and it keeps running after a restart.", settings.project);
                } else {
                    println!("Set up, but not online yet. It keeps trying. What it says: {}", service::log_file(&dir, &settings.project)?.display());
                }
                println!("To stop and remove it: {} remove {}", std::env::current_exe()?.display(), settings.project);
                return Ok(());
            }
            println!("Set up as {}'s agent on {}.", settings.member, settings.project);
            println!("Reads only: {}", settings.folder.display());
            println!("Files it can read: {}", seen.files);
            if seen.cut_short {
                println!(
                    "    (one look stops at {} files, {} MB of text, {} files and folders or {} MB of ignore files; the rest is not searched)",
                    search::LIMITS.files,
                    search::LIMITS.bytes / (1024 * 1024),
                    search::LIMITS.entries,
                    search::LIMITS.rules / (1024 * 1024)
                );
            }
            if seen.unread_folders > 0 {
                println!(
                    "    ({} folder(s) are not read at all: a .gitignore or .ignore there is a link, a file with a second name, or over {} KB)",
                    seen.unread_folders,
                    search::MAX_RULES_BYTES / 1024
                );
            }
            println!("Never read: {} file(s), {} line(s) that look like secrets", seen.never_read.len(), seen.secret_lines);
            for path in &seen.never_read {
                println!("    {path}");
            }
            println!("Key kept in: {}", saved.display());
            if no_run {
                return Ok(());
            }
            link::run(&settings, owners_writer(None, true)?)
        }
        Command::Remove { project, config_dir } => {
            let dir = config::dir(config_dir)?;
            let project = config::load(&dir, project.as_deref())?.project;
            service::remove(&dir, &project)?;
            println!("Removed. Nothing in this project's folder was changed, and {project} no longer gets answers from it.");
            Ok(())
        }
        Command::Run { project, config_dir, service } => {
            let dir = config::dir(config_dir)?;
            let settings = config::load(&dir, project.as_deref())?;
            if service {
                service::trim_log(&dir, &settings.project);
                // Looked at before going online: this is where macOS asks, or has said no.
                std::fs::read_dir(&settings.folder).with_context(|| {
                    format!(
                        "cannot read {}. If your Mac said no: System Settings, Privacy & Security, Files and Folders, pingless",
                        settings.folder.display()
                    )
                })?;
            }
            // Said up front: with a pattern it cannot understand, the agent reads nothing.
            search::leave_out(&settings.folder, &settings.skip)
                .context("a `skip` pattern in this agent's settings file is not valid")?;
            match link::run(&settings, owners_writer(settings.model.as_deref(), true)?) {
                // Asking again with the same key would get the same answer: end well, so it is not started again.
                Err(error) if service && error.is::<link::KeyRefused>() => {
                    eprintln!("{}", complaint(&error));
                    Ok(())
                }
                ended => ended,
            }
        }
        Command::Try { question, folder } => {
            let folder = real_folder(&folder)?;
            println!("{}", try_once(&folder, &question, owners_writer(None, false)?.as_mut()));
            Ok(())
        }
        Command::Key { action: KeyAction::Set } => {
            set_key(&read_key()?, keychain::system().as_ref())?;
            println!("The model key is in the keychain. `pingless key forget` removes it.");
            Ok(())
        }
        Command::Key { action: KeyAction::Forget } => {
            if keychain::system().forget(keychain::MODEL_KEY)? {
                println!("The model key is no longer in the keychain.");
            } else {
                println!("There was no model key in the keychain.");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::tests::Memory;
    use crate::keychain::Store;
    use crate::model::tests::Canned;

    const QUESTION: &str = "Has anyone tried rate limiting on the import API?";
    const MADE_UP_KEY: &str = "made-up-model-key-0123456789";

    fn project() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        dir
    }

    #[test]
    fn try_shows_the_written_answer_or_says_why_there_is_none() {
        let dir = project();
        let without = try_once(dir.path(), QUESTION, None);
        assert!(without.contains("1. notes.md:1  (changed "), "{without}");
        assert!(
            without.contains("\nNo written answer: there is no model key. Set PINGLESS_MODEL_KEY, or store one with `pingless key set`.\n"),
            "{without}"
        );

        let provider = Canned::saying(r#"{"answered": true, "text": "Yes, with \u001b[31mnginx.", "cites": [1]}"#);
        let mut writer = model::Writer::new(provider, None).unwrap();
        let with = try_once(dir.path(), QUESTION, Some(&mut writer));
        assert!(with.contains("\nWritten answer (claude-haiku-5-5, from finding 1):\n    Yes, with nginx.\n-- read 1 files"), "{with}");

        let provider = Canned::saying(r#"{"answered": false, "text": "", "cites": []}"#);
        let mut writer = model::Writer::new(provider.clone(), None).unwrap();
        let unanswered = try_once(dir.path(), QUESTION, Some(&mut writer));
        assert!(unanswered.contains("\nNo written answer: the model found no answer in the sources.\n"), "{unanswered}");

        // With nothing found the model is not asked, and nothing is said about it.
        let nothing = try_once(dir.path(), "Kubernetes autoscaling for the zebra enclosure?", Some(&mut writer));
        assert!(nothing.starts_with("Nothing in this folder answers that.\n-- read 1 files"), "{nothing}");
        assert_eq!(provider.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_whole_home_folder_is_never_connected() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        std::fs::create_dir(home.join("work")).unwrap();
        for folder in [home.as_path(), home.parent().unwrap(), Path::new("/")] {
            assert!(not_everything(folder, Some(&home)).is_err(), "{}", folder.display());
        }
        assert!(not_everything(&home.join("work"), Some(&home)).is_ok());
        assert!(not_everything(&home.join("work"), None).is_ok());
    }

    #[test]
    fn an_error_is_made_plain_before_it_is_printed() {
        let from_the_network = anyhow::anyhow!("status line \u{1b}[2J\u{1b}]0;owned\u{7}HTTP/1.1 \u{9b}31m200\r").context("cannot reach the hub");
        assert_eq!(complaint(&from_the_network), "Error: cannot reach the hub: status line HTTP/1.1 200 ");
    }

    #[test]
    fn a_key_is_stored_checked_and_never_repeated() {
        let store = Memory::default();
        set_key(MADE_UP_KEY, &store).unwrap();
        assert_eq!(store.get(keychain::MODEL_KEY).as_deref(), Some(MADE_UP_KEY));
        let refused = set_key("not a key, but typed by mistake: hunter2", &store).unwrap_err().to_string();
        assert!(!refused.contains("hunter2"), "{refused}");
        assert_eq!(store.get(keychain::MODEL_KEY).as_deref(), Some(MADE_UP_KEY));
    }

    #[test]
    fn with_no_key_there_is_no_writer_and_the_key_is_in_no_settings_file() {
        let store = Memory::default();
        assert!(writer(keychain::model_key(None, &store).unwrap(), None).unwrap().is_none());
        store.put(keychain::MODEL_KEY, MADE_UP_KEY).unwrap();
        let (made, place) = writer(keychain::model_key(None, &store).unwrap(), Some("claude-sonnet-5-5")).unwrap().unwrap();
        assert_eq!((made.model(), place), ("claude-sonnet-5-5", "the keychain"));

        let dir = tempfile::tempdir().unwrap();
        let settings = config::Config {
            hub: "http://127.0.0.1:9000".into(),
            token: "made-up-hub-key".into(),
            member: "alex".into(),
            project: "acme-pilot".into(),
            folder: dir.path().to_path_buf(),
            skip: Vec::new(),
            model: Some("claude-sonnet-5-5".into()),
        };
        let saved = std::fs::read_to_string(config::save(dir.path(), &settings).unwrap()).unwrap();
        assert!(saved.contains("claude-sonnet-5-5") && !saved.contains(MADE_UP_KEY));
    }
}
