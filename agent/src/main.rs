//! pingless: the information agent.
//!
//! It reads one project folder, read-only, and answers questions that arrive
//! through the hub. It is not the agent you work with: it cannot change, run
//! or send anything other than its answers.
//!
//!   pingless connect <code>      connect a folder with a one-time code, then stay online
//!   pingless share               see what teammates could ask about, and choose what they may
//!   pingless run                 go online again later
//!   pingless remove              stop, and forget this project
//!   pingless auto on | off       have your coding agent check for overlap by itself
//!   pingless check "<sentence>"  is a teammate already on this?
//!   pingless done | drop <id>    that work has ended; add what was learned, if anything
//!   pingless offer <id> <name>   leave it to a teammate with a better start
//!   pingless take | decline <id> answer what a teammate left to you
//!   pingless ask "<question>"    ask the project a question
//!   pingless try "<question>"    see what it would answer, without any hub
//!   pingless key set | forget    keep, or remove, your own model key in the keychain
//!
//! With a model key (yours: `PINGLESS_MODEL_KEY`, or the keychain) a model
//! writes a short answer from the findings. Without one, answers are findings.

mod address;
mod auto;
mod config;
mod filter;
mod keychain;
mod limits;
mod link;
mod model;
mod office;
mod search;
mod service;
mod share;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[global_allocator]
static MEMORY: office::Counted = office::Counted;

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
        /// Your name on the hub, when you join with a code from a teammate.
        #[arg(long)]
        name: Option<String>,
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
    /// Show what teammates could ask about in this folder, and choose what they may. A new connection shares nothing.
    Share {
        /// Share only these files and folders.
        #[arg(conflicts_with_all = ["all", "nothing"])]
        paths: Vec<String>,
        /// Share the whole folder.
        #[arg(long, conflicts_with = "nothing")]
        all: bool,
        /// Stop sharing. The folder stays connected.
        #[arg(long)]
        nothing: bool,
        /// The project, when this is not run in its folder.
        #[arg(long)]
        project: Option<String>,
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
    /// Ask whether a teammate is already on a piece of work, from inside a connected folder.
    Check {
        /// One sentence saying what is about to be built or changed. Teammates can read it.
        what: String,
    },
    /// A piece of work is done: close its note on the team's list.
    Done {
        /// The id that `check` gave.
        id: String,
        /// One plain sentence a teammate should know, if there is one. Teammates can read it.
        learned: Option<String>,
    },
    /// A piece of work is given up: close its note on the team's list.
    Drop {
        id: String,
        /// Why, in one plain sentence. Teammates can read it.
        learned: Option<String>,
    },
    /// Leave a piece of work to a teammate who has the better start. They see it in their next session.
    Offer { id: String, teammate: String },
    /// Take what a teammate left to you.
    Take { id: String },
    /// Turn down what a teammate left to you.
    Decline { id: String },
    /// Ask the project a question, from inside a connected folder. Waits up to 100 seconds.
    Ask {
        /// Teammates can read it.
        #[arg(required_unless_present = "id")]
        question: Option<String>,
        /// Go on waiting for an answer that was not ready in time.
        #[arg(long, conflicts_with = "question", allow_hyphen_values = true)]
        id: Option<String>,
    },
    /// Have your coding agent check for overlap by itself before it starts something.
    Auto {
        #[arg(value_enum)]
        setting: Switch,
    },
    /// Run by a coding agent when a session starts, and before each message.
    #[command(hide = true)]
    Hook {
        /// Before a message: only what the owner has not heard yet.
        #[arg(long)]
        news: bool,
    },
    /// Show what the agent would answer if the whole folder were shared, without contacting any hub.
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

#[derive(Clone, Copy, clap::ValueEnum)]
enum Switch {
    On,
    Off,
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
            search::Finding::File { path, line, place, modified, excerpt } => {
                let line = place.as_ref().map_or_else(|| format!(":{line}"), |place| format!(", {place}"));
                lines.push(format!("{}. {path}{line}  (changed {modified})", number + 1));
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
    // The agent has read its office files before the first question comes, so this does too.
    search::read_ahead(folder, &search::Reach::whole(), Duration::from_secs(30));
    let found = search::answer(folder, &search::Reach::whole(), &question);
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

/// A word for a shell to read as it is.
fn quoted(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-:".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// What to do when the hub wants another name. The code itself is not repeated: it still works.
fn with_a_name(said: &str, program: &Path, hub: &str, folder: &Path, stay: bool) -> String {
    format!(
        "{}. The code still works. Ask the user what name they want, then run this with the same code:\n    {} connect THE_CODE --name THE_NAME --hub {} --folder {}{}",
        if said.is_empty() { "The hub needs a name for you" } else { said.trim_end_matches('.') },
        quoted(&program.to_string_lossy()),
        quoted(hub),
        quoted(&folder.to_string_lossy()),
        if stay { " --stay" } else { "" }
    )
}

/// A folder belongs to one project: of two, a check would go to the wrong team.
fn not_connected_yet(here: &[config::Config], folder: &Path, program: &Path) -> Result<()> {
    if let Some(other) = here.iter().find(|config| config.folder == folder) {
        bail!(
            "this folder is connected to \"{0}\" already, and a folder belongs to one project. Choose another folder, or disconnect it first: {1} remove {0}",
            other.project,
            quoted(&program.to_string_lossy())
        );
    }
    Ok(())
}

/// The key of a project connected here that this hub still takes. It shows who is joining one more, unless
/// they ask for another name.
fn known_key<'a>(here: &'a [config::Config], hub: &str, name: Option<&str>) -> Option<&'a str> {
    let same = |config: &&config::Config| config.hub.trim_end_matches('/') == hub.trim_end_matches('/') && name.is_none_or(|name| name == config.member);
    here.iter().filter(same).find(|config| link::brief(config).is_ok()).map(|config| config.token.as_str())
}

/// The connection of the folder this runs in. There is no way to name another settings folder on the command line:
/// a coding agent may run `check` and `ask` without a question, and such a folder would say which hub gets the words.
fn connection_here() -> Result<config::Config> {
    let here = std::env::current_dir()?;
    auto::project_at(&config::dir(None)?, &here).with_context(|| format!("{} is not in a folder connected to a project", here.display()))
}

/// Judged as typed and as it will be sent: joining its lines can bring a label and its value together.
fn without_secrets(text: &str) -> Result<String> {
    let sent = link::sentence(text);
    if let Some(kind) = filter::find_secret(text).or_else(|| filter::find_secret(&sent)) {
        bail!("that sentence looks like it holds {kind}, so it was not sent. If it does not, say it in other words");
    }
    Ok(sent)
}

fn act(body: serde_json::Value) -> Result<()> {
    println!("{}", link::work(&connection_here()?, body)?);
    Ok(())
}

fn close(how: &str, id: &str, learned: Option<String>) -> Result<()> {
    act(json!({ "do": how, "id": id, "learned": without_secrets(&learned.unwrap_or_default())? }))
}

const TRUST: &str = "In Codex, type /hooks once and approve the pingless entry. Until then Codex does not check. If it asks to run pingless with network access, allow it.";
/// How long to wait for the agent to come online. After joining, a coding agent is waiting, and ends a command after two minutes.
const ONLINE_WAIT: Duration = Duration::from_secs(90);
const ONLINE_WAIT_JOINING: Duration = Duration::from_secs(25);

/// After joining: turn the automatic check on, and give the coding agent that ran this what a new session starts with.
/// Whatever goes wrong here takes one line. The folder is connected all the same.
fn after_joining(settings: &config::Config, program: Result<String>, readers: Result<Vec<auto::Reader>>) -> String {
    let (program, readers) = match (program, readers) {
        (Ok(program), Ok(readers)) => (program, readers),
        (Err(error), _) | (_, Err(error)) => return format!("The automatic check is not on: {error:#}"),
    };
    let (names, mut lines) = auto::on_for(&readers, &program);
    if !names.is_empty() {
        lines.insert(0, format!("The automatic check is on for {}.", names.join(" and ")));
    }
    if names.contains(&"Codex") {
        lines.push(TRUST.to_string());
    }
    format!("{}\n\n{}", lines.join("\n"), auto::opening(settings, &program))
}

fn main() -> ExitCode {
    // The box in which one office file is read (office.rs). Not a command for people, so
    // it is not in the help, and nothing else of this program runs in it.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(office::COMMAND) {
        let done = office::inside(&arguments.next().unwrap_or_default());
        return if done { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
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
        Command::Connect { code, name, hub, folder, config_dir, no_run, stay } => {
            let folder = real_folder(&folder)?;
            not_everything(&folder, service::home().ok().as_deref())?;
            if stay {
                service::check()?;
            }
            // The code works once, so what can go wrong on this computer is found out before it is used.
            let dir = std::path::absolute(config::dir(config_dir)?)?;
            let here = config::all(&dir);
            not_connected_yet(&here, &folder, &std::env::current_exe()?)?;
            config::ready(&dir)?;
            let joining = link::joins(&code);
            let known = if joining { known_key(&here, &hub, name.as_deref()) } else { None };
            let claimed = match link::claim(&hub, &code, name.as_deref(), known) {
                Err(error) if error.is::<link::NameProblem>() => {
                    bail!(with_a_name(&error.to_string(), &std::env::current_exe()?, &hub, &folder, stay))
                }
                claimed => claimed?,
            };
            let settings = config::Config {
                hub,
                token: claimed.token,
                member: claimed.member,
                project: claimed.project,
                folder,
                skip: Vec::new(),
                share: Vec::new(), // until the owner has seen what is in it, and said so
                share_id: String::new(),
                model: None,
            };
            let saved = config::save(&dir, &settings)?;
            let program = std::env::current_exe()?;
            let how = share::how(&quoted(&program.to_string_lossy()), None);
            println!("Connected as {} on {}.\n{}", settings.member, settings.project, share::preview(&settings));
            // An invite is run by a coding agent, which asks its user. Otherwise somebody may be at the keyboard.
            let chosen = if joining { None } else { share::ask_here(&dir, &settings) };
            let settings = match chosen {
                Some((chosen, said)) => {
                    println!("{said} To change it: {} share", quoted(&program.to_string_lossy()));
                    chosen
                }
                None => {
                    println!("{how}\n");
                    settings
                }
            };
            if stay {
                let project = &settings.project;
                // Before the wait below, so that it is done even if this is cut off there.
                if joining {
                    println!("{}\n", after_joining(&settings, auto::program(), service::home().map(|home| auto::readers(&home))));
                }
                match service::start(&dir, project, if joining { ONLINE_WAIT_JOINING } else { ONLINE_WAIT }) {
                    Ok(true) => println!("Online, and it keeps running after a restart."),
                    Ok(false) => println!(
                        "Not online yet. It keeps trying. If your Mac asks to let pingless read this folder, click Allow. What it says: {}",
                        service::log_file(&dir, project)?.display()
                    ),
                    Err(error) => println!(
                        "Not online: {}. To start it yourself: {} run --project {project}",
                        filter::plain(&format!("{error:#}")),
                        quoted(&program.to_string_lossy())
                    ),
                }
                println!("To stop and remove it: {} remove {project}", quoted(&program.to_string_lossy()));
                if joining {
                    println!(
                        "\nNothing in this folder is shared yet. Now show the user the list above, and ask: share all of it, only some of it, or \
nothing for now? Only the user decides this. Then run their choice.\n{how}"
                    );
                }
                return Ok(());
            }
            let seen = search::survey(&settings.folder, &search::Reach { skip: Vec::new(), ..search::Reach::whole() });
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
            println!("Key kept in: {}", saved.display());
            if no_run {
                return Ok(());
            }
            link::run(&settings, &saved, owners_writer(None, true)?)
        }
        Command::Share { paths, all, nothing, project } => {
            let (settings, from) = match &project {
                Some(name) => config::load(&config::dir(None)?, Some(name)).map(|settings| (settings.clone(), settings.folder))?,
                None => (connection_here()?, std::env::current_dir()?),
            };
            let program = quoted(&std::env::current_exe()?.to_string_lossy());
            if paths.is_empty() && !all && !nothing {
                println!("{}\n{}", share::preview(&settings), share::how(&program, project.as_deref()));
                return Ok(());
            }
            let paths = if all { vec![settings.folder.to_string_lossy().into_owned()] } else { paths };
            let (_, said) = share::choose(&config::dir(None)?, &settings, &from, &paths)?;
            println!("{said} The agent keeps to it from its next answer on. What teammates were told before stays with them.");
            Ok(())
        }
        Command::Remove { project, config_dir } => {
            let dir = config::dir(config_dir)?;
            let project = config::load(&dir, project.as_deref())?.project;
            service::remove(&dir, &project)?;
            // With no project left there is nothing to check, so nothing of it stays in anyone's settings.
            if !config::any(&dir) {
                if let Ok(home) = service::home() {
                    for reader in auto::readers(&home) {
                        if let Err(error) = auto::off(&reader) {
                            println!("The automatic check is still in {}'s settings: {}", reader.name, filter::plain(&format!("{error:#}")));
                        }
                    }
                }
            }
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
            let file = config::file_for(&dir, &settings.project)?;
            match link::run(&settings, &file, owners_writer(settings.model.as_deref(), true)?) {
                // Asking again with the same key would get the same answer: end well, so it is not started again.
                Err(error) if service && error.is::<link::KeyRefused>() => {
                    eprintln!("{}", complaint(&error));
                    Ok(())
                }
                ended => ended,
            }
        }
        Command::Check { what } => {
            println!("{}", link::check(&connection_here()?, &without_secrets(&what)?)?);
            Ok(())
        }
        Command::Ask { question, id } => {
            let settings = connection_here()?;
            let answer = match id {
                Some(id) => link::ask_again(&settings, &id)?,
                None => link::ask(&settings, &without_secrets(&question.unwrap_or_default())?)?,
            };
            println!("{answer}");
            Ok(())
        }
        Command::Auto { setting: Switch::On } => {
            let program = auto::program()?;
            let readers = auto::readers(&service::home()?);
            let (names, problems) = auto::on_for(&readers, &program);
            if names.is_empty() {
                bail!(problems.join("\n"));
            }
            println!("On for {}. In a connected folder, it now checks with your teammates' agents before it starts something new,", names.join(" and "));
            println!("and speaks up only if someone is already on it, or if it could not ask. They get one sentence it writes about the work, not your message.");
            println!("It starts with your next session.");
            for reader in readers.iter().filter(|reader| names.contains(&reader.name)) {
                println!("Changed: {}", reader.file.display());
            }
            if names.contains(&"Codex") {
                println!("{TRUST}");
            }
            for problem in problems {
                println!("{problem}");
            }
            println!("For another coding agent, put these lines in the instructions it always reads:");
            println!("    Before starting new work in a shared project, run {program} check \"<one sentence on the work>\" and do what it says.");
            println!("    When that work ends, run {program} done ID \"<what was learned, if a teammate should know>\" with the id the check gave.");
            Ok(())
        }
        Command::Auto { setting: Switch::Off } => {
            let (mut found, mut problems) = (false, Vec::new());
            for reader in auto::readers(&service::home()?) {
                match auto::off(&reader) {
                    Ok(true) => println!("Off. Taken out of {}", reader.file.display()),
                    Ok(false) => continue,
                    Err(error) => problems.push(format!("Still on for {}: {error:#}", reader.name)),
                }
                found = true;
            }
            if !problems.is_empty() {
                bail!(problems.join("\n"));
            }
            if !found {
                println!("It was not on.");
            }
            Ok(())
        }
        Command::Done { id, learned } => close("done", &id, learned),
        Command::Drop { id, learned } => close("dropped", &id, learned),
        Command::Offer { id, teammate } => act(json!({ "do": "offer", "id": id, "to": teammate })),
        Command::Take { id } => act(json!({ "do": "take", "id": id })),
        Command::Decline { id } => act(json!({ "do": "decline", "id": id })),
        Command::Hook { news: true } => {
            // As below. The message is on standard input, and stays there.
            if let (Ok(here), Ok(dir)) = (std::env::current_dir(), config::dir(None)) {
                if let Some(words) = auto::news(&dir, &here) {
                    let _ = writeln!(std::io::stdout(), "{words}");
                }
            }
            Ok(())
        }
        Command::Hook { news: false } => {
            // Never in the way of a session: whatever goes wrong here, it says nothing.
            let mut input = String::new();
            let read = std::io::stdin().lock().take(64 * 1024).read_to_string(&mut input);
            if let (Ok(_), Ok(dir), Ok(program)) = (read, config::dir(None), auto::program()) {
                if let Some(words) = auto::hook(&dir, &input, &program) {
                    let _ = writeln!(std::io::stdout(), "{words}");
                }
            }
            Ok(())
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
    fn a_name_the_hub_refuses_comes_with_the_command_to_run_again() {
        let said = with_a_name("That name is taken.", Path::new("/x/bin/pingless"), "https://hub.example.com", Path::new("/x/ben's work"), true);
        assert_eq!(
            said,
            "That name is taken. The code still works. Ask the user what name they want, then run this with the same code:\n    \
/x/bin/pingless connect THE_CODE --name THE_NAME --hub https://hub.example.com --folder '/x/ben'\\''s work' --stay"
        );
        let whole = Cli::try_parse_from(["pingless", "connect", "join_x", "--name", "ben", "--hub", "https://hub.example.com", "--folder", "/x", "--stay"]);
        assert!(matches!(whole.unwrap().command, Command::Connect { name: Some(name), stay: true, .. } if name == "ben"));
    }

    #[test]
    fn check_and_ask_take_no_other_settings_folder() {
        // A coding agent may run these two without a question, so nothing on the command line may say which hub gets the words.
        for word in ["check", "ask"] {
            assert!(Cli::try_parse_from(["pingless", word, "a sentence"]).is_ok());
            assert!(Cli::try_parse_from(["pingless", word, "a sentence", "--config-dir", "x"]).is_err(), "{word}");
            assert!(Cli::try_parse_from(["pingless", word]).is_err(), "{word}");
        }
        assert!(Cli::try_parse_from(["pingless", "ask", "--id=-a1"]).is_ok());
        assert!(Cli::try_parse_from(["pingless", "ask", "a question", "--id=a1"]).is_err());
    }

    #[test]
    fn sharing_is_one_choice_at_a_time() {
        let share = |words: &[&str]| Cli::try_parse_from(["pingless", "share"].iter().chain(words));
        for fine in [&[] as &[&str], &["--all"], &["--nothing"], &["docs", "notes.md"], &["--project", "acme", "--all"]] {
            assert!(share(fine).is_ok(), "{fine:?}");
        }
        for wrong in [&["--all", "--nothing"] as &[&str], &["--all", "docs"], &["docs", "--nothing"]] {
            assert!(share(wrong).is_err(), "{wrong:?}");
        }
    }

    fn connection(hub: &str, project: &str, folder: &Path) -> config::Config {
        let (hub, token, project) = (hub.into(), format!("made-up-key-{project}"), project.into());
        config::Config { hub, token, member: "ben".into(), project, folder: folder.to_path_buf(), skip: Vec::new(), share: vec![".".into()], share_id: String::new(), model: None }
    }

    #[test]
    fn a_folder_belongs_to_one_project() {
        let here = [connection("https://hub.example.com", "acme", Path::new("/x/work"))];
        let refused = not_connected_yet(&here, Path::new("/x/work"), Path::new("/x/bin/pingless")).unwrap_err().to_string();
        assert!(refused.contains("connected to \"acme\" already") && refused.ends_with("/x/bin/pingless remove acme"), "{refused}");
        for other in ["/x/work/web", "/x", "/x/work-2"] {
            assert!(not_connected_yet(&here, Path::new(other), Path::new("/x/bin/pingless")).is_ok(), "{other}");
        }
    }

    #[test]
    fn someone_the_hub_knows_joins_with_a_key_it_still_takes() {
        let (listener, address) = link::tests::local_hub();
        let hub = link::tests::serve(listener, vec![("401 Unauthorized", "{}"), ("200 OK", r#"{"project":"b","text":""}"#)]);
        let here = [connection("http://127.0.0.1:1", "a", Path::new("/a")), connection(&address, "b", Path::new("/b")), connection(&address, "c", Path::new("/c"))];
        // The other hub's key goes nowhere, and one this hub has dropped is passed over.
        assert_eq!(known_key(&here, &format!("{address}/"), None), Some("made-up-key-c"));
        assert!(hub.join().unwrap().iter().all(|request| !request.contains("made-up-key-a")));
        // Another name is another person.
        assert_eq!(known_key(&here, &address, Some("dana")), None);
    }

    #[test]
    fn a_sentence_with_a_secret_in_it_is_not_sent() {
        assert_eq!(without_secrets("Add rate\n limiting").unwrap(), "Add rate limiting");
        for text in ["db_password: tangerine4821", "db_password:\ntangerine4821", "db_pass\u{1b}[0mword: tangerine4821"] {
            let refused = without_secrets(text).unwrap_err().to_string();
            assert!(refused.contains("was not sent") && !refused.contains("tangerine"), "{refused}");
        }
    }

    #[test]
    fn after_joining_the_check_is_on_and_the_agent_can_start() {
        let home = tempfile::tempdir().unwrap();
        let readers = || {
            std::fs::create_dir_all(home.path().join("codex")).unwrap();
            Ok(auto::readers_in(&home.path().join("claude"), &home.path().join("codex")))
        };
        let settings = |hub: String| config::Config {
            hub,
            token: "made-up-hub-key".into(),
            member: "ben".into(),
            project: "acme-pilot".into(),
            folder: home.path().to_path_buf(),
            skip: Vec::new(),
            share: vec![".".into()],
            share_id: String::new(),
            model: None,
        };
        std::fs::create_dir(home.path().join("claude")).unwrap();
        let (listener, address) = link::tests::local_hub();
        let hub = link::tests::serve(listener, vec![("200 OK", r#"{"project":"acme-pilot","text":"The goal: one import API"}"#)]);
        let said = after_joining(&settings(address), Ok("/x/pingless".into()), readers());
        hub.join().unwrap();
        assert!(said.starts_with("The automatic check is on for Claude Code and Codex.\nIn Codex, type /hooks once"), "{said}");
        assert!(said.contains("The goal: one import API") && said.contains("/x/pingless check \""), "{said}");
        assert!(!said.contains("made-up-hub-key"));

        // It cannot be turned on: one line on why, and still what a session starts with.
        std::fs::write(home.path().join("claude/settings.json"), "{ // mine").unwrap();
        std::fs::write(home.path().join("codex/hooks.json"), "{ // mine").unwrap();
        let said = after_joining(&settings(link::tests::local_hub().1), Ok("/x/pingless".into()), readers());
        assert!(said.starts_with("Not on for Claude Code: ") && said.contains("\nNot on for Codex: "), "{said}");
        assert!(said.contains("/x/pingless check \""), "{said}");
        let said = after_joining(&settings(link::tests::local_hub().1), Err(anyhow::anyhow!("this program has to be called pingless")), readers());
        assert_eq!(said, "The automatic check is not on: this program has to be called pingless");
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
            share: vec![".".into()],
            share_id: String::new(),
            model: Some("claude-sonnet-5-5".into()),
        };
        let saved = std::fs::read_to_string(config::save(dir.path(), &settings).unwrap()).unwrap();
        assert!(saved.contains("claude-sonnet-5-5") && !saved.contains(MADE_UP_KEY));
    }
}
