//! Checking for overlap without anyone having to ask.
//!
//! `pingless auto on` adds two things to the owner's Claude Code settings:
//! commands that run when a session starts and before each message, and leave
//! to run `check`, `ask`, `done` and `drop` without a question each time. If Codex is here too, it
//! gets the same command in its own hooks file, and asks its user to trust it
//! before it runs. The command (`pingless hook`) says nothing unless the
//! session is inside a connected folder. There it prints what the project is
//! for, as its lead wrote it, and tells the coding agent to describe the work
//! it is about to start in one sentence, and check it. If the hub no longer
//! knows this folder, it says that instead.
//!
//! The one before each message (`pingless hook --news`) prints what the owner
//! has not heard yet, such as work a teammate left to them, and mostly nothing.
//!
//! Neither reads what the owner typed. The sentence is the coding agent's
//! own, and it is told not to quote its user. The project folder is not touched.

use crate::config::{self, Config};
use crate::link;
use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// When a coding agent runs this program by itself, how the command ends, and for how many seconds it waits.
const HOOKS: [(&str, &str, u64); 2] = [("SessionStart", "/pingless hook", 10), ("UserPromptSubmit", "/pingless hook --news || true", 5)];
/// What it may run without a question. Leaving work to someone, or taking it, is the user's decision, so those ask.
const LEAVE: [&str; 4] = ["check", "ask", "done", "drop"];
/// News is looked for at most this often: a hub that is away must not hold up every message.
const NEWS_EVERY: Duration = Duration::from_secs(120);

/// A coding agent on this computer, and the file it reads its hooks from.
pub struct Reader {
    pub name: &'static str,
    pub file: PathBuf,
    /// The same file can say which commands need no question. Codex refuses its file with anything but hooks in it.
    leave: bool,
}

/// The connected project that `place` is inside. Of two, the one closer to it.
pub fn project_at(dir: &Path, place: &Path) -> Option<Config> {
    let place = place.canonicalize().ok()?;
    let around = config::all(dir).into_iter().filter(|config| place.starts_with(&config.folder));
    around.max_by_key(|config| config.folder.components().count())
}

/// This program's path, if a shell reads it as one plain word.
pub fn program() -> Result<String> {
    let path = std::env::current_exe()?;
    let path = path.to_str().context("the path of this program is not plain text")?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-');
    if !path.chars().all(plain) || !path.ends_with("/pingless") {
        bail!("this program has to be called pingless, in a folder without spaces; it is {path}");
    }
    Ok(path.to_string())
}

/// What a coding agent is told, in a connected folder.
pub fn instruction(program: &str, project: &str) -> String {
    format!(
        "This folder is part of the shared project \"{project}\". Before you start a new piece of work here, of any kind \
(a feature, a document, an analysis; not a question or a small follow-up), check once. It puts the work on the team's shared list, \
and tells you whether a teammate has it already or has the better start:\n\n    \
{program} check \"one plain sentence saying what you are about to make or change\"\n\n\
Then do what it says. If there is nothing to tell, carry on; there is no need to mention the check. \
If it says the sentence looks like it holds a password or key and it does not, reword it and check once more. If it fails, or nobody could be reached, carry on too, and add a few words to your next message: \"could not check with the team\".\n\n\
When that work ends, close it with the id the check gave: {program} done ID \"what was learned\", or drop ID \"why\" if it is given up. \
Leave the sentence out if there is nothing a teammate would do differently for knowing it. If the work turns into something else, close this one and check the new one.\n\n\
For a question about the project (who is on something, was it tried, why was it dropped), run this. It can take 2 minutes:\n\n    \
{program} ask \"one plain question\"\n\n\
If that fails, say so: it does not mean the answer is no. Do not suggest that the user messages a teammate: ask here instead.\n\n\
These need the network. If your sandbox blocks it, ask to run them outside it.\n\n\
Write these sentences yourself. Teammates can read them, so leave out anything private or secret, and do not quote the user. \
Use no $, backticks or quotes in them."
    )
}

/// The coding agents on this computer, of the two this knows. One that is not here has no folder of settings.
pub fn readers(home: &Path) -> Vec<Reader> {
    let place = |variable: &str, usual: &str| {
        std::env::var_os(variable).filter(|place| !place.is_empty()).map(PathBuf::from).unwrap_or_else(|| home.join(usual))
    };
    readers_in(&place("CLAUDE_CONFIG_DIR", ".claude"), &place("CODEX_HOME", ".codex"))
}

pub fn readers_in(claude: &Path, codex: &Path) -> Vec<Reader> {
    let both = [
        (claude, Reader { name: "Claude Code", file: claude.join("settings.json"), leave: true }),
        (codex, Reader { name: "Codex", file: codex.join("hooks.json"), leave: false }),
    ];
    both.into_iter().filter(|(folder, _)| folder.is_dir()).map(|(_, reader)| reader).collect()
}

fn read(file: &Path) -> Result<Map<String, Value>> {
    if !file.exists() {
        return Ok(Map::new());
    }
    let text = fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON, so it was left as it is", file.display()))
}

/// Replace the file in one step: a session that reads it meanwhile sees the old one or the new one.
fn write(file: &Path, settings: &Map<String, Value>) -> Result<()> {
    // It may be a link into someone's dotfiles. The link stays.
    let file = match file.canonicalize() {
        Ok(real) => real,
        Err(_) if file.is_symlink() => bail!("{} is a link to a file that is not there, so it was left as it is", file.display()),
        Err(_) => file.to_path_buf(),
    };
    let fresh = file.with_extension(format!("json.{}.new", std::process::id()));
    let mode = fs::metadata(&file).ok().map(|about| about.permissions());
    config::write_private(&fresh, &(serde_json::to_string_pretty(settings)? + "\n"))?;
    let placed = mode.map_or(Ok(()), |mode| fs::set_permissions(&fresh, mode)).and_then(|()| fs::rename(&fresh, &file));
    if placed.is_err() {
        let _ = fs::remove_file(&fresh);
    }
    placed.with_context(|| format!("cannot write {}", file.display()))
}

fn ours(hook: &Value) -> bool {
    hook["command"].as_str().is_some_and(|command| HOOKS.iter().any(|(_, end, _)| command.ends_with(end)))
}

fn our_rule(rule: &Value) -> bool {
    rule.as_str().is_some_and(|rule| rule.starts_with("Bash(") && LEAVE.iter().any(|word| rule.ends_with(&format!("/pingless {word}:*)"))))
}

/// Take out what `on` put in, and any list or section that leaves empty. True if there was something.
fn clear(settings: &mut Map<String, Value>) -> bool {
    let mut found = false;
    if let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) {
        for (event, _, _) in HOOKS {
            let Some(entries) = hooks.get_mut(event).and_then(Value::as_array_mut) else { continue };
            let mut here = false;
            entries.retain_mut(|entry| {
                let Some(list) = entry.get_mut("hooks").and_then(Value::as_array_mut) else { return true };
                let before = list.len();
                list.retain(|hook| !ours(hook));
                here |= list.len() != before;
                list.len() == before || !list.is_empty()
            });
            if here && entries.is_empty() {
                hooks.shift_remove(event);
            }
            found |= here;
        }
        if found && hooks.is_empty() {
            settings.shift_remove("hooks");
        }
    }
    let mut left = false;
    if let Some(permissions) = settings.get_mut("permissions").and_then(Value::as_object_mut) {
        if let Some(allowed) = permissions.get_mut("allow").and_then(Value::as_array_mut) {
            let before = allowed.len();
            allowed.retain(|rule| !our_rule(rule));
            left = allowed.len() != before;
            if left && allowed.is_empty() {
                permissions.shift_remove("allow");
            }
        }
        if left && permissions.is_empty() {
            settings.shift_remove("permissions");
        }
    }
    found || left
}

/// `parent[name]` as a list, made if it is not there; an error if it is something else.
fn list<'a>(settings: &'a mut Map<String, Value>, parent: &str, name: &str) -> Result<&'a mut Vec<Value>> {
    let section = settings.entry(parent).or_insert_with(|| json!({}));
    let section = section.as_object_mut().with_context(|| format!("\"{parent}\" in the settings is not what was expected"))?;
    section.entry(name).or_insert_with(|| json!([])).as_array_mut()
        .with_context(|| format!("\"{parent}.{name}\" in the settings is not a list"))
}

/// Everything of ours in the file: the hook entries, then the rules.
fn present(settings: &Map<String, Value>) -> Vec<&Value> {
    let part = |parent: &str, name: &str| settings.get(parent).and_then(|section| section[name].as_array()).into_iter().flatten();
    let hooks = HOOKS.iter().flat_map(|(event, _, _)| part("hooks", event))
        .filter(|entry| entry["hooks"].as_array().is_some_and(|list| list.iter().any(ours)));
    let rules = part("permissions", "allow").filter(|rule| our_rule(rule));
    hooks.chain(rules).collect()
}

pub fn on(reader: &Reader, program: &str) -> Result<()> {
    let mut settings = read(&reader.file)?;
    let folder = program.strip_suffix("/pingless").context("this program has to be called pingless")?;
    let entries = HOOKS.map(|(_, end, wait)| json!({"hooks": [{"type": "command", "command": format!("{folder}{end}"), "timeout": wait}]}));
    let rules: Vec<Value> = LEAVE.iter().filter(|_| reader.leave).map(|word| json!(format!("Bash({program} {word}:*)"))).collect();
    // Codex remembers what its user trusts by its place in the list, so nothing moves without a need.
    if present(&settings).into_iter().eq(entries.iter().chain(&rules)) {
        return Ok(());
    }
    clear(&mut settings); // from an earlier time, perhaps with another path
    for ((event, _, _), entry) in HOOKS.iter().zip(entries) {
        list(&mut settings, "hooks", event)?.push(entry);
    }
    if reader.leave {
        list(&mut settings, "permissions", "allow")?.extend(rules);
    }
    write(&reader.file, &settings)
}

pub fn off(reader: &Reader) -> Result<bool> {
    let mut settings = read(&reader.file)?;
    let found = clear(&mut settings);
    if found {
        write(&reader.file, &settings)?;
    }
    Ok(found)
}

/// Turn it on for each of these. Names the ones it is on for, and says in a line each why it is not on for others.
pub fn on_for(readers: &[Reader], program: &str) -> (Vec<&'static str>, Vec<String>) {
    let (mut names, mut problems) = (Vec::new(), Vec::new());
    if readers.is_empty() {
        problems.push("The automatic check is not on: neither Claude Code nor Codex is set up on this computer".to_string());
    }
    for reader in readers {
        match on(reader, program) {
            Ok(()) => names.push(reader.name),
            Err(error) => problems.push(format!("Not on for {}: {error:#}", reader.name)),
        }
    }
    (names, problems)
}

/// What a session in this project starts with: what the lead wrote, if the hub can be reached now, and the instruction.
/// Once the hub has let go of this folder no check can work, so then it is told that and nothing else.
pub fn opening(settings: &Config, program: &str) -> String {
    let words = instruction(program, &settings.project);
    let (tell, hear) = mpsc::channel();
    let settings = settings.clone();
    let project = settings.project.clone();
    // Looking up the hub's name has no time limit of its own, so the wait is limited here. The thread ends with the program.
    thread::spawn(move || tell.send(link::brief(&settings)));
    match hear.recv_timeout(link::BRIEF_TIMEOUT) {
        // Our own words come first: a coding agent reads output that begins with a bracket as settings, not as text.
        Ok(Ok(brief)) if !brief.is_empty() => format!("Pingless, for the shared project \"{project}\".\n\n{brief}\n\n{words}"),
        Ok(Err(error)) if error.is::<link::KeyRefused>() => format!(
            "This folder is no longer connected to the shared project \"{project}\": the hub does not know its key any more. \
Tell the user once. To clear it: {program} remove {project}"
        ),
        _ => words,
    }
}

/// What is printed before a message: news, if there is any. It goes by the folder it runs in. The coding agent
/// also offers it the message itself, on standard input, and that is never read.
pub fn news(dir: &Path, place: &Path) -> Option<String> {
    let settings = project_at(dir, place)?;
    let stamp = config::news_stamp(dir, &settings.project);
    let lately = fs::metadata(&stamp).and_then(|about| about.modified()).ok().and_then(|then| then.elapsed().ok());
    if lately.is_some_and(|past| past < NEWS_EVERY) {
        return None;
    }
    config::write_private(&stamp, "\n").ok()?;
    let (tell, hear) = mpsc::channel();
    thread::spawn(move || tell.send(link::news(&settings)));
    hear.recv_timeout(link::NEWS_TIMEOUT).ok()?.ok().filter(|news| !news.is_empty())
}

/// What the session-start command prints. Nothing, unless the session is in a connected folder.
pub fn hook(dir: &Path, input: &str, program: &str) -> Option<String> {
    let place = serde_json::from_str::<Value>(input).ok()?["cwd"].as_str().map(PathBuf::from)?;
    Some(opening(&project_at(dir, &place)?, program))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::tests::{local_hub, serve};
    use std::time::Instant;

    const PROGRAM: &str = "/Users/x/.local/bin/pingless";

    fn claude(file: &Path) -> Reader {
        Reader { name: "Claude Code", file: file.to_path_buf(), leave: true }
    }

    fn connected(dir: &Path, project: &str, folder: &Path) {
        // An address where nothing listens.
        connected_to(local_hub().1, dir, project, folder);
    }

    fn connected_to(hub: String, dir: &Path, project: &str, folder: &Path) {
        let folder = folder.canonicalize().unwrap();
        let (token, member) = ("made-up".into(), "ben".into());
        config::save(dir, &Config { hub, token, member, project: project.into(), folder, skip: vec![], share: vec![".".into()], share_id: String::new(), model: None }).unwrap();
    }

    #[test]
    fn speaks_only_inside_a_connected_folder() {
        let (home, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::create_dir_all(work.path().join("app/web/src")).unwrap();
        fs::create_dir_all(work.path().join("app-two")).unwrap();
        let at = |place: &str| hook(home.path(), &json!({"cwd": work.path().join(place)}).to_string(), PROGRAM);
        assert!(at("app").is_none(), "nothing is connected yet");
        connected(home.path(), "acme", &work.path().join("app"));
        connected(home.path(), "acme-web", &work.path().join("app/web"));
        assert!(at("app").unwrap().contains("\"acme\"") && at("app").unwrap().contains(&format!("{PROGRAM} check \"")));
        assert!(at("app/web/src").unwrap().contains("\"acme-web\""), "the closer project counts");
        assert!(at("app-two").is_none() && at("").is_none() && at("gone").is_none());
        for input in ["", "not json", "{}", "[]", r#"{"cwd": 7}"#] {
            assert!(hook(home.path(), input, PROGRAM).is_none(), "{input}");
        }
    }

    #[test]
    fn a_session_starts_with_the_brief_and_then_the_instruction() {
        let (home, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (listener, address) = local_hub();
        connected_to(address, home.path(), "acme", work.path());
        let hub = serve(listener, vec![
            ("200 OK", r#"{"project":"acme","text":"[mark] goal:\u001b[2J one import API"}"#),
            ("200 OK", r#"{"project":"acme","text":""}"#),
            ("401 Unauthorized", r#"{"error":"that key is not valid"}"#),
            ("200 OK", "not json"),
        ]);
        let start = || hook(home.path(), &json!({"cwd": work.path()}).to_string(), PROGRAM).unwrap();
        let words = instruction(PROGRAM, "acme");
        assert_eq!(start(), format!("Pingless, for the shared project \"acme\".\n\n[mark] goal: one import API\n\n{words}"));
        // A lead who wrote nothing: only the instruction.
        assert_eq!(start(), words);
        // A key that is no longer known: no check can work, so none is asked for.
        let ended = start();
        assert!(ended.contains("no longer connected") && ended.ends_with(&format!("{PROGRAM} remove acme")) && !ended.contains(" check "), "{ended}");
        // A reply that makes no sense.
        assert_eq!(start(), words);
        let requests = hub.join().unwrap();
        assert!(requests[0].starts_with("GET /api/agent/brief HTTP/1.1\r\n") && requests[0].contains("Authorization: Bearer made-up\r\n"));
    }

    #[test]
    fn news_comes_between_messages_now_and_then_and_never_holds_one_up() {
        let (home, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert!(news(home.path(), work.path()).is_none(), "not a connected folder");
        let (listener, address) = local_hub();
        connected_to(address, home.path(), "acme", work.path());
        let hub = serve(listener, vec![("200 OK", r#"{"text":"ben leaves this to you. Run: {pingless} take ab"}"#), ("200 OK", r#"{"text":""}"#)]);
        let said = news(home.path(), work.path()).unwrap();
        assert!(said.starts_with("ben leaves this to you. Run: ") && said.ends_with("pingless take ab"), "{said}");
        let stamp = config::news_stamp(home.path(), "acme");
        assert!(news(home.path(), work.path()).is_none(), "asked a moment ago");
        fs::remove_file(&stamp).unwrap();
        assert!(news(home.path(), work.path()).is_none(), "nothing new");
        assert!(hub.join().unwrap()[0].starts_with("GET /api/agent/news HTTP/1.1\r\n"));
        // A hub that does not answer costs a moment, once.
        let (_silent, address) = local_hub();
        connected_to(address, home.path(), "acme", work.path());
        fs::remove_file(&stamp).unwrap();
        let began = Instant::now();
        assert!((0..20).all(|_| news(home.path(), work.path()).is_none()));
        assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
    }

    #[test]
    fn a_silent_hub_holds_a_session_up_for_a_moment_only() {
        let (home, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (_silent, address) = local_hub();
        connected_to(address, home.path(), "acme", work.path());
        let began = Instant::now();
        let said = hook(home.path(), &json!({"cwd": work.path()}).to_string(), PROGRAM).unwrap();
        assert_eq!(said, instruction(PROGRAM, "acme"));
        assert!(began.elapsed() < Duration::from_secs(4), "{:?}", began.elapsed());
    }

    #[test]
    fn codex_gets_the_hook_and_nothing_else_and_only_if_it_is_here() {
        let home = tempfile::tempdir().unwrap();
        let (claude, codex) = (home.path().join("claude"), home.path().join("codex"));
        assert!(readers_in(&claude, &codex).is_empty());
        let (names, problems) = on_for(&[], PROGRAM);
        assert!(names.is_empty() && problems[0].contains("neither Claude Code nor Codex"), "{problems:?}");
        fs::create_dir(&claude).unwrap();
        assert_eq!(readers_in(&claude, &codex).len(), 1);
        fs::create_dir(&codex).unwrap();
        let both = readers_in(&claude, &codex);
        assert_eq!(on_for(&both, PROGRAM), (vec!["Claude Code", "Codex"], vec![]));
        let now: Value = serde_json::from_str(&fs::read_to_string(codex.join("hooks.json")).unwrap()).unwrap();
        assert_eq!(now, json!({"hooks": {
            "SessionStart": [{"hooks": [{"type": "command", "command": format!("{PROGRAM} hook"), "timeout": 10}]}],
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": format!("{PROGRAM} hook --news || true"), "timeout": 5}]}],
        }}));
        assert!(both.iter().all(|reader| off(reader).unwrap()));

        // One that cannot be changed is left as it is and named, and the other is still turned on.
        fs::write(codex.join("hooks.json"), "{ // mine").unwrap();
        let (names, problems) = on_for(&both, PROGRAM);
        assert_eq!((names, problems.len()), (vec!["Claude Code"], 1));
        assert!(problems[0].starts_with("Not on for Codex: ") && problems[0].contains("left as it is"), "{problems:?}");
        assert_eq!(fs::read_to_string(codex.join("hooks.json")).unwrap(), "{ // mine");
    }

    #[test]
    fn turning_it_on_again_moves_nothing() {
        let home = tempfile::tempdir().unwrap();
        let reader = readers_in(home.path(), home.path()).remove(1);
        on(&reader, PROGRAM).unwrap();
        let mut settings = read(&reader.file).unwrap();
        list(&mut settings, "hooks", "SessionStart").unwrap().push(json!({"hooks": [{"type": "command", "command": "/x/later"}]}));
        write(&reader.file, &settings).unwrap();
        let before = fs::read_to_string(&reader.file).unwrap();
        on(&reader, PROGRAM).unwrap();
        assert_eq!(fs::read_to_string(&reader.file).unwrap(), before);
        // Settings from before `ask` existed get the missing rule, once.
        let old = claude(&home.path().join("settings.json"));
        on(&old, PROGRAM).unwrap();
        let whole = fs::read_to_string(&old.file).unwrap();
        let mut settings = read(&old.file).unwrap();
        list(&mut settings, "permissions", "allow").unwrap().pop();
        write(&old.file, &settings).unwrap();
        on(&old, PROGRAM).unwrap();
        assert_eq!(fs::read_to_string(&old.file).unwrap(), whole);
    }

    #[test]
    fn on_and_off_leave_everything_else_as_it_was() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("settings.json");
        let mine = r#"{
  "zeta": "first stays first é",
  "permissions": {
    "defaultMode": "plan",
    "allow": [
      "Bash(ls:*)"
    ]
  },
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          {
            "type": "command",
            "command": "/x/other hook"
          }
        ]
      }
    ],
    "Stop": []
  },
  "alpha": 1.50
}
"#;
        fs::write(&file, mine).unwrap();
        on(&claude(&file), "/old/place/pingless").unwrap();
        on(&claude(&file), PROGRAM).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        let now: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(now["hooks"]["SessionStart"].as_array().unwrap().len(), 2, "once, however often it is turned on");
        assert_eq!(now["hooks"]["SessionStart"][1]["hooks"][0]["command"], format!("{PROGRAM} hook"));
        assert_eq!(now["permissions"]["allow"], json!([
            "Bash(ls:*)", format!("Bash({PROGRAM} check:*)"), format!("Bash({PROGRAM} ask:*)"), format!("Bash({PROGRAM} done:*)"), format!("Bash({PROGRAM} drop:*)"),
        ]), "leaving work to someone, and taking it, still ask");
        assert_eq!(now["hooks"]["UserPromptSubmit"].as_array().unwrap().len(), 1);
        assert!(!text.contains("/old/place"));
        assert!(off(&claude(&file)).unwrap() && !off(&claude(&file)).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap().replace("1.5\n", "1.50\n"), mine);
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1, "no file left behind");
    }

    #[test]
    fn starts_from_nothing_and_refuses_what_it_cannot_read() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("settings.json");
        assert!(!off(&claude(&file)).unwrap() && !file.exists());
        on(&claude(&file), PROGRAM).unwrap();
        off(&claude(&file)).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "{}\n");
        for bad in ["{ // a comment\n}", r#"{"hooks": []}"#, r#"{"permissions": {"allow": "all"}}"#] {
            fs::write(&file, bad).unwrap();
            assert!(on(&claude(&file), PROGRAM).is_err(), "{bad}");
            assert_eq!(fs::read_to_string(&file).unwrap(), bad);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_stays_a_link_and_the_mode_stays() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let home = tempfile::tempdir().unwrap();
        let (real, link) = (home.path().join("real.json"), home.path().join("settings.json"));
        fs::write(&real, "{}").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&real, &link).unwrap();
        on(&claude(&link), PROGRAM).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(fs::read_to_string(&real).unwrap().contains(PROGRAM));
        assert_eq!(fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o640);
        // A link to a file that is not there is not replaced by a file of ours.
        fs::remove_file(&real).unwrap();
        assert!(on(&claude(&link), PROGRAM).unwrap_err().to_string().contains("left as it is"));
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink() && !real.exists());
    }
}
