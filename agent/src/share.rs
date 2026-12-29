//! What teammates may ask about, and how the owner says so.
//!
//! A folder that was just connected shares nothing. `pingless share` shows what is in it, by name and on
//! this computer only, and the owner then shares all of it, some of it or nothing. It is this program
//! that keeps to it: the hub is told how much is shared, and cannot change it.

use crate::config::{self, Config};
use crate::search::{self, Reach};
use anyhow::{bail, Context, Result};
use regex::Regex;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Component, Path};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MOST_ROWS: usize = 30;
const MOST_NAMED: usize = 5;

/// Names that often mean something is not for the whole team. Only documents: `contract.rs` is code.
fn worth_a_look(path: &str) -> bool {
    static NAMES: OnceLock<Regex> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(^|[^a-z])(salar(y|ies)|payroll|payslips?|contracts?|invoices?|bank|tax(es)?|passports?|visas?|medical|health|",
            r"confidential|private|personal|resumes?|cv|nda|legal|appraisals?|performance[ _-]?reviews?|offer[ _-]?letters?)([^a-z]|$)|",
            r"工资|薪|合同|发票|护照|身份证|机密|保密|私人|简历|银行|绩效|病历"
        ))
        .expect("pattern compiles")
    });
    let end = Path::new(path).extension().map(|end| end.to_string_lossy().to_lowercase()).unwrap_or_default();
    let document = matches!(end.as_str(), "" | "md" | "markdown" | "txt" | "text" | "rtf" | "csv" | "tsv" | "docx" | "xlsx" | "pptx" | "pdf" | "json" | "html");
    document && names.is_match(path)
}

fn count(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn some_of(names: &[String]) -> String {
    let more = names.len().saturating_sub(MOST_NAMED);
    let shown = names.iter().take(MOST_NAMED).cloned().collect::<Vec<_>>().join(", ");
    if more > 0 { format!("{shown} and {more} more") } else { shown }
}

fn state(config: &Config) -> String {
    match config.reach().word() {
        "all" => format!("Shared with {} now: the whole folder.", config.project),
        "nothing" => format!("Shared with {} now: nothing.", config.project),
        _ => format!("Shared with {} now: {}.", config.project, config.share.join(", ")),
    }
}

/// What is in the folder that teammates could ask about, whatever is shared now.
pub fn preview(config: &Config) -> String {
    let whole = Reach { skip: config.skip.clone(), ..Reach::whole() };
    let seen = search::survey(&config.folder, &whole);
    let mut tops: BTreeMap<String, usize> = BTreeMap::new();
    for path in &seen.paths {
        let top = path.split_once('/').map_or_else(|| path.clone(), |(top, _)| format!("{top}/"));
        *tops.entry(top).or_default() += 1;
    }
    let reach = config.reach();
    let mut lines = vec![format!("{} What teammates could ask about in {}:", state(config), crate::filter::plain(&config.folder.to_string_lossy()))];
    if tops.is_empty() {
        lines.push("    nothing that can be read".into());
    }
    // Folders first: they hold the most.
    let (folders, files): (Vec<_>, Vec<_>) = tops.iter().partition(|(name, _)| name.ends_with('/'));
    let rows: Vec<_> = folders.into_iter().chain(files).collect();
    for (name, files) in rows.iter().take(MOST_ROWS) {
        let path = Path::new(name.trim_end_matches('/'));
        let mark = if reach.word() == "some" && reach.covers(path) { "  (shared)" } else { "" };
        lines.push(if name.ends_with('/') { format!("    {name}  {}{mark}", count(**files, "file")) } else { format!("    {name}{mark}") });
    }
    if rows.len() > MOST_ROWS {
        lines.push(format!("    and {} more", rows.len() - MOST_ROWS));
    }
    match search::history(&config.folder) {
        0 => {}
        commits => lines.push(format!("    {}, only if the whole folder is shared", count(commits, "commit message"))),
    }
    if seen.cut_short {
        lines.push("    (the folder is bigger than one look, so there may be more)".into());
    }
    let look: Vec<String> = seen.paths.iter().filter(|path| worth_a_look(path)).cloned().collect();
    if !look.is_empty() {
        lines.push(format!("Look at these first, going by their names: {}.", some_of(&look)));
    }
    let refused = if seen.never_read.is_empty() { String::new() } else { format!("{} ({}) and ", count(seen.never_read.len(), "file"), some_of(&seen.never_read)) };
    lines.push(format!("Never shared, whatever is chosen: {refused}{} like a password or key.", if seen.secret_lines == 1 { "1 line that looks".into() } else { format!("{} lines that look", seen.secret_lines) }));
    lines.join("\n")
}

/// The commands, for whoever decides. `program` may have the project after it, for use from another folder.
pub fn how(program: &str, project: Option<&str>) -> String {
    let place = if project.is_some() { "" } else { " in the folder" };
    let program = format!("{program} share{}", project.map_or_else(String::new, |project| format!(" --project {project}")));
    format!(
        "To share, run one of these{place}. New files in what is shared are shared too:\n    \
{program} --all              the whole folder\n    {program} NAME NAME ...      only these files and folders\n    {program} --nothing          stop sharing"
    )
}

/// Paths as they are kept: relative to the folder, as they are written on the disk.
fn inside(config: &Config, from: &Path, paths: &[String]) -> Result<Vec<String>> {
    let root = config.folder.canonicalize().with_context(|| format!("cannot open {}", config.folder.display()))?;
    let mut kept = Vec::new();
    for given in paths {
        let real = from.join(given).canonicalize().ok().with_context(|| format!("there is no {given} here; nothing was changed"))?;
        let Ok(relative) = real.strip_prefix(&root) else { bail!("{given} is outside the connected folder; nothing was changed") };
        if relative.as_os_str().is_empty() {
            return Ok(vec![".".into()]);
        }
        let plain = relative.components().all(|part| matches!(part, Component::Normal(_)));
        let word = relative.to_str().filter(|_| plain).with_context(|| format!("{given} has a name that cannot be kept; nothing was changed"))?;
        kept.push(word.to_string());
    }
    kept.sort();
    kept.dedup();
    Ok(kept)
}

/// Keep a new choice, and say what it comes to. `paths` are taken from `from`; "." is everything and none is nothing.
pub fn choose(dir: &Path, config: &Config, from: &Path, paths: &[String]) -> Result<(Config, String)> {
    let share = inside(config, from, paths)?;
    // Different each time is all it has to be.
    let share_id = format!("{:x}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_nanos());
    let chosen = Config { share, share_id, ..config.clone() };
    config::save(dir, &chosen)?;
    let mut said = state(&chosen);
    if chosen.reach().word() != "nothing" {
        let files = search::survey(&chosen.folder, &chosen.reach()).files;
        said += &format!(" That is {}.", count(files, "file"));
        if files == 0 {
            said += " Nothing in it can be read: it may be left out by .gitignore, or be a kind that is never read.";
        }
    }
    Ok((chosen, said))
}

/// What someone typed: yes, nothing, or names with commas between.
fn understood(typed: &str) -> Vec<String> {
    match typed.trim().to_lowercase().as_str() {
        "" | "n" | "no" | "nothing" => Vec::new(),
        "y" | "yes" | "all" => vec![".".into()],
        _ => typed.split(',').map(str::trim).filter(|name| !name.is_empty()).map(String::from).collect(),
    }
}

/// Ask whoever is at the keyboard. None if there is nobody: standard input may be the script that started this,
/// so the terminal itself is asked.
pub fn ask_here(dir: &Path, config: &Config) -> Option<(Config, String)> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    let terminal = OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let mut answers = BufReader::new(terminal.try_clone().ok()?);
    let mut screen = terminal;
    for _ in 0..3 {
        write!(screen, "\nShare all of it with {}? y for yes, or names with commas between, or just Return for nothing yet: ", config.project).ok()?;
        let mut typed = String::new();
        if answers.read_line(&mut typed).ok()? == 0 {
            return None;
        }
        match choose(dir, config, &config.folder, &understood(&typed)) {
            Ok(chosen) => return Some(chosen),
            Err(problem) => writeln!(screen, "{}", crate::filter::plain(&format!("{problem:#}"))).ok()?,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn connected(files: &[&str]) -> (TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("work").canonicalize().unwrap_or(dir.path().join("work"));
        for file in files {
            let path = folder.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "The limiter was tried\n").unwrap();
        }
        let config = Config {
            hub: "https://hub.example.com".into(),
            token: "made-up-key".into(),
            member: "ben".into(),
            project: "acme".into(),
            folder: folder.canonicalize().unwrap(),
            skip: Vec::new(),
            share: Vec::new(),
            share_id: String::new(),
            model: None,
        };
        (dir, config)
    }

    #[test]
    fn the_preview_names_what_is_there_and_what_never_goes_out() {
        let (_dir, config) = connected(&["docs/a.md", "docs/b.md", "notes.md", ".env", "Finance/Salaries 2026.csv", "src/contract.rs"]);
        let said = preview(&config);
        assert!(said.starts_with("Shared with acme now: nothing. What teammates could ask about in "), "{said}");
        assert!(said.contains("\n    docs/  2 files\n") && said.contains("\n    Finance/  1 file\n") && said.contains("\n    notes.md\n"), "{said}");
        assert!(said.contains("Look at these first, going by their names: Finance/Salaries 2026.csv.\n"), "{said}");
        assert!(said.ends_with("Never shared, whatever is chosen: 1 file (.env) and 0 lines that look like a password or key."), "{said}");
        let part = Config { share: vec!["docs".into()], ..config };
        assert!(preview(&part).contains("\n    docs/  2 files  (shared)\n"));
    }

    #[test]
    fn a_choice_is_kept_and_a_wrong_one_changes_nothing() {
        let (dir, config) = connected(&["docs/a.md", "docs-old/b.md", "notes.md"]);
        let folder = config.folder.clone();
        let choose = |paths: &[&str]| choose(dir.path(), &config, &folder, &paths.iter().map(|path| path.to_string()).collect::<Vec<_>>());
        let (first, said) = choose(&["docs/", "./notes.md", "docs"]).unwrap();
        assert_eq!((first.share.as_slice(), said.as_str()), (["docs".to_string(), "notes.md".to_string()].as_slice(), "Shared with acme now: docs, notes.md. That is 2 files."));
        std::fs::write(dir.path().join("outside.md"), "x").unwrap();
        for wrong in [["docs", "nowhere"], ["docs", ".."], ["docs", "../outside.md"], ["docs", "/etc/hosts"]] {
            let refused = choose(&wrong).err().unwrap().to_string();
            assert!(refused.ends_with("nothing was changed"), "{refused}");
        }
        let kept = config::load(dir.path(), Some("acme")).unwrap();
        assert_eq!((kept.share.len(), &kept.share_id), (2, &first.share_id));
        let (all, _) = choose(&["."]).unwrap();
        assert!(all.reach().is_whole() && all.share_id != first.share_id);
        assert_eq!(choose(&[]).unwrap().1, "Shared with acme now: nothing.");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_that_leads_outside_cannot_be_shared() {
        let (dir, config) = connected(&["notes.md"]);
        std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), config.folder.join("link")).unwrap();
        assert!(choose(dir.path(), &config, &config.folder, &["link".into()]).is_err());
    }

    #[test]
    fn what_is_typed_is_understood() {
        assert_eq!(understood("Y\n"), ["."]);
        assert_eq!(understood("docs, My notes.md ,\n"), ["docs", "My notes.md"]);
        assert!(understood("\n").is_empty() && understood("no").is_empty());
    }
}
