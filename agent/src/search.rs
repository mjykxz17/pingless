//! Answering a question from one project folder.
//!
//! An answer is a short list of findings, each one a quoted line from a file
//! or a commit subject, with where it came from. "No source, no result" is
//! enforced by construction, since a finding is its source. For each finding
//! there is also a wider stretch of the same text, kept on this machine, for a
//! model to write from (model.rs); it is chosen under the same rules.
//!
//! Reading rules, all enforced here:
//!   - only files under the project folder; no link is followed, on the way
//!     down or at the end, and a file with a second name somewhere (a hard
//!     link) is not read, because that name may be outside the folder
//!   - files refused by name (filter::denied) are never opened
//!   - lines that look like they hold a secret are never quoted
//!   - commit history is read only when the folder itself is the repository
//!     root and the repository keeps everything inside itself, so a folder
//!     inside a bigger repository does not expose the rest
//!   - one question reads a bounded number of files and bytes
//!
//! Files that a `.gitignore` or `.ignore` inside the folder leaves out are left
//! out here too. Ignore rules kept outside the folder (a parent folder's, the
//! owner's global ones) are not consulted, because nothing outside is read.
//! An ignore file is read the way any other file is (`Rules`): the library
//! that walks the folder is told to open nothing by itself.
//!
//! Word, Excel, PowerPoint and PDF files are read too, as lines of text
//! (office.rs). That takes longer, so their text is remembered between
//! questions, and the time one question may spend on new ones is limited.
//!
//! A question is only ever tried against lines that may be quoted. What is
//! held back or refused has no say in the answer, not even as a count.

use crate::filter::Layout;
use crate::{filter, office};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::overrides::{Override, OverrideBuilder};
use ignore::{DirEntry, Match, WalkBuilder};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, LazyLock, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

const MAX_FILE_BYTES: u64 = 512 * 1024;
/// An ignore file is a short list of patterns. A longer one is not parsed,
/// and the folder it is in is not read.
pub const MAX_RULES_BYTES: u64 = 64 * 1024;
/// In each folder, strongest first.
const RULE_FILES: [&str; 2] = [".ignore", ".gitignore"];
/// Parsed rules are kept between questions for this many folders, and this
/// many bytes of ignore files, at most.
const MAX_RULES_KEPT: (usize, usize) = (4_096, 4 * 1024 * 1024);
/// Reading 300 subjects takes git a few milliseconds.
const GIT_DEADLINE: Duration = Duration::from_secs(3);
// The hub keeps at most 8 findings per answer (MAX_FINDINGS in hub/live.py).
const MAX_FILE_FINDINGS: usize = 5;
const MAX_COMMIT_FINDINGS: usize = 3;
const EXCERPT_CHARS: usize = 320;
/// Lines either side of a finding that a model may be shown.
const CONTEXT_LINES: usize = 12;
const COMMITS_READ: &str = "300";
/// 300 subjects fit many times over; a repository built to flood does not.
const MAX_HISTORY_BYTES: u64 = 1024 * 1024;
/// More entries than this under `.git` and its links are not checked, so its history is not read.
const MAX_GIT_ENTRIES: usize = 50_000;

/// How much one look at the folder may cost, so that a question from a
/// teammate cannot keep this machine busy. Past a limit the look stops there:
/// later files, in name order, are not searched.
pub struct Limits {
    /// Text files read.
    pub files: usize,
    /// Bytes of text read (the last file may go over by its own size).
    pub bytes: u64,
    /// Files and folders looked at, read or not.
    pub entries: usize,
    /// Bytes of ignore files read.
    pub rules: u64,
    /// Time spent on office files that are not remembered yet. An answer has to
    /// be back at the hub in 20 seconds, and a model may take 10 of them.
    pub office: Duration,
    /// Time for one office file. A slow one is finished in the background, so that it
    /// cannot keep the others from being read.
    pub office_each: Duration,
}

pub const LIMITS: Limits =
    Limits { files: 2_000, bytes: 16 * 1024 * 1024, entries: 20_000, rules: 1024 * 1024, office: Duration::from_secs(5), office_each: Duration::from_secs(2) };

/// Office files read at the same time.
const OFFICE_READERS: usize = 3;
/// More than the box gives any file, so that one that runs out of it is not tried again.
const ALL_THE_TIME: Duration = Duration::from_secs(12);
/// Text of office files that is remembered between questions.
const MAX_REMEMBERED_BYTES: usize = 64 * 1024 * 1024;
/// Longest place that is sent, such as `sheet "Costs", row 12`.
const MAX_PLACE_CHARS: usize = 80;

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    File {
        path: String,
        line: usize,
        /// Where in an office file, in words: its lines have no numbers anyone could look up.
        #[serde(skip_serializing_if = "Option::is_none")]
        place: Option<String>,
        modified: String,
        excerpt: String,
    },
    Commit { sha: String, date: String, subject: String, dead_end: bool },
}

#[derive(Serialize, Debug)]
pub struct Answer {
    /// "found" or "nothing"
    pub status: &'static str,
    pub findings: Vec<Finding>,
    /// Secret-looking lines in the files that were read, whatever was asked.
    /// For the owner's screen only. (A count of held-back lines that matched
    /// the question used to be sent; it let an asker test guesses at a secret.)
    #[serde(skip)]
    pub held_back: usize,
    pub files_read: usize,
    /// For each finding, in the same order, the text a model may read to
    /// write from. Not part of the answer that is sent.
    #[serde(skip)]
    pub sources: Vec<String>,
}

impl Answer {
    /// The answer for a question this agent will not look into.
    pub fn nothing() -> Self {
        Answer { status: "nothing", findings: Vec::new(), held_back: 0, files_read: 0, sources: Vec::new() }
    }
}

/// Which part of the folder counts: what is left out, and what the owner shares.
#[derive(Clone)]
pub struct Reach {
    /// Patterns of files that are never looked at.
    pub skip: Vec<String>,
    /// Files and folders, relative to the root. "." is all of it; empty is nothing.
    pub share: Vec<String>,
}

impl Reach {
    pub fn whole() -> Self {
        Reach { skip: Vec::new(), share: vec![".".into()] }
    }

    pub fn is_whole(&self) -> bool {
        self.share.iter().any(|path| path == ".")
    }

    /// In a word, as the hub is told.
    pub fn word(&self) -> &'static str {
        if self.is_whole() { "all" } else if self.share.is_empty() { "nothing" } else { "some" }
    }

    /// Is this path shared? Whole names are compared, so "docs" does not share "docs-old".
    pub fn covers(&self, relative: &Path) -> bool {
        self.is_whole() || self.share.iter().any(|path| !path.is_empty() && relative.starts_with(path))
    }

    /// Shared, or a folder on the way to something that is.
    fn leads_to(&self, relative: &Path) -> bool {
        self.covers(relative) || self.share.iter().any(|path| Path::new(path).starts_with(relative))
    }
}

/// What the agent sees when it looks at the folder, without any question.
pub struct Survey {
    pub files: usize,
    /// The paths of those files.
    pub paths: Vec<String>,
    pub never_read: Vec<String>,
    pub secret_lines: usize,
    /// The folder is bigger than one look covers (`LIMITS`).
    pub cut_short: bool,
    /// Folders left unread because of an ignore file in them (`Rules`).
    pub unread_folders: usize,
}

struct TextFile {
    relative: String,
    modified: u64,
    text: Arc<str>,
    /// For an office file, where its lines stand; empty for a text file.
    places: Arc<[Place]>,
}

/// A stretch of an office file's text.
#[derive(Clone)]
struct Place {
    /// Index of its first line.
    from: usize,
    /// In words, made plain, and empty if they look like they hold a secret.
    name: Arc<str>,
    /// In a sheet, the number of its first row. Rows that follow on each other are one stretch.
    row: Option<usize>,
    /// In a sheet, the line with its first row, which says what the columns are.
    heading: Option<usize>,
}

impl Place {
    /// Where a line of this stretch stands, in words.
    fn of(&self, line: usize) -> String {
        match self.row {
            Some(row) if !self.name.is_empty() => format!("{}, row {}", self.name, row + line - self.from),
            _ => self.name.to_string(),
        }
    }
}

impl TextFile {
    /// Which of its lines may never be quoted.
    fn held_back(&self, lines: &[&str]) -> Vec<bool> {
        let path = Path::new(&self.relative);
        let layout = match office::Kind::of(path) {
            Some(office::Kind::Pdf) => Layout::Pdf,
            Some(office::Kind::Sheet) => Layout::Sheet,
            Some(_) => Layout::Prose,
            None => match path.extension().map(|end| end.to_string_lossy().to_lowercase()).as_deref() {
                None | Some("md" | "markdown" | "txt" | "text" | "rst" | "adoc" | "org" | "tex" | "log") => Layout::Prose,
                Some("csv" | "tsv") => Layout::Sheet,
                Some(_) => Layout::Code,
            },
        };
        let file = path.file_stem().map(|name| name.to_string_lossy().replace('-', " ")).unwrap_or_default();
        filter::held_back(lines, layout, |line| {
            let sheet = self.place(line).filter(|place| place.heading == Some(line));
            let sheet = sheet.map(|place| place.name.trim_start_matches("sheet ").to_string());
            if line == 0 || sheet.is_some() { std::iter::once(file.clone()).chain(sheet).collect() } else { Vec::new() }
        })
    }

    fn place(&self, line: usize) -> Option<&Place> {
        self.places.partition_point(|place| place.from <= line).checked_sub(1).map(|index| &self.places[index])
    }
}

/// One look at the folder.
struct Look {
    files: Vec<TextFile>,
    cut_short: bool,
    unread_folders: usize,
}

/// What a folder's own ignore files say about reading it.
#[derive(Clone)]
enum Folder {
    /// An ignore file is there but will not be read: a link, a file with a
    /// second name, a pipe, or one over the size limit. Its patterns are
    /// unknown, so nothing in the folder is read. Reading everything instead
    /// would show what the owner meant to leave out.
    Unread,
    NoRules,
    /// The patterns of `.ignore` and of `.gitignore`.
    Rules(Arc<[Gitignore; 2]>),
}

/// The ignore rules in force during one look. They are loaded here, through
/// the same guarded open as every other file, because the walker's own loading
/// follows a link wherever it leads (a file outside the folder, an endless
/// device, a pipe that never answers) and reads without any limit.
struct Rules {
    root: PathBuf,
    /// Bytes of ignore files this look may still read.
    budget: u64,
    /// The budget ran out: the look stops here.
    spent: bool,
    folders: HashMap<PathBuf, Folder>,
    unread: usize,
}

fn locked<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The two rule sets for this text. Parsing is the costly part, so the result
/// is kept and reused for as long as a folder's ignore files say the same.
/// Nothing is returned when the patterns are too much to compile.
fn parsed(folder: &Path, text: [String; 2]) -> Option<Arc<[Gitignore; 2]>> {
    type Kept = HashMap<PathBuf, ([String; 2], Option<Arc<[Gitignore; 2]>>)>;
    static KEPT: OnceLock<Mutex<Kept>> = OnceLock::new();
    let mut kept = locked(KEPT.get_or_init(Default::default));
    if let Some((_, rules)) = kept.get(folder).filter(|(known, _)| *known == text) {
        return rules.clone();
    }
    let build = |text: &String| {
        let mut builder = GitignoreBuilder::new(folder);
        for line in text.lines() {
            // A line that is not a pattern is passed over, as git does.
            let _ = builder.add_line(None, line);
        }
        builder.build().ok()
    };
    let rules = build(&text[0]).zip(build(&text[1])).map(|(ignore, gitignore)| Arc::new([ignore, gitignore]));
    let bytes = |text: &[String; 2]| text[0].len() + text[1].len();
    let held: usize = kept.values().map(|(text, _)| bytes(text)).sum();
    if kept.len() >= MAX_RULES_KEPT.0 || held + bytes(&text) > MAX_RULES_KEPT.1 {
        kept.clear();
    }
    kept.insert(folder.to_path_buf(), (text, rules.clone()));
    rules
}

impl Rules {
    fn new(root: &Path, budget: u64) -> Self {
        Rules { root: root.to_path_buf(), budget, spent: false, folders: HashMap::new(), unread: 0 }
    }

    fn load(&mut self, folder: &Path) -> Folder {
        let Ok(relative) = folder.strip_prefix(&self.root) else { return Folder::Unread };
        let mut text = [String::new(), String::new()];
        for (kept, name) in text.iter_mut().zip(RULE_FILES) {
            match read_text(&self.root, &relative.join(name), MAX_RULES_BYTES) {
                Ok((rules, _)) if rules.len() as u64 > self.budget => {
                    self.spent = true;
                    return Folder::Unread;
                }
                Ok((rules, _)) => {
                    self.budget -= rules.len() as u64;
                    *kept = rules;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Folder::Unread,
            }
        }
        if text.iter().all(String::is_empty) {
            return Folder::NoRules;
        }
        parsed(folder, text).map_or(Folder::Unread, Folder::Rules)
    }

    /// True when no ignore file, from the entry's own folder up to the
    /// project folder, leaves the entry out.
    fn allows(&mut self, entry: &DirEntry) -> bool {
        let (path, is_dir) = (entry.path(), entry.file_type().is_some_and(|kind| kind.is_dir()));
        // As in the walker this replaces: `.ignore` outranks `.gitignore`, and
        // for each the nearest folder with something to say decides.
        let mut said = [Match::None, Match::None];
        let mut above = path.parent();
        while let Some(folder) = above {
            if !self.folders.contains_key(folder) {
                let loaded = self.load(folder);
                if matches!(loaded, Folder::Unread) && !self.spent {
                    self.unread += 1;
                }
                self.folders.insert(folder.to_path_buf(), loaded);
            }
            match &self.folders[folder] {
                _ if self.spent => return false,
                Folder::Unread => return false,
                Folder::NoRules => {}
                Folder::Rules(rules) => {
                    for (said, rules) in said.iter_mut().zip(rules.iter()) {
                        if said.is_none() {
                            *said = rules.matched(path, is_dir).map(|_| ());
                        }
                    }
                }
            }
            above = if folder == self.root { None } else { folder.parent() };
        }
        let [ignore, gitignore] = said;
        !ignore.or(gitignore).is_ignore()
    }
}

/// The owner's extra leave-out patterns (`skip` in the agent file).
pub fn leave_out(root: &Path, skip: &[String]) -> Result<Override, ignore::Error> {
    let mut overrides = OverrideBuilder::new(root);
    for pattern in skip {
        // A leading "!" in an override means "leave this out".
        overrides.add(&format!("!{pattern}"))?;
    }
    overrides.build()
}

/// What is under the folder and may be looked at, in a fixed order, up to
/// `most` entries. With `rules`, what the folder's ignore files leave out is
/// left out; a `.gitignore` counts even when the folder is not a repository.
fn entries(
    root: &Path,
    reach: &Reach,
    rules: Option<Arc<Mutex<Rules>>>,
    most: usize,
) -> impl Iterator<Item = DirEntry> {
    // A pattern that cannot be understood must not quietly mean "leave nothing
    // out", so in that case nothing is read at all.
    let (shared, top) = (reach.clone(), root.to_path_buf());
    let walk = leave_out(root, &reach.skip).ok().map(|overrides| {
        WalkBuilder::new(root)
            .overrides(overrides)
            .hidden(false)
            .follow_links(false)
            // The walker lists folders and opens no file: every kind of ignore
            // file it knows how to load is turned off (see `Rules`). Two of
            // them, git's exclude file and the owner's global ignore file, can
            // also live outside the folder.
            .ignore(false)
            .git_ignore(false)
            .git_exclude(false)
            .git_global(false)
            .parents(false)
            // Applies below the folder only: the walk never filters its own root,
            // so a project that is itself called "build" is still read.
            .filter_entry(move |entry| {
                !filter::skipped_dir(entry.file_name())
                    && relative_of(&top, entry.path()).is_some_and(|relative| shared.leads_to(&relative))
                    && rules.as_ref().map_or(true, |rules| locked(rules).allows(entry))
            })
            // Same question, same folder, same answer: ties keep this order.
            .sort_by_file_name(Ord::cmp)
            .build()
    });
    walk.into_iter().flatten().flatten().take(most)
}

fn relative_of(root: &Path, path: &Path) -> Option<PathBuf> {
    path.strip_prefix(root).ok().map(Path::to_path_buf)
}

/// A path as it is sent: forward slashes, and nothing that could redraw the
/// reader's screen or break a line (file names may hold any character).
fn sendable(relative: &Path) -> String {
    filter::plain(&relative.to_string_lossy().replace('\\', "/")).replace('\n', " ")
}

/// Opens a file below the folder without following a link anywhere on the
/// way: each folder is opened from the one above it. A file or folder that was
/// swapped for a link after the walk saw it is therefore refused, not followed.
#[cfg(unix)]
fn open_inside(root: &Path, relative: &Path) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let open = |above: Option<&OwnedFd>, name: &OsStr, flags: libc::c_int| -> io::Result<OwnedFd> {
        let name = std::ffi::CString::new(name.as_bytes())?;
        let above = above.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
        // SAFETY: `name` is a C string that outlives the call, and a
        // descriptor that comes back is new, so nothing else owns it.
        let descriptor = unsafe { libc::openat(above, name.as_ptr(), flags | libc::O_RDONLY | libc::O_CLOEXEC) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    };
    // The folder itself is the owner's choice and may be reached through a link.
    let mut folder = open(None, root.as_os_str(), libc::O_DIRECTORY)?;
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else { break };
        if parts.peek().is_none() {
            // Non-blocking, so that a named pipe put in a file's place cannot hang the agent.
            return open(Some(&folder), name, libc::O_NOFOLLOW | libc::O_NONBLOCK).map(File::from);
        }
        folder = open(Some(&folder), name, libc::O_NOFOLLOW | libc::O_DIRECTORY)?;
    }
    Err(io::ErrorKind::InvalidInput.into())
}

/// Without `openat` the best available: look, then open. A swap in between is not caught.
#[cfg(not(unix))]
fn open_inside(root: &Path, relative: &Path) -> io::Result<File> {
    let path = root.join(relative);
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    File::open(path)
}

/// True when the file has another name somewhere, which may be outside the folder.
fn has_another_name(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::nlink(meta) > 1;
    #[cfg(not(unix))]
    return false;
}

/// True when the file's contents are not on this machine yet (OneDrive, iCloud): reading it would fetch them.
fn is_elsewhere(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    return std::os::macos::fs::MetadataExt::st_flags(meta) & 0x4000_0000 != 0; // SF_DATALESS
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

/// A file below the folder, opened, if it is an ordinary file of at most `most` bytes.
fn open_to_read(root: &Path, relative: &Path, most: u64) -> io::Result<(File, fs::Metadata)> {
    let file = open_inside(root, relative)?;
    let meta = file.metadata()?;
    if !meta.is_file() || has_another_name(&meta) || is_elsewhere(&meta) || meta.len() > most {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((file, meta))
}

fn modified(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map_or(0, |since| since.as_secs())
}

/// The text of one file of at most `most` bytes, and when it last changed.
/// The error says only whether the file is missing or must not be read. Every
/// check is made on the open file, not on its name, so the file that was
/// checked is the file that is read.
fn read_text(root: &Path, relative: &Path, most: u64) -> io::Result<(String, u64)> {
    let refused = || io::Error::from(io::ErrorKind::InvalidData);
    let (file, meta) = open_to_read(root, relative, most)?;
    // The size was checked, but a file can grow while it is being read.
    let mut file = file.take(most + 1);
    let mut bytes = Vec::new();
    file.by_ref().take(4096).read_to_end(&mut bytes)?;
    if bytes.contains(&0) {
        return Err(refused()); // binary
    }
    file.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err(refused());
    }
    // Made plain here, once, so that nothing after this point (the secret
    // check, an excerpt, a model) ever holds a control character from a file.
    Ok((filter::plain(&String::from_utf8_lossy(&bytes)), modified(&meta)))
}

// ------------------------------------- office files

type OfficeText = (Arc<str>, Arc<[Place]>);

/// Which file it is and which state of it, so that a changed or replaced file is read again.
#[derive(PartialEq, Clone, Copy)]
struct Stamp {
    size: u64,
    changed: Option<std::time::SystemTime>,
    #[cfg(unix)]
    on_disk: (u64, u64, i64, i64),
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Stamp {
            size: meta.len(),
            changed: meta.modified().ok(),
            #[cfg(unix)]
            on_disk: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// What office files said when they were last read; `None` for one that cannot be read.
#[derive(Default)]
struct Remembered {
    files: HashMap<PathBuf, (Stamp, Option<OfficeText>)>,
    bytes: usize,
}

static REMEMBERED: LazyLock<Mutex<Remembered>> = LazyLock::new(Mutex::default);

impl Remembered {
    fn keep(&mut self, path: PathBuf, stamp: Stamp, text: Option<OfficeText>) {
        let size = |text: &Option<OfficeText>| {
            // A name is counted with every place that has it, which is more than it takes.
            text.as_ref().map_or(0, |(text, places)| text.len() + places.iter().map(|place| size_of::<Place>() + place.name.len()).sum::<usize>())
        };
        self.bytes += size(&text);
        if let Some((_, old)) = self.files.insert(path, (stamp, text)) {
            self.bytes -= size(&old);
        }
        if self.bytes > MAX_REMEMBERED_BYTES || self.files.len() > 4 * LIMITS.files {
            *self = Self::default(); // starting over is rare, and costs only time
        }
    }
}

/// What the reader found, as lines under the same rules as any other text.
fn as_text(parts: Vec<office::Part>) -> OfficeText {
    let (mut text, mut places, mut at, mut heading) = (String::new(), Vec::<Place>::new(), 0, None);
    for part in parts {
        // Rows of a sheet come one by one: `sheet "Costs", row 12`.
        let row = part.place.rsplit_once(", row ").filter(|_| part.place.starts_with("sheet "));
        let (place, row) = match row.and_then(|(sheet, row)| Some((sheet, row.parse().ok()?))) {
            Some((sheet, row)) => (sheet, Some(row)),
            None => (part.place.as_str(), None),
        };
        // An empty line keeps a table on one page or sheet apart from the next, and so
        // do empty rows between two tables on one sheet.
        let follows = !part.starts && places.last().is_some_and(|last| row.is_some() && last.row.map(|first| first + at - last.from) == row);
        if at > 0 && (part.starts || row.is_some() && !follows) {
            text.push('\n');
            at += 1;
        }
        if part.starts {
            heading = row.map(|_| at);
        }
        if !follows {
            let name = match places.last().filter(|_| row.is_some() && !part.starts) {
                Some(last) => Arc::clone(&last.name),
                None => {
                    // Room is left for the number of a row.
                    let most = MAX_PLACE_CHARS - if row.is_some() { 14 } else { 1 };
                    let name = cut(&filter::plain(place).replace('\n', " "), most);
                    if filter::find_secret(&name).is_some() { "".into() } else { name.into() }
                }
            };
            places.push(Place { from: at, name, row, heading });
        }
        for line in part.lines {
            text.push_str(&filter::plain(&line).replace('\n', " "));
            text.push('\n');
            at += 1;
        }
    }
    (text.into(), places.into())
}

/// The text of one office file and when it last changed, from memory if it has not changed since.
fn read_office(root: &Path, relative: &Path, kind: office::Kind, until: Instant) -> Result<(OfficeText, u64), office::Unread> {
    let (file, meta) = open_to_read(root, relative, office::MAX_FILE_BYTES).map_err(|_| office::Unread::Never)?;
    let (path, stamp) = (root.join(relative), Stamp::of(&meta));
    let known = locked(&REMEMBERED).files.get(&path).filter(|(seen, _)| *seen == stamp).map(|(_, text)| text.clone());
    let text = match known {
        Some(text) => text,
        None => {
            let text = match office::read(kind, file, until.saturating_duration_since(Instant::now())) {
                Ok(parts) => Some(as_text(parts)),
                Err(office::Unread::Never) => None,
                Err(office::Unread::NotYet) => return Err(office::Unread::NotYet),
            };
            locked(&REMEMBERED).keep(path, stamp, text.clone());
            text
        }
    };
    text.map(|text| (text, modified(&meta))).ok_or(office::Unread::Never)
}

/// Reads the office files of one look, a few at a time. In place of each path, its text;
/// true if the time ran out before the last one.
fn office_files(root: &Path, wanted: &[(usize, PathBuf, office::Kind)], limits: &Limits) -> (Vec<(usize, TextFile)>, bool) {
    let until = Instant::now() + limits.office;
    let (next, late) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let found = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..OFFICE_READERS.min(wanted.len()) {
            scope.spawn(|| {
                while let Some((slot, relative, kind)) = wanted.get(next.fetch_add(1, Ordering::Relaxed)) {
                    match read_office(root, relative, *kind, until.min(Instant::now() + limits.office_each)) {
                        Ok(((text, places), modified)) => {
                            let file = TextFile { relative: sendable(relative), modified, text, places };
                            locked(&found).push((*slot, file));
                        }
                        Err(office::Unread::NotYet) => locked(&late).push((root.to_path_buf(), relative.clone(), *kind)),
                        Err(office::Unread::Never) => {}
                    }
                }
            });
        }
    });
    let late = std::mem::take(&mut *locked(&late));
    let any_late = !late.is_empty();
    read_later(late);
    (found.into_inner().unwrap_or_else(|broken| broken.into_inner()), any_late)
}

type Waiting = Vec<(PathBuf, PathBuf, office::Kind)>;

/// Finishes slow office files in the background, one at a time, for the next question.
fn read_later(files: Waiting) {
    /// What waits, and whether a thread is at work on it.
    static LATER: Mutex<(Waiting, bool)> = Mutex::new((Vec::new(), false));
    let mut later = locked(&LATER);
    for file in files {
        if !later.0.contains(&file) {
            later.0.push(file);
        }
    }
    if later.0.is_empty() || std::mem::replace(&mut later.1, true) {
        return;
    }
    thread::spawn(|| loop {
        let next = {
            let mut later = locked(&LATER);
            later.1 = !later.0.is_empty();
            later.0.pop()
        };
        let Some((root, relative, kind)) = next else { break };
        let _ = read_office(&root, &relative, kind, Instant::now() + ALL_THE_TIME);
    });
}

/// Reads every office file once, without hurry, so that the first question does not have to wait for them.
pub fn read_ahead(root: &Path, reach: &Reach, within: Duration) {
    text_files(root, reach, &Limits { office: within, office_each: ALL_THE_TIME, ..LIMITS });
}

/// Every readable text file under the folder, after the leave-out filter, and
/// whether a limit stopped the look before the end of the folder.
fn text_files(root: &Path, reach: &Reach, limits: &Limits) -> Look {
    let rules = Arc::new(Mutex::new(Rules::new(root, limits.rules)));
    let mut files: Vec<Option<TextFile>> = Vec::new();
    let mut wanted = Vec::new();
    let (mut looked_at, mut bytes, mut full) = (0, 0, false);
    for entry in entries(root, reach, Some(Arc::clone(&rules)), limits.entries) {
        looked_at += 1;
        // A symbolic link is reported as a link, not a file, so it is skipped.
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let Some(relative) = relative_of(root, entry.path()) else { continue };
        if filter::denied(&relative) || !reach.covers(&relative) {
            continue;
        }
        if files.len() >= limits.files || bytes >= limits.bytes {
            full = true;
            break;
        }
        if let Some(kind) = office::Kind::of(&relative) {
            wanted.push((files.len(), relative, kind, entry.metadata().map_or(0, |meta| meta.len())));
            files.push(None); // its place in the order, filled in below
            continue;
        }
        let Ok((text, modified)) = read_text(root, &relative, MAX_FILE_BYTES) else { continue };
        bytes += text.len() as u64;
        files.push(Some(TextFile { relative: sendable(&relative), modified, text: text.into(), places: Arc::new([]) }));
    }
    // Small files first: they are the quick ones.
    wanted.sort_by_key(|(_, _, _, size)| *size);
    let wanted: Vec<_> = wanted.into_iter().map(|(slot, relative, kind, _)| (slot, relative, kind)).collect();
    let (found, late) = office_files(root, &wanted, limits);
    full |= late;
    for (slot, file) in found {
        bytes += file.text.len() as u64;
        // They come out of memory, so they may take the look over the limit once more.
        if bytes < 2 * limits.bytes {
            files[slot] = Some(file);
        } else {
            full = true;
        }
    }
    let files = files.into_iter().flatten().collect();
    let rules = locked(&rules);
    Look { files, cut_short: full || rules.spent || looked_at >= limits.entries, unread_folders: rules.unread }
}

pub fn survey(root: &Path, reach: &Reach) -> Survey {
    let Look { files, cut_short, unread_folders } = text_files(root, reach, &LIMITS);
    let secret_lines = files
        .iter()
        .map(|file| {
            let lines: Vec<&str> = file.text.lines().collect();
            file.held_back(&lines).into_iter().filter(|held| *held).count()
        })
        .sum();
    // Count refused files even when git ignores them (a .env usually is).
    let mut never_read: Vec<String> = entries(root, reach, None, LIMITS.entries)
        .filter(|entry| entry.file_type().is_some_and(|kind| !kind.is_dir()))
        .filter_map(|entry| relative_of(root, entry.path()))
        .filter(|relative| filter::denied(relative) && reach.covers(relative))
        .map(|relative| sendable(&relative))
        .collect();
    never_read.sort();
    Survey { files: files.len(), paths: files.into_iter().map(|file| file.relative).collect(), never_read, secret_lines, cut_short, unread_folders }
}

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "has", "have", "had", "was", "were", "are", "did", "does", "what",
    "who", "how", "why", "when", "where", "which", "anyone", "anybody", "someone", "already",
    "tried", "try", "doing", "done", "been", "this", "that", "there", "their", "about", "from",
    "into", "our", "your", "you", "any", "can", "could", "should", "would", "get", "got", "use",
    "used", "using", "work", "working", "will", "his", "her", "its", "they", "them", "she", "him",
    "not", "but", "yet", "still", "just", "some", "now", "add", "make",
];

/// The words of a question worth matching on, lightly stemmed.
pub fn keywords(question: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    question
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| word.len() >= 3 && !STOP_WORDS.contains(word))
        .map(|word| {
            if word.len() > 5 && word.ends_with("ing") {
                word[..word.len() - 3].to_string()
            } else if word.len() > 3 && word.ends_with('s') && !word.ends_with("ss") {
                word[..word.len() - 1].to_string()
            } else {
                word.to_string()
            }
        })
        .filter(|word| seen.insert(word.clone()))
        .collect()
}

fn hits(haystack_lower: &str, words: &[String]) -> usize {
    words.iter().filter(|word| haystack_lower.contains(word.as_str())).count()
}

/// At most `most` characters, with a mark where text was cut off.
fn cut(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.to_string();
    }
    let mut kept: String = text.chars().take(most).collect();
    kept.push('…');
    kept
}

fn clip(text: &str) -> String {
    cut(text.trim(), EXCERPT_CHARS)
}

/// A line cut down to the stretch around the first of the words, if it is too long to
/// quote whole: a paragraph in a document is one line.
fn clip_around(line: &str, words: &[String]) -> String {
    let line = line.trim();
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= EXCERPT_CHARS {
        return line.to_string();
    }
    // Lower case can change a text's length, so the place is found character by character.
    let lower: Vec<char> = chars.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    let at = |word: &String| {
        let word: Vec<char> = word.chars().collect();
        lower.windows(word.len().max(1)).position(|part| part == word)
    };
    let hit = words.iter().filter_map(at).min().unwrap_or(0);
    let mut from = hit.saturating_sub(EXCERPT_CHARS / 3).min(chars.len() - EXCERPT_CHARS);
    if from > 0 {
        // Start at a word, if one starts soon.
        from += chars[from..].iter().take(20).position(|c| *c == ' ').map_or(0, |space| space + 1);
    }
    let kept: String = chars[from..].iter().collect();
    format!("{}{}", if from > 0 { "… " } else { "" }, cut(&kept, EXCERPT_CHARS - 2))
}

/// Whether lines give something away once they sit together, one under the other or as one sentence.
fn reads_as_secret(lines: &str) -> bool {
    filter::find_secret(lines).is_some() || filter::find_secret(&lines.replace('\n', " ")).is_some()
}

/// The matching line with one line either side, minus anything held back. In a sheet it
/// is the row and, above it, the first row, which says what the columns are.
fn excerpt(file: &TextFile, lines: &[&str], held: &[bool], index: usize, words: &[String]) -> String {
    let line = clip_around(lines[index], words);
    let heading = file.place(index).and_then(|place| place.heading);
    let around = match heading {
        Some(heading) if heading < index => vec![heading, index],
        Some(_) => vec![index],
        None => (index.saturating_sub(1)..=(index + 1).min(lines.len() - 1)).collect(),
    };
    let mut kept: Vec<&str> = Vec::new();
    for at in around {
        let text = if at == index { line.as_str() } else { lines[at].trim() };
        if !held[at] && !text.is_empty() {
            kept.push(text);
        }
    }
    let joined = kept.join("\n");
    // Two harmless lines can read as a secret once they sit together
    // ("password:" above "hunter3"). Then only the matching line is quoted, and
    // also when its neighbours would push it out of what is sent.
    if joined.chars().count() > EXCERPT_CHARS || reads_as_secret(&joined) {
        return line;
    }
    joined
}

/// A finding in a file, and what a model may read about it: the lines around
/// it, under the same rule as the excerpt. Held-back lines are gone, and if
/// what is left reads as a secret once joined, the model gets the excerpt only.
fn quote(file: &TextFile, lines: &[&str], held: &[bool], index: usize, words: &[String], excerpt: String) -> (Finding, String) {
    let from = index.saturating_sub(CONTEXT_LINES);
    let to = (index + CONTEXT_LINES).min(lines.len() - 1);
    let place = file.place(index);
    let heading = place.and_then(|place| place.heading).filter(|heading| *heading < from);
    let around: Vec<String> = heading
        .into_iter()
        .chain(from..=to)
        .filter(|i| !held[*i])
        .map(|i| if i == index { clip_around(lines[i], words) } else { cut(lines[i].trim_end(), EXCERPT_CHARS) })
        .collect();
    let around = around.join("\n");
    let text = if reads_as_secret(&around) { &excerpt } else { &around };
    let modified = ymd(file.modified);
    let place = place.map(|place| place.of(index)).filter(|name| !name.is_empty());
    let spot = match &place {
        Some(place) => place.clone(),
        None => format!("around line {}", index + 1),
    };
    let source = format!("{}, {spot}, last changed {modified}:\n{text}", file.relative);
    (Finding::File { path: file.relative.clone(), line: index + 1, place, modified, excerpt }, source)
}

fn ymd(seconds: u64) -> String {
    ymd_of((seconds / 86_400) as i64)
}

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm), UTC.
pub fn ymd_of(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

struct Commit {
    sha: String,
    date: String,
    subject: String,
    /// A later commit, itself still standing, reverted this one.
    undone: bool,
}

impl Commit {
    /// The commit as a finding, and as a model may read it.
    fn found(&self) -> (Finding, String) {
        let (subject, dead_end) = (clip(&self.subject), self.undone || is_dead_end(&self.subject));
        let note = if dead_end { " (later reverted or given up)" } else { "" };
        let source = format!("commit {} on {}{note}:\n{subject}", self.sha, self.date);
        (Finding::Commit { sha: self.sha.clone(), date: self.date.clone(), subject, dead_end }, source)
    }
}

/// True when anything under `.git` is neither a file nor a folder, or there is
/// too much there to check. A link leads outside; a pipe where git expects a
/// file (`.git/HEAD`, say) makes git wait for a writer that never comes.
fn holds_more_than_files(git_dir: &Path) -> bool {
    let mut waiting = vec![git_dir.to_path_buf()];
    let mut seen = 0;
    while let Some(folder) = waiting.pop() {
        let Ok(listing) = fs::read_dir(&folder) else { return true };
        for entry in listing {
            seen += 1;
            let Ok(entry) = entry else { return true };
            // `file_type` describes the entry itself: it does not follow a link.
            let Ok(kind) = entry.file_type() else { return true };
            if !(kind.is_file() || kind.is_dir()) || seen > MAX_GIT_ENTRIES {
                return true;
            }
            if kind.is_dir() {
                waiting.push(entry.path());
            }
        }
    }
    false
}

/// True when the repository's own settings pull in a settings file from
/// somewhere else (`include.path`, `includeIf`). Any mention of such a section
/// counts, even in a comment: the cost of a wrong guess is only that history
/// is not read.
fn includes_other_settings(git_dir: &Path) -> bool {
    ["config", "config.worktree"].iter().any(|name| {
        let path = git_dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
            // Not a settings file anyone wrote by hand: left unread, and so is history.
            Ok(meta) if !meta.is_file() || meta.len() > MAX_FILE_BYTES => true,
            Ok(_) => fs::read(&path).map_or(true, |text| String::from_utf8_lossy(&text).to_lowercase().contains("[include")),
        }
    })
}

/// True when the folder is a repository root that keeps its history inside
/// itself. A `.git` that is a file or a link (worktree, submodule) points at
/// history stored somewhere else. So do `commondir` and `alternates` inside a
/// real one, a link (or a pipe, or a device) anywhere in it, and settings that
/// include another file.
fn history_is_inside(root: &Path) -> bool {
    let git_dir = root.join(".git");
    fs::symlink_metadata(&git_dir).is_ok_and(|meta| meta.is_dir())
        && !git_dir.join("commondir").exists()
        && !git_dir.join("objects/info/alternates").exists()
        && !holds_more_than_files(&git_dir)
        && !includes_other_settings(&git_dir)
}

/// The owner's PATH with every entry dropped that is relative, or inside the
/// project folder. Git is started from inside the folder, where a relative
/// entry would mean "look for programs in the project".
fn path_outside(root: &Path, path: &OsStr) -> OsString {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let kept = std::env::split_paths(path)
        .filter(|entry| entry.is_absolute())
        .filter_map(|entry| entry.canonicalize().ok())
        .filter(|entry| !entry.starts_with(&root));
    std::env::join_paths(kept).unwrap_or_default()
}

/// How many commit messages there are to ask about.
pub fn history(root: &Path) -> usize {
    commits(root).len()
}

/// The newest commits, newest first. Subjects only: bodies and changes are not read.
fn commits(root: &Path) -> Vec<Commit> {
    commits_with(root, &std::env::var_os("PATH").unwrap_or_default(), GIT_DEADLINE)
}

fn commits_with(root: &Path, path: &OsStr, within: Duration) -> Vec<Commit> {
    let path = path_outside(root, path);
    // Found here rather than by the system's own search, so that the program
    // that runs is known to be outside the folder.
    let git = std::env::split_paths(&path).map(|folder| folder.join("git")).find(|git| git.is_file());
    let Some(git) = git.filter(|_| history_is_inside(root)) else { return Vec::new() };
    let child = Command::new(git)
        // Run from inside the folder, with the repository named outright, so
        // git never searches upward: an empty `.git` here would otherwise show
        // the history of a folder above.
        .current_dir(root)
        .args(["--git-dir=.git", "--no-pager", "-c", "core.fsmonitor=false"])
        // Names are not asked for, so the project's `.mailmap` has nothing to
        // add; git would open it all the same, and wait on it if it is a pipe.
        .args(["-c", "log.mailmap=false", "log", "-n", COMMITS_READ])
        // The project's own .git/config is not trusted to stay harmless:
        // `log.showSignature` there makes git run whatever `gpg.program` names.
        .args(["--no-show-signature", "--date=short-local", "--pretty=format:%h%x1f%ad%x1f%s"])
        // Nothing from this process's environment (GIT_DIR and friends, the
        // owner's model key) and none of the owner's or the machine's git
        // settings reach this git.
        .env_clear()
        .env("PATH", path)
        // Days are counted in UTC, the same as the "modified" day of a file.
        .env("TZ", "UTC")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        // Reading history must never fetch objects that are missing locally.
        // The second line is for a git too old to know the first: no real
        // transport is called "none", so none is allowed, whatever the
        // repository's settings say.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "none")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return Vec::new() };
    // Read on a thread of its own, so that the wait ends on time: the checks
    // above cannot rule out every repository that makes git hang.
    let deadline = Instant::now() + within;
    let pipe = child.stdout.take();
    let (done, wait) = mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::new();
        let read = pipe.map(|pipe| pipe.take(MAX_HISTORY_BYTES).read_to_end(&mut output));
        let _ = done.send(matches!(read, Some(Ok(_))).then_some(output));
    });
    let output = wait.recv_timeout(within).ok().flatten().filter(|output| (output.len() as u64) < MAX_HISTORY_BYTES);
    let finished = output.is_some()
        && loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                _ => break false,
            }
        };
    if !finished {
        let _ = child.kill();
        let _ = child.wait();
    }
    let Some(output) = output.filter(|_| finished) else { return Vec::new() };
    let mut history: Vec<Commit> = String::from_utf8_lossy(&output)
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\u{1f}');
            let (sha, date, subject) = (parts.next()?, parts.next()?, parts.next()?);
            // What git prints is shown to people and sent on, like file text:
            // an id is hex, a day is digits, and the subject is made plain.
            let well_formed = !sha.is_empty()
                && sha.bytes().all(|b| b.is_ascii_hexdigit())
                && date.len() == 10
                && date.bytes().all(|b| b.is_ascii_digit() || b == b'-');
            well_formed.then(|| Commit {
                sha: sha.to_string(),
                date: date.to_string(),
                subject: filter::plain(subject),
                undone: false,
            })
        })
        .collect();
    mark_undone(&mut history);
    history
}

/// Marks each commit (newest first) that a later commit took back.
///
/// `git revert` and GitHub both title the undoing commit `Revert "<subject>"`,
/// and git titles the revert of a revert `Reapply "<subject>"`. A revert that
/// was itself undone no longer counts against the original.
fn mark_undone(history: &mut [Commit]) {
    for index in 0..history.len() {
        let subject = &history[index].subject;
        let mut undoing = vec![format!("Revert \"{subject}\"")];
        if let Some(original) = subject.strip_prefix("Revert ") {
            undoing.push(format!("Reapply {original}"));
        }
        let undone = history[..index]
            .iter()
            .any(|newer| !newer.undone && undoing.iter().any(|title| newer.subject.starts_with(title)));
        history[index].undone = undone;
    }
}

/// A subject that says, in its own words, that something was given up on.
fn is_dead_end(subject: &str) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            Regex::new(r"(?i)\b(revert(s|ed|ing)?|roll(ed)? ?back|abandon(ed)?|drop(ped)?|did ?n[o']t work|does ?n[o']t work|gave up)\b")
                .expect("pattern compiles")
        })
        .is_match(subject)
}

fn asks_for_status(question: &str) -> bool {
    let q = question.to_lowercase();
    ["working on", "doing", "status", "up to", "progress", "lately", "today", "recent", "latest"]
        .iter()
        .any(|phrase| q.contains(phrase))
}

/// What changed most recently: the fallback for "what is she working on?".
fn recent(files: &[TextFile], history: &[Commit]) -> Vec<(Finding, String)> {
    let mut found: Vec<(Finding, String)> = history
        .iter()
        .filter(|commit| filter::find_secret(&commit.subject).is_none())
        .take(5)
        .map(Commit::found)
        .collect();
    let mut newest: Vec<&TextFile> = files.iter().collect();
    newest.sort_by(|a, b| b.modified.cmp(&a.modified));
    for file in newest.into_iter().take(4) {
        let lines: Vec<&str> = file.text.lines().collect();
        let held = file.held_back(&lines);
        let first = (0..lines.len()).find(|index| !held[*index] && !lines[*index].trim().is_empty());
        if let Some(index) = first {
            found.push(quote(file, &lines, &held, index, &[], clip(lines[index])));
        }
    }
    found
}

pub fn answer(root: &Path, reach: &Reach, question: &str) -> Answer {
    answer_within(root, reach, question, &LIMITS)
}

fn answer_within(root: &Path, reach: &Reach, question: &str, limits: &Limits) -> Answer {
    let words = keywords(question);
    let files = text_files(root, reach, limits).files;
    // A subject can speak of any file, so history goes with the whole folder or not at all.
    let history = if reach.is_whole() { commits(root) } else { Vec::new() };
    // With two or more words to go on, one word alone is not a match.
    let needed = words.len().min(2);
    let mut held_back = 0;
    let mut found: Vec<(Finding, String)> = Vec::new();
    // Best line per file: (score, modified, finding and its source)
    let mut scored: Vec<(usize, u64, (Finding, String))> = Vec::new();

    // What is held back is set aside before the question is looked at, and
    // the same work is done whatever the question: were its words tried on a
    // held-back line, the answer (a count, or the time it took) would tell an
    // asker whether a guess at a secret was right, one character at a time.
    let quotable = history.iter().filter(|commit| filter::find_secret(&commit.subject).is_none());
    for commit in quotable.filter(|commit| !words.is_empty() && hits(&commit.subject.to_lowercase(), &words) >= needed) {
        if found.len() < MAX_COMMIT_FINDINGS {
            found.push(commit.found());
        }
    }
    for file in &files {
        let lines: Vec<&str> = file.text.lines().collect();
        let held = file.held_back(&lines);
        held_back += held.iter().filter(|held| **held).count();
        if words.is_empty() {
            continue;
        }
        let in_path = hits(&file.relative.to_lowercase(), &words);
        // (line index, words found in the line)
        let matching = (0..lines.len())
            .filter(|index| !held[*index])
            .map(|index| (index, hits(&lines[index].to_lowercase(), &words)))
            .filter(|(_, in_line)| *in_line > 0)
            // A row is read together with its headings: "amount paid for the venue" is
            // answered by the row that says "Venue", not by the one that says "Amount".
            .map(|(index, in_line)| {
                let heading = file.place(index).and_then(|place| place.heading).filter(|heading| *heading != index && !held[*heading]);
                let both = heading.map(|heading| format!("{} {}", lines[heading], lines[index]).to_lowercase());
                (index, both.map_or(in_line, |both| hits(&both, &words)))
            })
            // The name of a sheet or a section counts for the lines in it, as a file's name does.
            .map(|(index, in_line)| (index, in_line, file.place(index).map_or(0, |place| hits(&place.name.to_lowercase(), &words))))
            .filter(|(_, in_line, in_place)| in_line + in_place + in_path >= needed);
        // Reversed, so that of equally good lines the first in the file wins.
        if let Some((index, in_line, in_place)) = matching.rev().max_by_key(|(_, in_line, in_place)| 2 * in_line + in_place) {
            let quoted = quote(file, &lines, &held, index, &words, excerpt(file, &lines, &held, index, &words));
            scored.push((in_line * 2 + in_place + in_path, file.modified, quoted));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    found.extend(scored.into_iter().take(MAX_FILE_FINDINGS).map(|(_, _, quoted)| quoted));

    if found.is_empty() && asks_for_status(question) {
        found = recent(&files, &history);
    }

    let (findings, sources): (Vec<Finding>, Vec<String>) = found.into_iter().unzip();
    Answer {
        status: if findings.is_empty() { "nothing" } else { "found" },
        findings,
        held_back,
        files_read: files.len(),
        sources,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const QUESTION: &str = "Has anyone tried rate limiting on the import API?";

    /// A temporary project folder holding the given files.
    fn folder(files: &[(&str, &str)]) -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            write(dir.path(), path, text);
        }
        dir
    }

    fn write(root: &Path, path: &str, text: &str) {
        let full = root.join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, text).unwrap();
    }

    /// Git for setting up fixtures, cut off from this machine's own settings.
    fn git(dir: &Path, args: &[&str]) {
        let done = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git is installed");
        assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
    }

    fn make_repository(dir: &Path) {
        git(dir, &["init", "-q"]);
        git(dir, &["config", "user.name", "Test Person"]);
        git(dir, &["config", "user.email", "test@example.invalid"]);
        git(dir, &["config", "commit.gpgsign", "false"]);
    }

    fn commit(dir: &Path, path: &str, text: &str, subject: &str) {
        write(dir, path, text);
        git(dir, &["add", "--all"]);
        git(dir, &["commit", "-q", "-m", subject]);
    }

    fn ask(dir: &Path, question: &str) -> Answer {
        answer(dir, &Reach::whole(), question)
    }

    /// Everything that would leave the machine for this answer: what goes to
    /// the hub, then what a model would be given to read.
    fn sent(found: &Answer) -> String {
        format!("{}\n{}", serde_json::to_string(found).unwrap(), found.sources.join("\n"))
    }

    fn file_paths(found: &Answer) -> Vec<&str> {
        found
            .findings
            .iter()
            .filter_map(|finding| match finding {
                Finding::File { path, .. } => Some(path.as_str()),
                Finding::Commit { .. } => None,
            })
            .collect()
    }

    /// (subject, dead_end) of each commit finding, in order.
    fn commit_subjects(found: &Answer) -> Vec<(&str, bool)> {
        found
            .findings
            .iter()
            .filter_map(|finding| match finding {
                Finding::Commit { subject, dead_end, .. } => Some((subject.as_str(), *dead_end)),
                Finding::File { .. } => None,
            })
            .collect()
    }

    #[test]
    fn keywords_drop_filler_and_stem() {
        assert_eq!(keywords(QUESTION), ["rate", "limit", "import", "api"]);
        assert_eq!(keywords("what is she doing"), Vec::<String>::new());
    }

    #[test]
    fn dates_come_out_right() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(1_796_083_200), "2026-12-01");
        assert_eq!(ymd(951_782_400), "2000-02-29");
    }

    #[test]
    fn dead_ends_are_recognised() {
        assert!(is_dead_end("Revert \"route through the Acme VPN\""));
        assert!(is_dead_end("Dropped the Redis limiter, staging has no Redis"));
        assert!(!is_dead_end("Add rate limiter for the import API"));
    }

    // ---- files refused by name

    const REFUSED: &[(&str, &str)] = &[
        ("notes.md", "Rate limit on the import API: tried nginx, worked\n"),
        (".env", "IMPORT_API_RATE_LIMIT=zebra-one\n"),
        ("secrets/x.md", "rate limit for the import API is zebra-two\n"),
        ("deploy.pem", "rate limit import api zebra-three\n"),
    ];

    #[test]
    fn a_file_refused_by_name_is_never_quoted() {
        let dir = folder(REFUSED);
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert!(!sent(&found).contains("zebra"));
        assert_eq!(found.files_read, 1);
        assert_eq!(survey(dir.path(), &Reach::whole()).never_read, [".env", "deploy.pem", "secrets/x.md"]);
    }

    #[test]
    fn a_refused_file_stays_refused_when_git_ignores_it() {
        let dir = folder(REFUSED);
        make_repository(dir.path());
        write(dir.path(), ".gitignore", ".env\nsecrets/\n");
        git(dir.path(), &["add", "notes.md", ".gitignore"]);
        git(dir.path(), &["commit", "-q", "-m", "first notes"]);
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert!(!sent(&found).contains("zebra"));
        // Still counted as never read, although git would not list them.
        assert_eq!(survey(dir.path(), &Reach::whole()).never_read, [".env", "deploy.pem", "secrets/x.md"]);
    }

    // ---- secret-looking lines

    #[test]
    fn a_secret_line_is_never_quoted_even_as_a_neighbour() {
        let dir = folder(&[(
            "notes.md",
            "# Staging notes\n\
             Rate limit on the import API: tried nginx\n\
             IMPORT_API_PASSWORD=hunter3 for the rate limit dashboard\n\
             unrelated line\n\
             password: hunter4\n",
        )]);
        let found = ask(dir.path(), QUESTION);
        // Line 3 matches the question and sits right under the quoted line 2:
        // it is dropped from the excerpt, and the harmless line above is kept.
        let [Finding::File { line: 2, excerpt, .. }] = &found.findings[..] else { panic!("{}", sent(&found)) };
        assert_eq!(excerpt, "# Staging notes\nRate limit on the import API: tried nginx");
        // Both secret lines are counted for the owner, the one that has
        // nothing to do with the question included.
        assert_eq!(found.held_back, 2);
        assert_eq!(survey(dir.path(), &Reach::whole()).secret_lines, 2);
    }

    #[test]
    fn a_question_learns_nothing_from_a_held_back_line() {
        let dir = folder(&[
            ("config.yml", "service: import\ndb_password: tangerine4821\n"),
            ("notes.md", "the import service reads config.yml\n"),
        ]);
        make_repository(dir.path());
        commit(dir.path(), "ops.md", "rotated\n", "Rotate db password=tangerine4821 for import");
        // A right guess at the next character and a wrong one: before, the
        // count of held-back matches told them apart.
        let answers: Vec<Answer> = ["password tangerine4", "password tangerine5", "import service tangerine4821", "import service zebra"]
            .iter()
            .map(|question| ask(dir.path(), question))
            .collect();
        for found in &answers {
            assert!(!sent(found).contains("tangerine"), "{}", sent(found));
            assert_eq!(found.held_back, 1);
        }
        assert_eq!(sent(&answers[0]), sent(&answers[1]));
        assert_eq!((answers[0].status, answers[0].findings.len()), ("nothing", 0));
        // Words that are also on lines that may be quoted find those lines, and only those.
        assert_eq!(sent(&answers[2]), sent(&answers[3]));
        let mut paths = file_paths(&answers[2]);
        paths.sort();
        assert_eq!(paths, ["config.yml", "notes.md"]);
        assert!(commit_subjects(&answers[2]).is_empty());
    }

    #[test]
    fn a_bare_token_on_a_line_of_its_own_is_never_quoted() {
        let dir = folder(&[(
            "ops.md",
            "Import API rate limit key, ask Ben before using:\nnxS2PFOiTAZpffpskcYqSUXm7LcT4Tps\n",
        )]);
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["ops.md"]);
        assert!(!sent(&found).contains("nxS2PFOi"), "{}", sent(&found));
        assert_eq!(survey(dir.path(), &Reach::whole()).secret_lines, 1);
    }

    #[test]
    fn what_a_model_may_read_is_wider_but_under_the_same_rule() {
        let runbook: String = (1..=40)
            .map(|n| match n {
                15 => "IMPORT_API_PASSWORD=hunter9\n".to_string(),
                20 => "Rate limit on the import API: tried nginx\n".to_string(),
                25 => "nxS2PFOiTAZpffpskcYqSUXm7LcT4Tps\n".to_string(),
                _ => format!("step {n} of the runbook\n"),
            })
            .collect();
        let dir = folder(&[("runbook.md", &runbook), (".env", "rate limit import api zebra\n")]);
        let found = ask(dir.path(), QUESTION);
        let [source] = &found.sources[..] else { panic!("{}", sent(&found)) };
        assert!(source.starts_with("runbook.md, around line 20, last changed "), "{source}");
        // Twelve lines either side, and no further.
        assert!(source.contains("step 8 of") && source.contains("step 32 of"), "{source}");
        assert!(!source.contains("step 7 of") && !source.contains("step 33 of"), "{source}");
        for held_back in ["hunter9", "nxS2PFOi", "zebra"] {
            assert!(!source.contains(held_back), "{source}");
        }
    }

    #[test]
    fn control_characters_never_come_out_of_a_file_or_a_commit() {
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(
            root,
            "notes.md",
            "rate limit \u{1b}[2Jon the import api\u{7}\r\nnext \u{1b}]0;title\u{7}line\u{202e}\n",
            "Add rate limiter \u{1b}[31mfor the import\u{8} API",
        );
        let found = ask(root, QUESTION);
        let [Finding::Commit { subject, .. }, Finding::File { excerpt, .. }] = &found.findings[..] else {
            panic!("{}", sent(&found))
        };
        assert_eq!(subject, "Add rate limiter for the import  API");
        assert_eq!(excerpt, "rate limit on the import api\nnext line");
        for text in [subject, excerpt, &found.sources[0], &found.sources[1]] {
            assert!(!text.contains(|c: char| c.is_control() && c != '\n'), "{text:?}");
        }
    }

    #[test]
    fn a_file_with_only_secret_matches_gives_nothing() {
        let dir = folder(&[("ops.txt", "import api rate limit token: 3f9a1c7e5b2d4f6a8c0e\n")]);
        let found = ask(dir.path(), QUESTION);
        assert_eq!((found.status, found.findings.len()), ("nothing", 0));
    }

    #[test]
    fn two_harmless_lines_are_not_joined_into_a_secret() {
        let dir = folder(&[("notes.md", "the import api rate limit password:\nhunter5\n")]);
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert!(!sent(&found).contains("hunter5"));
    }

    #[test]
    fn the_body_of_a_private_key_is_never_quoted() {
        let key = "-----BEGIN RSA PRIVATE KEY-----\n\
                   MIIEowIBAAKCAQEAimportapiratelimit\n\
                   -----END RSA PRIVATE KEY-----\n";
        let dir = folder(&[("deploy-key.txt", key)]);
        // By a word that happens to sit in the key, and by the "newest files" route.
        for question in [QUESTION, "what is she working on?"] {
            let found = ask(dir.path(), question);
            assert!(found.findings.is_empty(), "{}", sent(&found));
        }
    }

    #[test]
    fn long_lines_odd_bytes_and_odd_names_are_handled() {
        let dir = folder(&[
            ("long.md", &format!("rate limit import api {}\n", "x".repeat(100_000))),
            ("long-line.md", &format!("rate limit import api {} password=hunter6\n", "x".repeat(5_000))),
            ("odd\nname \u{1b}[31m.md", "rate limit import api \u{1b}[2J notes\n"),
        ]);
        fs::write(
            dir.path().join("latin1.txt"),
            b"rate limit import api caf\xe9\nPASSWORD=\xffhunter7 rate limit import api\n",
        )
        .unwrap();
        let found = ask(dir.path(), QUESTION);
        assert_eq!(found.findings.len(), 3);
        assert_eq!(found.held_back, 2);
        assert!(!sent(&found).contains("hunter"));
        for finding in &found.findings {
            let Finding::File { path, excerpt, .. } = finding else { panic!("no commits here") };
            assert!(excerpt.chars().count() <= EXCERPT_CHARS + 1);
            assert!(!path.contains(char::is_control) && !excerpt.contains('\u{1b}'), "{path:?} {excerpt:?}");
        }
    }

    // ---- staying inside the folder

    #[cfg(unix)]
    #[test]
    fn a_link_that_points_outside_is_not_followed() {
        use std::os::unix::fs::symlink;
        let outside = folder(&[("plan.md", "rate limit import api zebra\n")]);
        let dir = folder(&[("notes.md", "rate limit on the import api: nginx\n")]);
        symlink(outside.path().join("plan.md"), dir.path().join("linked.md")).unwrap();
        symlink(outside.path(), dir.path().join("linked-folder")).unwrap();
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert_eq!(found.files_read, 1);
        assert!(!sent(&found).contains("zebra"));
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_link_to_a_file_outside_is_not_read() {
        let outside = folder(&[("plan.md", "rate limit import api zebra\n")]);
        let dir = folder(&[("notes.md", "rate limit on the import api: nginx\n")]);
        fs::hard_link(outside.path().join("plan.md"), dir.path().join("linked.md")).unwrap();
        let found = ask(dir.path(), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert_eq!(found.files_read, 1);
        assert!(!sent(&found).contains("zebra"));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_swapped_for_a_link_after_it_was_checked_is_not_read() {
        use std::os::unix::fs::symlink;
        let outside = folder(&[("plan.md", "zebra\n"), ("more/notes.md", "zebra\n")]);
        let dir = folder(&[("notes.md", "plain\n"), ("sub/notes.md", "plain\n")]);
        let root = dir.path();
        let read = |path: &str| read_text(root, Path::new(path), MAX_FILE_BYTES).ok().map(|(text, _)| text);
        assert_eq!(read("notes.md").as_deref(), Some("plain\n"));
        assert_eq!(read("sub/notes.md").as_deref(), Some("plain\n"));
        // What the walk saw as a file is a link by the time it is opened.
        fs::remove_file(root.join("notes.md")).unwrap();
        symlink(outside.path().join("plan.md"), root.join("notes.md")).unwrap();
        assert_eq!(read("notes.md"), None);
        // The same one level up: the folder the file was in is now a link.
        fs::remove_dir_all(root.join("sub")).unwrap();
        symlink(outside.path().join("more"), root.join("sub")).unwrap();
        assert_eq!(read("sub/notes.md"), None);
        // And a path is never allowed to climb out.
        assert_eq!(read("../plan.md"), None);
    }

    #[test]
    fn one_look_at_the_folder_reads_a_bounded_amount() {
        let dir = folder(&[]);
        for n in 0..12 {
            write(dir.path(), &format!("notes/n{n:02}.md"), "rate limit import api\n");
        }
        let look = |limits: &Limits| {
            let seen = text_files(dir.path(), &Reach::whole(), limits);
            (seen.files.len(), seen.cut_short)
        };
        assert_eq!(look(&LIMITS), (12, false));
        assert_eq!(look(&Limits { files: 5, ..LIMITS }), (5, true));
        // Each file is 22 bytes: the third takes the count past 50.
        assert_eq!(look(&Limits { bytes: 50, ..LIMITS }), (3, true));
        // The folder itself, `notes`, and two files in it.
        assert_eq!(look(&Limits { entries: 4, ..LIMITS }), (2, true));
        let found = answer_within(dir.path(), &Reach::whole(), QUESTION, &Limits { files: 5, ..LIMITS });
        assert_eq!((found.files_read, found.findings.len()), (5, 5));
    }

    #[test]
    fn build_output_is_skipped_but_a_project_called_build_is_read() {
        let parent = folder(&[
            ("build/notes.md", "rate limit import api\n"),
            ("build/node_modules/pkg/readme.md", "rate limit import api\n"),
            ("build/target/out.txt", "rate limit import api\n"),
        ]);
        let found = ask(&parent.path().join("build"), QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        assert_eq!(found.files_read, 1);
    }

    #[test]
    fn gitignore_inside_the_folder_counts_without_a_repository() {
        let dir = folder(&[
            (".gitignore", "drafts/\n"),
            ("drafts/idea.md", "rate limit import api zebra\n"),
            ("notes.md", "rate limit import api\n"),
        ]);
        assert_eq!(file_paths(&ask(dir.path(), QUESTION)), ["notes.md"]);
    }

    /// The names of the notes one look reads (the ignore files themselves are text too).
    fn notes_read(root: &Path) -> Vec<String> {
        let seen = text_files(root, &Reach::whole(), &LIMITS);
        seen.files.into_iter().map(|file| file.relative).filter(|name| !name.ends_with("ignore")).collect()
    }

    #[test]
    fn ignore_files_mean_what_they_did_when_the_walker_read_them() {
        let text = "rate limit import api\n";
        let dir = folder(&[
            (".gitignore", "# build output\n*.log\n/top.md\nout/\n!keep.log\nwanted.md\n\u{feff}[broken\n"),
            (".ignore", "private.md\n!sub/wanted.md\n"),
            ("a.log", text),
            ("keep.log", text),
            ("top.md", text),
            ("private.md", text),
            ("wanted.md", text),
            ("out/x.md", text),
            ("other/local.md", text),
            ("sub/.gitignore", "!b.log\nlocal.md\nprivate.md\n"),
            ("sub/b.log", text),
            ("sub/c.log", text),
            ("sub/local.md", text),
            ("sub/top.md", text),
            ("sub/wanted.md", text),
            ("sub/deep/private.md", text),
            ("sub/deep/d.log", text),
        ]);
        // Nearest folder first; `.ignore` before `.gitignore`; "/" ties a
        // pattern to its own folder; a folder left out is not entered.
        assert_eq!(notes_read(dir.path()), ["keep.log", "other/local.md", "sub/b.log", "sub/top.md", "sub/wanted.md"]);
    }

    /// A named pipe: whoever opens it to read waits until someone writes.
    #[cfg(unix)]
    fn pipe_at(path: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    #[cfg(unix)]
    #[test]
    fn an_ignore_file_that_is_a_link_or_a_pipe_is_not_opened() {
        use std::os::unix::fs::symlink;
        // Rules kept outside the folder, which would put back what the owner left out.
        let outside = folder(&[("rules", "!draft.md\n")]);
        let dir = folder(&[
            (".gitignore", "draft.md\n"),
            ("notes.md", "rate limit import api\n"),
            ("sub/draft.md", "rate limit import api zebra\n"),
            ("sub/kept.md", "rate limit import api\n"),
        ]);
        let root = dir.path().to_path_buf();
        assert_eq!(notes_read(&root), ["notes.md", "sub/kept.md"]);

        let rules = outside.path().join("rules");
        let planted: [(&str, Box<dyn Fn(&Path)>); 4] = [
            (".gitignore", Box::new(|at| symlink(&rules, at).unwrap())),
            (".ignore", Box::new(|at| symlink("/dev/zero", at).unwrap())),
            (".gitignore", Box::new(|at| fs::hard_link(&rules, at).unwrap())),
            (".ignore", Box::new(pipe_at)),
        ];
        for (name, plant) in planted {
            let at = root.join("sub").join(name);
            plant(&at);
            // On a thread, so that an agent left waiting on the pipe fails this test instead of stopping it.
            let (done, wait) = mpsc::channel();
            let folder = root.clone();
            thread::spawn(move || done.send((notes_read(&folder), sent(&ask(&folder, QUESTION)), survey(&folder, &Reach::whole()))));
            let (read, sent, seen) = wait.recv_timeout(Duration::from_secs(20)).expect("the look never came back");
            // Its rules are unknown, so the folder it is in is not read; the rest is.
            assert_eq!(read, ["notes.md"], "with {name} planted");
            assert!(!sent.contains("zebra"), "{sent}");
            assert_eq!((seen.files, seen.unread_folders), (2, 1));
            fs::remove_file(at).unwrap();
        }
        assert_eq!(notes_read(&root), ["notes.md", "sub/kept.md"]);
    }

    #[test]
    fn ignore_files_are_capped_and_parsed_once() {
        let dir = folder(&[
            (".gitignore", "drafts/\n"),
            ("notes.md", "rate limit import api\n"),
            ("big/notes.md", "rate limit import api\n"),
            // Nothing but comments, and over the limit for one ignore file.
            ("big/.gitignore", &"# padding\n".repeat(7_000)),
        ]);
        let root = dir.path();
        assert_eq!(notes_read(root), ["notes.md"]);
        assert_eq!(survey(root, &Reach::whole()).unread_folders, 1);

        // The same text for the same folder is not parsed a second time.
        let text = |rules: &str| [String::new(), rules.to_string()];
        let first = parsed(root, text("drafts/\n")).unwrap();
        assert!(Arc::ptr_eq(&first, &parsed(root, text("drafts/\n")).unwrap()));
        assert!(!Arc::ptr_eq(&first, &parsed(root, text("other/\n")).unwrap()));

        // All the ignore files of one look share a limit; past it the look stops.
        let seen = text_files(root, &Reach::whole(), &Limits { rules: 4, ..LIMITS });
        assert_eq!((seen.files.len(), seen.cut_short, seen.unread_folders), (0, true, 0));
    }

    #[test]
    fn the_owners_own_patterns_leave_files_out() {
        let dir = folder(&[
            ("private/idea.md", "rate limit import api zebra\n"),
            ("notes.md", "rate limit import api\n"),
        ]);
        let found = answer(dir.path(), &Reach { skip: vec!["private/".into()], ..Reach::whole() }, QUESTION);
        assert_eq!(file_paths(&found), ["notes.md"]);
        // A pattern that cannot be understood stops all reading.
        let broken = ["notes[".to_string()];
        assert!(leave_out(dir.path(), &broken).is_err());
        assert_eq!(answer(dir.path(), &Reach { skip: broken.to_vec(), ..Reach::whole() }, QUESTION).files_read, 0);
    }

    #[test]
    fn only_what_is_shared_is_looked_at() {
        let line = "Rate limit on the import API: tried nginx\n";
        let dir = folder(&[("docs/a.md", line), ("docs/deep/b.md", line), ("docs-old/c.md", line), ("notes.md", line), ("docs/.env", "x"), ("top.pem", "x")]);
        let root = dir.path();
        make_repository(root);
        commit(root, "readme.md", "hello\n", "Rate limit on the import API: gave up");
        let shares = |share: &[&str]| Reach { share: share.iter().map(|path| path.to_string()).collect(), ..Reach::whole() };
        let asked = |share: &[&str]| answer(root, &shares(share), QUESTION);
        let paths = |share: &[&str]| {
            let found = asked(share);
            let mut paths: Vec<String> = file_paths(&found).into_iter().map(String::from).collect();
            paths.sort();
            (paths, commit_subjects(&found).len())
        };
        assert_eq!(paths(&["."]).1, 1);
        assert_eq!(paths(&["."]).0.len(), 4);
        // A commit's subject can speak of any file, so it goes only with the whole folder.
        assert_eq!(paths(&["docs"]), (vec!["docs/a.md".into(), "docs/deep/b.md".into()], 0));
        assert_eq!(paths(&["docs/deep", "notes.md"]), (vec!["docs/deep/b.md".into(), "notes.md".into()], 0));
        for none in [&[] as &[&str], &["gone"], &[""], &["doc"]] {
            assert_eq!(paths(none), (vec![], 0), "{none:?}");
            assert!(asked(none).findings.is_empty());
        }
        // "What is she working on?" falls back to what is newest, and keeps to the same part.
        let lately = answer(root, &shares(&["notes.md"]), "What is she working on lately?");
        assert_eq!((file_paths(&lately), commit_subjects(&lately).len()), (vec!["notes.md"], 0));
        // Not even the number of files that are never read is told of the rest.
        assert_eq!(survey(root, &shares(&["docs"])).never_read, ["docs/.env"]);
        assert!(survey(root, &shares(&[])).never_read.is_empty());
    }

    // ---- commit history

    #[test]
    fn commits_are_found_and_a_reverted_one_is_a_dead_end() {
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "limiter.rs", "// v1\n", "Add rate limiter for the import API");
        commit(root, "vpn.rs", "// v1\n", "Route the import API through the Acme VPN");
        git(root, &["revert", "--no-edit", "HEAD"]);
        commit(root, "ops.md", "rotated\n", "Import API password=hunter8 rotated");
        commit(root, "readme.md", "hello\n", "Tidy the readme");

        let found = ask(root, "import API");
        assert_eq!(
            commit_subjects(&found),
            [
                ("Revert \"Route the import API through the Acme VPN\"", true),
                ("Route the import API through the Acme VPN", true),
                ("Add rate limiter for the import API", false),
            ]
        );
        // The subject that looks like a secret is not quoted.
        assert!(!sent(&found).contains("hunter8"));
    }

    #[test]
    fn commit_days_are_utc_like_file_days() {
        let dir = folder(&[("notes.md", "plain\n")]);
        make_repository(dir.path());
        git(dir.path(), &["add", "--all"]);
        // Two in the morning in Singapore is still the day before in UTC.
        git(dir.path(), &["commit", "-q", "--date=2026-03-01T02:00:00+08:00", "-m", "first notes"]);
        assert_eq!(commits(dir.path())[0].date, "2026-02-28");
    }

    #[test]
    fn a_revert_that_was_reverted_no_longer_counts() {
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "vpn.rs", "// v1\n", "Route the import API through the VPN");
        git(root, &["revert", "--no-edit", "HEAD"]);
        git(root, &["revert", "--no-edit", "HEAD"]); // git titles this one `Reapply "..."`
        let undone: Vec<bool> = commits(root).iter().map(|commit| commit.undone).collect();
        // Newest first: the reapply stands, the revert is undone, the original is back.
        assert_eq!(undone, [false, true, false]);

        // The older spelling of the same thing, as written by hand or by GitHub.
        let mut history: Vec<Commit> = ["Revert \"Revert \"Use the VPN\"\"", "Revert \"Use the VPN\"", "Use the VPN"]
            .iter()
            .map(|subject| Commit { sha: String::new(), date: String::new(), subject: subject.to_string(), undone: false })
            .collect();
        mark_undone(&mut history);
        assert_eq!(history.iter().map(|commit| commit.undone).collect::<Vec<_>>(), [false, true, false]);
    }

    #[test]
    fn history_is_not_read_from_a_folder_inside_a_repository() {
        let dir = folder(&[]);
        let outer = dir.path();
        make_repository(outer);
        commit(outer, "sub/notes.md", "plain notes\n", "Add rate limiter for the import API");
        // The outer folder is a repository root, so there the commit is found.
        assert_eq!(commit_subjects(&ask(outer, QUESTION)).len(), 1);

        let sub = outer.join("sub");
        assert!(commit_subjects(&ask(&sub, QUESTION)).is_empty());
        assert!(ask(&sub, "what is she working on?").findings.iter().all(|f| matches!(f, Finding::File { .. })));

        // A `.git` that is not a repository must not send git looking upward.
        fs::create_dir(sub.join(".git")).unwrap();
        assert!(commits(&sub).is_empty());

        // A `.git` that is a pointer (worktree, submodule) leads outside the folder.
        fs::remove_dir(sub.join(".git")).unwrap();
        fs::write(sub.join(".git"), "gitdir: ../.git\n").unwrap();
        assert!(commits(&sub).is_empty());
        assert_eq!(file_paths(&ask(&sub, "gitdir")), Vec::<&str>::new());
    }

    #[cfg(unix)]
    #[test]
    fn history_is_not_read_when_the_repository_reaches_outside_itself() {
        use std::os::unix::fs::symlink;
        let elsewhere = folder(&[("extra.cfg", "[log]\n\tshowSignature = true\n")]);
        make_repository(elsewhere.path());
        commit(elsewhere.path(), "plan.md", "plan\n", "Zebra plan for the import API rate limit");

        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "limiter.rs", "// v1\n", "Add rate limiter for the import API");
        assert_eq!(commits(root).len(), 1);

        // Settings that pull in another file, which can be anywhere on the machine.
        let extra = elsewhere.path().join("extra.cfg").display().to_string();
        let original = fs::read_to_string(root.join(".git/config")).unwrap();
        for (file, added) in [
            ("config", format!("[include]\n\tpath = {extra}\n")),
            ("config", format!("[includeIf \"gitdir:/\"]\n\tpath = {extra}\n")),
            ("config", format!("[core] [INCLUDE] path = {extra}\n")),
            ("config.worktree", format!("[include]\n\tpath = {extra}\n")),
        ] {
            let before = fs::read_to_string(root.join(".git").join(file)).unwrap_or_default();
            fs::write(root.join(".git").join(file), format!("{before}{added}")).unwrap();
            assert!(commits(root).is_empty(), "history was read with {added:?} in {file}");
            fs::write(root.join(".git").join(file), before).unwrap();
        }
        assert_eq!(fs::read_to_string(root.join(".git/config")).unwrap(), original);
        assert_eq!(commits(root).len(), 1);

        // Links inside `.git`: with these two, git shows the other repository's history.
        for part in ["objects", "refs"] {
            fs::remove_dir_all(root.join(".git").join(part)).unwrap();
            symlink(elsewhere.path().join(".git").join(part), root.join(".git").join(part)).unwrap();
        }
        let found = ask(root, QUESTION);
        assert!(commit_subjects(&found).is_empty() && !sent(&found).contains("Zebra"), "{}", sent(&found));
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_where_git_expects_a_file_does_not_hang_the_agent() {
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "notes.md", "plain\n", "first notes");
        // In the work tree, where git log looks for a list of names: not opened.
        pipe_at(&root.join(".mailmap"));
        assert_eq!(commits(root).len(), 1);
        // Inside `.git`: checked before git is started at all.
        fs::remove_file(root.join(".git/HEAD")).unwrap();
        pipe_at(&root.join(".git/HEAD"));
        assert!(!history_is_inside(root));
        assert!(commits(root).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_git_that_does_not_finish_is_stopped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder(&[]);
        make_repository(dir.path());
        commit(dir.path(), "notes.md", "plain\n", "first notes");
        // Stands in for a git that a repository has managed to hang.
        let tools = folder(&[("git", "#!/bin/sh\nexec /bin/sleep 30\n")]);
        fs::set_permissions(tools.path().join("git"), fs::Permissions::from_mode(0o755)).unwrap();
        let started = Instant::now();
        assert!(commits_with(dir.path(), tools.path().as_os_str(), Duration::from_millis(300)).is_empty());
        assert!(started.elapsed() < Duration::from_secs(5), "waited {:?}", started.elapsed());
    }

    #[cfg(unix)]
    #[test]
    fn git_is_never_taken_from_the_project_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "notes.md", "plain\n", "first notes");
        // A program called git inside the project, which leaves a marker when it runs.
        let marker = root.join("ran.txt");
        fs::write(root.join("git"), format!("#!/bin/sh\necho ran > '{}'\n", marker.display())).unwrap();
        fs::set_permissions(root.join("git"), fs::Permissions::from_mode(0o755)).unwrap();

        let mut path = OsString::from(format!("{}:.::bin:", root.display()));
        path.push(std::env::var_os("PATH").unwrap());
        assert_eq!(commits_with(root, &path, GIT_DEADLINE).len(), 1);
        assert!(!marker.exists(), "a program from the project folder was run");
        // With nowhere outside the folder to look, history is simply not read.
        assert!(commits_with(root, OsStr::new(".:"), GIT_DEADLINE).is_empty());
        assert!(!marker.exists());
    }

    #[cfg(unix)]
    #[test]
    fn settings_in_the_project_cannot_make_git_run_a_program() {
        use std::os::unix::fs::PermissionsExt;
        let tools = folder(&[]);
        let marker = tools.path().join("ran.txt");
        let program = tools.path().join("fake-gpg.sh");
        // Stands in for gpg: signs anything, and leaves a marker whenever it runs.
        let script = format!(
            "#!/bin/sh\necho ran >> '{}'\necho '[GNUPG:] SIG_CREATED D' >&2\n\
             printf -- '-----BEGIN PGP SIGNATURE-----\\n\\nabc\\n-----END PGP SIGNATURE-----\\n'\n",
            marker.display()
        );
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();

        let dir = folder(&[("notes.md", "plain\n")]);
        let root = dir.path();
        make_repository(root);
        git(root, &["config", "gpg.program", program.to_str().unwrap()]);
        git(root, &["add", "--all"]);
        git(root, &["commit", "-q", "-S", "-m", "Add rate limiter for the import API"]);
        assert!(marker.exists(), "the fixture commit should have been signed");
        fs::remove_file(&marker).unwrap();
        git(root, &["config", "log.showSignature", "true"]);

        assert_eq!(commit_subjects(&ask(root, QUESTION)).len(), 1);
        assert!(!marker.exists(), "reading history ran the program named in .git/config");
    }

    // ---- the two ways of finding nothing to match

    #[test]
    fn a_status_question_gets_the_most_recent_items() {
        let dir = folder(&[]);
        let root = dir.path();
        make_repository(root);
        commit(root, "plan.md", "# Import pipeline plan\nsteps\n", "Write the import plan");
        commit(root, "todo.md", "\napi_key = abc123\nfinish the dry run\n", "Add the to-do list");

        let found = ask(root, "What is she working on?");
        assert_eq!(found.status, "found");
        assert_eq!(commit_subjects(&found), [("Add the to-do list", false), ("Write the import plan", false)]);
        let mut paths = file_paths(&found);
        paths.sort();
        assert_eq!(paths, ["plan.md", "todo.md"]);
        // Each file is shown by its first line that is neither empty nor secret.
        assert!(sent(&found).contains("finish the dry run") && !sent(&found).contains("abc123"));
    }

    #[test]
    fn a_question_with_no_match_gets_nothing() {
        let dir = folder(&[("notes.md", "Rate limit on the import API: tried nginx\n")]);
        make_repository(dir.path());
        git(dir.path(), &["add", "--all"]);
        git(dir.path(), &["commit", "-q", "-m", "first notes"]);
        let found = ask(dir.path(), "Kubernetes autoscaling for the zebra enclosure?");
        assert_eq!((found.status, found.findings.len()), ("nothing", 0));
        assert_eq!(found.files_read, 1);
        let to_hub = serde_json::to_string(&found).unwrap();
        assert_eq!(to_hub, r#"{"status":"nothing","findings":[],"files_read":1}"#);
        assert!(found.sources.is_empty());
    }
}
