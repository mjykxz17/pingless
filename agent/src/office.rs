//! Word, Excel, PowerPoint and PDF files as plain lines of text.
//!
//! These files come from anywhere, and reading them takes far more code than
//! reading text does. So it happens in a box (`read`): this program started a
//! second time, handed the one open file and nothing else. The box can open no
//! file and no connection, start no program, write nothing but its answer, and
//! use only so much memory and time. A file built to cause harm costs a few
//! seconds and is then left out.
//!
//! Only what a reader of the document would see is taken. Left out are hidden
//! sheets, rows, columns and slides, hidden text, speaker notes, comments and
//! text deleted under "track changes": people forget those are there. Nothing
//! in a file is run or fetched, and formulas are not worked out: a cell gives
//! the value that was saved with it.

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Files over this are not read. Most of a large deck is pictures.
pub const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Text taken from one file; the rest of it is not searched.
const MAX_TEXT_BYTES: usize = 1024 * 1024;
/// Unpacked size of one part of a file, and of all parts together.
const MAX_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UNPACKED_BYTES: u64 = 192 * 1024 * 1024;
/// What the box may use.
const MAX_MEMORY: usize = 768 * 1024 * 1024;
const MAX_TIME: Duration = Duration::from_secs(10);
/// The answer is JSON, in which a character can take six.
const MAX_ANSWER_BYTES: u64 = 8 * 1024 * 1024;
/// Widest table row that is read, in cells.
const MAX_CELLS: usize = 200;
/// The hidden command that starts the box.
pub const COMMAND: &str = "read-office-file";
/// Marks where the answer begins, in case a library printed something first.
const ANSWER: char = '\u{1e}';

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Word,
    Sheet,
    Slides,
    Pdf,
}

impl Kind {
    /// By the end of the name. "~$Report.docx" is Word's own note that the file is open.
    pub fn of(path: &Path) -> Option<Kind> {
        if path.file_name()?.to_string_lossy().starts_with("~$") {
            return None;
        }
        Kind::named(&path.extension()?.to_string_lossy().to_lowercase())
    }

    fn named(name: &str) -> Option<Kind> {
        match name {
            "docx" | "docm" => Some(Kind::Word),
            "xlsx" | "xlsm" => Some(Kind::Sheet),
            "pptx" | "pptm" => Some(Kind::Slides),
            "pdf" => Some(Kind::Pdf),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Word => "docx",
            Kind::Sheet => "xlsx",
            Kind::Slides => "pptx",
            Kind::Pdf => "pdf",
        }
    }
}

/// Lines that stand in one place of a file.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Part {
    /// `page 4`, `slide 2`, `sheet "Costs", row 12`, `under "Method"`; empty at the top of a Word file.
    pub place: String,
    /// True where a new page, slide or sheet begins.
    pub starts: bool,
    pub lines: Vec<String>,
}

/// Why a file gave nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unread {
    /// It cannot be read; trying again would end the same way.
    Never,
    /// The time this look had left ran out first.
    NotYet,
}

// ------------------------------------- the box, seen from outside

/// The text of an open file, read in a box, within the time that is left.
pub fn read(kind: Kind, file: File, left: Duration) -> Result<Vec<Part>, Unread> {
    #[cfg(test)]
    return in_this_process(kind, file, left);
    #[cfg(not(test))]
    in_a_box(kind, file, left)
}

/// Unit tests are not the program itself, so they have no box to start (tests/office.rs has).
#[cfg(test)]
fn in_this_process(kind: Kind, mut file: File, left: Duration) -> Result<Vec<Part>, Unread> {
    if left.is_zero() {
        return Err(Unread::NotYet);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| Unread::Never)?;
    text_of(kind, bytes).ok_or(Unread::Never)
}

#[cfg_attr(test, allow(dead_code))]
fn in_a_box(kind: Kind, file: File, left: Duration) -> Result<Vec<Part>, Unread> {
    let within = left.min(MAX_TIME);
    let deadline = Instant::now() + within;
    if within.is_zero() {
        return Err(Unread::NotYet);
    }
    let mut child = Command::new(std::env::current_exe().map_err(|_| Unread::NotYet)?)
        .args([COMMAND, kind.name()])
        // The owner's model key may be in the environment, and is none of its business.
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Unread::NotYet)?;
    let pipe = child.stdout.take();
    let (done, wait) = mpsc::channel();
    thread::spawn(move || {
        let mut output = Vec::new();
        let read = pipe.map(|pipe| pipe.take(MAX_ANSWER_BYTES).read_to_end(&mut output));
        let _ = done.send(matches!(read, Some(Ok(_))).then_some(output));
    });
    let output = wait.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    // Whatever happened, it is not left running.
    let _ = child.kill();
    let _ = child.wait();
    let Ok(output) = output else {
        return Err(if left < MAX_TIME { Unread::NotYet } else { Unread::Never });
    };
    // A box that failed says nothing, and an answer cut short is not JSON.
    let output = String::from_utf8(output.unwrap_or_default()).map_err(|_| Unread::Never)?;
    let answer = output.rsplit_once(ANSWER).ok_or(Unread::Never)?.1;
    serde_json::from_str(answer).map_err(|_| Unread::Never)
}

// ------------------------------------- the box, seen from inside

/// Counts the memory in use, so that the box can be given a ceiling. (macOS does not
/// hold a process to the limits it is asked to set.) Past it, asking for memory fails
/// and the program ends. Outside the box there is no ceiling.
pub struct Counted;

static IN_USE: AtomicUsize = AtomicUsize::new(0);
static CEILING: AtomicUsize = AtomicUsize::new(usize::MAX);

impl Counted {
    fn may_add(size: usize) -> bool {
        let before = IN_USE.fetch_add(size, Ordering::Relaxed);
        let fits = before.saturating_add(size) <= CEILING.load(Ordering::Relaxed);
        if !fits {
            IN_USE.fetch_sub(size, Ordering::Relaxed);
        }
        fits
    }
}

// SAFETY: every call is passed on to the system's allocator unchanged, or
// answered with a null pointer, which means "no memory".
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !Counted::may_add(layout.size()) {
            return std::ptr::null_mut();
        }
        let given = System.alloc(layout);
        if given.is_null() {
            IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        given
    }

    unsafe fn dealloc(&self, given: *mut u8, layout: Layout) {
        System.dealloc(given, layout);
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, given: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if !Counted::may_add(size) {
            return std::ptr::null_mut();
        }
        let moved = System.realloc(given, layout, size);
        IN_USE.fetch_sub(if moved.is_null() { size } else { layout.size() }, Ordering::Relaxed);
        moved
    }
}

/// No new file or connection, no new program, nothing written to disk, and a
/// limit on processor time in case the parent is gone and cannot stop it.
#[cfg(unix)]
fn shut_the_box() -> bool {
    let limit = |what, most: u64| {
        let limit = libc::rlimit { rlim_cur: most, rlim_max: most };
        // SAFETY: the structure is filled in and outlives the call.
        unsafe { libc::setrlimit(what, &limit) == 0 }
    };
    // 0, 1 and 2 are open already, and every new descriptor would be 3 or more.
    limit(libc::RLIMIT_NOFILE, 3)
        && limit(libc::RLIMIT_NPROC, 0)
        && limit(libc::RLIMIT_FSIZE, 0)
        && limit(libc::RLIMIT_CORE, 0)
        && limit(libc::RLIMIT_CPU, MAX_TIME.as_secs())
}

#[cfg(not(unix))]
fn shut_the_box() -> bool {
    true
}

/// The hidden command: the file on standard input, its text on standard output.
/// True when there was something to say.
pub fn inside(kind: &str) -> bool {
    CEILING.store(MAX_MEMORY, Ordering::Relaxed);
    let Some(kind) = Kind::named(kind).filter(|_| shut_the_box()) else { return false };
    let mut bytes = Vec::new();
    if std::io::stdin().take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_FILE_BYTES {
        return false;
    }
    let Some(parts) = text_of(kind, bytes) else { return false };
    let Ok(answer) = serde_json::to_string(&parts) else { return false };
    let mut out = std::io::stdout().lock();
    write!(out, "{ANSWER}{answer}").and_then(|()| out.flush()).is_ok()
}

// ------------------------------------- the text

/// Everything readable in the file, or nothing if it is not what its name says.
fn text_of(kind: Kind, bytes: Vec<u8>) -> Option<Vec<Part>> {
    let mut text = Text::default();
    if kind == Kind::Pdf {
        pdf(&bytes, &mut text)?;
    } else {
        let mut package = Package::open(bytes)?;
        match kind {
            Kind::Word => word(&mut package, &mut text)?,
            Kind::Sheet => sheets(&mut package, &mut text)?,
            _ => slides(&mut package, &mut text)?,
        }
    }
    Some(text.parts)
}

#[derive(Default)]
struct Text {
    parts: Vec<Part>,
    bytes: usize,
}

impl Text {
    fn full(&self) -> bool {
        self.bytes >= MAX_TEXT_BYTES
    }

    /// Adds lines at a place, up to the limit. Extra spaces go, and so do empty lines, but
    /// for the first of several where `gaps` says that they part one thing from the next.
    fn add(&mut self, place: String, starts: bool, gaps: bool, lines: impl IntoIterator<Item = String>) {
        let mut kept: Vec<String> = Vec::new();
        for line in lines {
            if self.full() {
                break;
            }
            let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
            if !line.is_empty() || gaps && kept.last().is_some_and(|last| !last.is_empty()) {
                self.bytes += line.len() + 1;
                kept.push(line);
            }
        }
        if kept.iter().any(|line| !line.is_empty()) {
            self.bytes += place.len();
            self.parts.push(Part { place, starts, lines: kept });
        }
    }
}

fn pdf(bytes: &[u8], text: &mut Text) -> Option<()> {
    let pages = pdf_extract::extract_text_from_mem_by_pages(bytes).ok()?;
    for (index, page) in pages.iter().enumerate() {
        text.add(format!("page {}", index + 1), true, false, page.lines().map(str::to_string));
    }
    Some(())
}

/// A Word, Excel or PowerPoint file: a zip archive of XML parts.
struct Package {
    archive: zip::ZipArchive<Cursor<Vec<u8>>>,
    /// Bytes that may still be unpacked.
    left: u64,
}

impl Package {
    fn open(bytes: Vec<u8>) -> Option<Self> {
        Some(Package { archive: zip::ZipArchive::new(Cursor::new(bytes)).ok()?, left: MAX_UNPACKED_BYTES })
    }

    /// One part as text. Its stated size is not believed: unpacking stops at the limit.
    fn part(&mut self, name: &str) -> Option<String> {
        let most = self.left.min(MAX_PART_BYTES);
        let mut bytes = Vec::new();
        self.archive.by_name(name).ok()?.take(most + 1).read_to_end(&mut bytes).ok()?;
        self.left = self.left.saturating_sub(bytes.len() as u64);
        if bytes.len() as u64 > most {
            return None;
        }
        Some(String::from_utf8_lossy(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).into_owned())
    }

    /// What a part points to: (id, the last word of its type, the name of the other part).
    fn links(&mut self, name: &str) -> Vec<(String, String, String)> {
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        let list = if folder.is_empty() { format!("_rels/{file}.rels") } else { format!("{folder}/_rels/{file}.rels") };
        let mut found = Vec::new();
        let Some(xml) = self.part(&list) else { return found };
        walk(&xml, |step| {
            if let Step::Open("Relationship", tag) = step {
                // A link out of the file ("External") is never followed.
                if attribute(tag, "TargetMode").as_deref() != Some("External") {
                    let kind = attribute(tag, "Type").unwrap_or_default();
                    let kind = kind.rsplit('/').next().unwrap_or("").to_string();
                    let target = inside_package(folder, &attribute(tag, "Target").unwrap_or_default());
                    found.push((attribute(tag, "Id").unwrap_or_default(), kind, target));
                }
            }
            true
        });
        found
    }

    /// The part everything else hangs from. Its name is up to the program that wrote the file.
    fn main_part(&mut self) -> Option<String> {
        self.links("").into_iter().find(|(_, kind, _)| kind == "officeDocument").map(|(_, _, target)| target)
    }
}

/// `../slides/slide1.xml`, seen from `ppt/x`, is `ppt/slides/slide1.xml`.
fn inside_package(folder: &str, target: &str) -> String {
    let (mut parts, target): (Vec<&str>, &str) = match target.strip_prefix('/') {
        Some(target) => (Vec::new(), target),
        None => (folder.split('/').filter(|part| !part.is_empty()).collect(), target),
    };
    for part in target.split('/') {
        match part {
            ".." => drop(parts.pop()),
            "" | "." => {}
            part => parts.push(part),
        }
    }
    parts.join("/")
}

enum Step<'a, 'x> {
    /// A tag opens. Its name comes without the prefix: `w:t` and `a:t` are both `t`.
    Open(&'a str, &'a BytesStart<'x>),
    Close(&'a str),
    Text(&'a str),
}

/// Goes through a part from start to end, for as long as `each` says to go on.
/// Whatever comes after a mistake in the XML is not read. Names that a document
/// defines for itself are not looked up, so they cannot be made to grow.
fn walk(xml: &str, mut each: impl FnMut(Step) -> bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().expand_empty_elements = true;
    loop {
        let go_on = match reader.read_event() {
            Ok(Event::Start(tag)) => each(Step::Open(tag.local_name().as_ref(), &tag)),
            Ok(Event::End(tag)) => each(Step::Close(tag.local_name().as_ref())),
            Ok(Event::Text(text)) => each(Step::Text(&text)),
            Ok(Event::CData(text)) => each(Step::Text(&text)),
            Ok(Event::GeneralRef(name)) => {
                let one = match &*name {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => name.resolve_char_ref().ok().flatten(),
                };
                one.map_or(true, |one| each(Step::Text(one.encode_utf8(&mut [0; 4]))))
            }
            Ok(Event::Eof) | Err(_) => false,
            Ok(_) => true,
        };
        if !go_on {
            break;
        }
    }
}

/// An attribute by its name without the prefix.
fn attribute(tag: &BytesStart, name: &str) -> Option<String> {
    let found = tag.attributes().flatten().find(|one| one.key.local_name().as_ref() == name)?;
    found.normalized_value(XmlVersion::Implicit1_0).ok().map(|value| value.into_owned())
}

/// An on/off setting: present means on, unless it says otherwise.
fn is_on(tag: &BytesStart) -> bool {
    !matches!(attribute(tag, "val").as_deref(), Some("0" | "false" | "off"))
}

/// Cells as one line. The mark between cells is what the check for secrets looks for,
/// so a cell cannot bring its own.
fn row(cells: &[String]) -> String {
    let clean = |cell: &String| cell.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "/");
    if cells.iter().all(|cell| cell.trim().is_empty()) {
        return String::new();
    }
    cells.iter().map(clean).collect::<Vec<_>>().join(" | ")
}

/// A line of a Word file or a slide.
struct Line {
    text: String,
    heading: bool,
}

/// The visible text of a Word document or a slide, which are built alike:
/// paragraphs `p` of runs `r` of text `t`, and tables `tbl` of rows `tr` of cells `tc`.
///
/// `unseen` are the styles that hide their text.
fn paragraphs(xml: &str, unseen: &HashSet<String>) -> Vec<Line> {
    // Whole branches with nothing for a reader: deleted or moved-away text, and
    // the second copy of a drawing that is kept for older programs.
    const LEFT_OUT: &[&str] = &["del", "moveFrom", "Fallback"];
    let mut lines: Vec<Line> = Vec::new();
    let mut size = 0;
    // A text box stands inside a paragraph and has paragraphs of its own.
    let mut open: Vec<Line> = Vec::new();
    // For each table that is open, its finished cells in this row, and the cell being read.
    let mut tables: Vec<(Vec<String>, String)> = Vec::new();
    // Where each shape began, and whether it is hidden.
    let mut shapes: Vec<(usize, bool)> = Vec::new();
    let (mut left_out, mut in_text, mut in_run, mut hidden) = (0usize, false, false, false);
    // Whether the style of each open paragraph hides it.
    let mut unseen_here: Vec<bool> = Vec::new();
    walk(xml, |step| {
        match step {
            Step::Open(name, _) if left_out > 0 => left_out += usize::from(LEFT_OUT.contains(&name)),
            Step::Close(name) if left_out > 0 => left_out -= usize::from(LEFT_OUT.contains(&name)),
            Step::Open(name, tag) => match name {
                _ if LEFT_OUT.contains(&name) => left_out = 1,
                // A hidden slide.
                "sld" if attribute(tag, "show").is_some_and(|show| show == "0" || show == "false") => return false,
                "p" => {
                    open.push(Line { text: String::new(), heading: false });
                    unseen_here.push(false);
                }
                "rStyle" if in_run => hidden = hidden || attribute(tag, "val").is_some_and(|style| unseen.contains(&style)),
                "pStyle" => {
                    let style = attribute(tag, "val").unwrap_or_default();
                    if let Some(here) = unseen_here.last_mut() {
                        *here = unseen.contains(&style);
                    }
                    let style = style.to_lowercase();
                    // Word in some languages names its heading styles 1, 2 and 3.
                    let heading = style.starts_with("heading") || style == "title" || matches!(style.as_str(), "1" | "2" | "3");
                    if let Some(line) = open.last_mut() {
                        line.heading = heading;
                    }
                }
                "r" => (in_run, hidden) = (true, false),
                "vanish" | "webHidden" if in_run => hidden = is_on(tag),
                "t" => in_text = true,
                "br" | "cr" => {
                    if let Some(line) = open.last_mut() {
                        line.text.push(' ');
                    }
                }
                // Columns made with the Tab key are marked like the cells of a table.
                "tab" if in_run => {
                    if let Some(line) = open.last_mut().filter(|line| !line.text.trim().is_empty()) {
                        line.text.push_str(" | ");
                    }
                }
                "noBreakHyphen" => {
                    if let Some(line) = open.last_mut() {
                        line.text.push('-');
                    }
                }
                "tbl" => tables.push((Vec::new(), String::new())),
                "sp" | "graphicFrame" | "grpSp" => shapes.push((lines.len(), false)),
                "cNvPr" => {
                    if attribute(tag, "hidden").is_some_and(|hidden| hidden == "1" || hidden == "true") {
                        if let Some(shape) = shapes.last_mut() {
                            shape.1 = true;
                        }
                    }
                }
                _ => {}
            },
            Step::Text(text) => {
                if let Some(line) = open.last_mut().filter(|_| in_text && !hidden && unseen_here.last() != Some(&true)) {
                    line.text.push_str(text);
                    size += text.len();
                }
            }
            Step::Close(name) => match name {
                "t" => in_text = false,
                "r" => (in_run, hidden) = (false, false),
                "p" => {
                    unseen_here.pop();
                    if let Some(line) = open.pop() {
                        match tables.last_mut() {
                            Some((_, cell)) => *cell = format!("{cell} {}", line.text),
                            None => lines.push(line),
                        }
                    }
                }
                "tc" => {
                    if let Some((cells, cell)) = tables.last_mut() {
                        let cell = std::mem::take(cell);
                        if cells.len() < MAX_CELLS {
                            cells.push(cell);
                        }
                    }
                }
                "tr" => {
                    let cells = tables.last_mut().map(|(cells, _)| std::mem::take(cells)).unwrap_or_default();
                    // A table inside a cell: its rows are lines of their own too.
                    lines.push(Line { text: row(&cells), heading: false });
                }
                "tbl" => {
                    tables.pop();
                    // An empty line ends the table for whoever reads the rows.
                    lines.push(Line { text: String::new(), heading: false });
                }
                "sp" | "graphicFrame" | "grpSp" => {
                    if let Some((from, true)) = shapes.pop() {
                        lines.truncate(from);
                    }
                }
                _ => {}
            },
        }
        size < 2 * MAX_TEXT_BYTES
    });
    lines
}

/// A name from the file as part of a place: short, and in quotes.
fn named(name: &str) -> String {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ").replace('"', "'");
    let short: String = name.chars().take(40).collect();
    if short.len() < name.len() { format!("\"{short}…\"") } else { format!("\"{short}\"") }
}

/// The styles of a Word file that hide their text, and those built on them.
fn unseen_styles(xml: &str) -> HashSet<String> {
    let (mut unseen, mut based_on) = (HashSet::new(), Vec::new());
    let mut style = String::new();
    walk(xml, |step| {
        if let Step::Open(name, tag) = step {
            match name {
                "style" => style = attribute(tag, "styleId").unwrap_or_default(),
                "basedOn" => based_on.push((style.clone(), attribute(tag, "val").unwrap_or_default())),
                "vanish" if is_on(tag) && !style.is_empty() => drop(unseen.insert(style.clone())),
                _ => {}
            }
        }
        true
    });
    // Styles build on each other a few steps deep at most.
    for _ in 0..10 {
        let more: Vec<String> = based_on.iter().filter(|(_, below)| unseen.contains(below)).map(|(style, _)| style.clone()).collect();
        unseen.extend(more);
    }
    unseen
}

fn word(package: &mut Package, text: &mut Text) -> Option<()> {
    let main = package.main_part()?;
    let xml = package.part(&main)?;
    let styles = package.links(&main).into_iter().find(|(_, kind, _)| kind == "styles").map(|(_, _, target)| target);
    let unseen = styles.and_then(|name| package.part(&name)).map(|xml| unseen_styles(&xml)).unwrap_or_default();
    let mut place = String::new();
    let mut lines = Vec::new();
    for line in paragraphs(&xml, &unseen) {
        if line.heading && !line.text.trim().is_empty() {
            text.add(std::mem::take(&mut place), true, true, lines.drain(..));
            place = format!("under {}", named(&line.text));
        }
        lines.push(line.text);
    }
    text.add(place, true, true, lines);
    Some(())
}

fn slides(package: &mut Package, text: &mut Text) -> Option<()> {
    let main = package.main_part()?;
    let xml = package.part(&main)?;
    let links = package.links(&main);
    let mut order = Vec::new();
    walk(&xml, |step| {
        if let Step::Open("sldId", tag) = step {
            // Two attributes are called "id": the slide's own number, and `r:id`, the link.
            order.extend(tag.attributes().flatten().filter(|one| one.key.as_ref().ends_with(":id")).map(|one| one.value.to_string()));
        }
        true
    });
    for (index, id) in order.iter().enumerate() {
        if text.full() {
            break;
        }
        let Some((_, _, target)) = links.iter().find(|(link, kind, _)| link == id && kind == "slide") else { continue };
        let Some(xml) = package.part(target) else { continue };
        text.add(format!("slide {}", index + 1), true, true, paragraphs(&xml, &HashSet::new()).into_iter().map(|line| line.text));
    }
    Some(())
}

// ------------------------------------- Excel

/// How a number is meant to be read.
#[derive(Clone, Copy, PartialEq)]
enum Format {
    Number,
    Percent,
    Day,
    Time,
    /// A length of time, which can be over a day: `[h]:mm`.
    Hours,
    /// `;;;`, which shows nothing: the usual way to hide a value.
    Nothing,
}

/// From a number format such as `yyyy-mm-dd` or `0.0%`.
fn format_of(id: usize, custom: &HashMap<usize, String>) -> Format {
    match id {
        9 | 10 => Format::Percent,
        14..=17 | 22 | 27..=31 | 36 | 50..=54 | 57 | 58 => Format::Day,
        18..=21 | 32..=35 | 45 | 47 | 55 | 56 => Format::Time,
        46 => Format::Hours,
        _ => {
            let code = custom.get(&id).map_or("", String::as_str);
            if code.contains(';') && code.split(';').all(|part| part.trim().is_empty()) {
                return Format::Nothing;
            }
            let code = code.split(';').next().unwrap_or("");
            if ["[h", "[m", "[s"].iter().any(|length| code.to_ascii_lowercase().contains(length)) {
                return Format::Hours;
            }
            // Without what stands in quotes or brackets, or after a backslash.
            let (mut plain, mut until, mut skip) = (String::new(), None, false);
            for c in code.chars() {
                match (until, c) {
                    _ if skip => skip = false,
                    (Some(end), c) => until = (c != end).then_some(end),
                    (None, '"') => until = Some('"'),
                    (None, '[') => until = Some(']'),
                    (None, '\\' | '_' | '*') => skip = true,
                    (None, c) => plain.push(c.to_ascii_lowercase()),
                }
            }
            if plain.contains(['y', 'd']) {
                Format::Day
            } else if plain.contains(['h', 's']) {
                Format::Time
            } else if plain.contains('%') {
                Format::Percent
            } else {
                Format::Number
            }
        }
    }
}

/// A number as Excel would show it, near enough to search for and to quote.
fn shown(value: &str, format: Format, since_1904: bool) -> String {
    let Ok(number) = value.parse::<f64>() else { return value.to_string() };
    if !number.is_finite() {
        return value.to_string();
    }
    // Sums carry a tail of noise: 0.30000000000000004.
    let tidy = |number: f64| format!("{:.6}", number).trim_end_matches('0').trim_end_matches('.').to_string();
    let clock = |part: f64| {
        let minutes = (part * 1440.0).round() as u64 % 1440;
        format!("{:02}:{:02}", minutes / 60, minutes % 60)
    };
    match format {
        Format::Percent => format!("{}%", tidy(number * 100.0)),
        Format::Hours if (0.0..100_000.0).contains(&number) => {
            let minutes = (number * 1440.0).round() as u64;
            format!("{}:{:02}", minutes / 60, minutes % 60)
        }
        Format::Time if (0.0..1.0).contains(&number) => clock(number),
        Format::Day | Format::Time if (1.0..2_958_466.0).contains(&number) => {
            // Days since 1899-12-30, or since 1904-01-01 in files from old Macs. Excel also
            // counts a 29 February 1900 that never was, so days before March 1900 are one out.
            let days = number.floor() as i64 - if since_1904 { 24_107 } else { 25_569 };
            let day = crate::search::ymd_of(days);
            if number.fract() > 0.0 { format!("{day} {}", clock(number.fract())) } else { day }
        }
        _ if number.abs() < 1e15 => tidy(number),
        _ => value.to_string(),
    }
}

/// The column of a cell named like `AB12`, counted from 0.
fn column(name: &str) -> Option<usize> {
    let letters = name.bytes().take_while(u8::is_ascii_alphabetic);
    let number = letters.take(4).fold(0, |sum, letter| sum * 26 + usize::from(letter.to_ascii_uppercase() - b'A') + 1);
    number.checked_sub(1)
}

/// The texts that cells point to by number.
fn shared_strings(xml: &str) -> Vec<String> {
    let mut found = Vec::new();
    let (mut one, mut in_text, mut spoken) = (String::new(), false, 0usize);
    walk(xml, |step| {
        match step {
            // How a word is pronounced (`rPh`), next to Japanese text.
            Step::Open("rPh", _) => spoken += 1,
            Step::Close("rPh") => spoken = spoken.saturating_sub(1),
            Step::Open("t", _) => in_text = spoken == 0,
            Step::Close("t") => in_text = false,
            Step::Text(text) if in_text => one.push_str(text),
            Step::Close("si") => found.push(std::mem::take(&mut one)),
            _ => {}
        }
        true
    });
    found
}

/// The number format of each cell style.
fn cell_formats(xml: &str) -> Vec<Format> {
    let (mut custom, mut ids, mut in_cells) = (HashMap::new(), Vec::new(), false);
    walk(xml, |step| {
        match step {
            Step::Open("numFmt", tag) => {
                if let (Some(Ok(id)), Some(code)) = (attribute(tag, "numFmtId").map(|id| id.parse()), attribute(tag, "formatCode")) {
                    custom.insert(id, code);
                }
            }
            Step::Open("cellXfs", _) => in_cells = true,
            Step::Close("cellXfs") => in_cells = false,
            Step::Open("xf", tag) if in_cells => ids.push(attribute(tag, "numFmtId").and_then(|id| id.parse().ok()).unwrap_or(0)),
            _ => {}
        }
        true
    });
    ids.into_iter().map(|id| format_of(id, &custom)).collect()
}

fn sheets(package: &mut Package, text: &mut Text) -> Option<()> {
    let main = package.main_part()?;
    let xml = package.part(&main)?;
    let links = package.links(&main);
    let mut other = |kind: &str| {
        let target = links.iter().find(|(_, one, _)| one == kind).map(|(_, _, target)| target.clone())?;
        package.part(&target)
    };
    let strings = other("sharedStrings").map(|xml| shared_strings(&xml)).unwrap_or_default();
    let formats = other("styles").map(|xml| cell_formats(&xml)).unwrap_or_default();
    let (mut list, mut since_1904) = (Vec::new(), false);
    walk(&xml, |step| {
        match step {
            Step::Open("workbookPr", tag) => since_1904 = attribute(tag, "date1904").is_some_and(|on| on == "1" || on == "true"),
            Step::Open("sheet", tag) if !attribute(tag, "state").is_some_and(|state| state != "visible") => {
                let id = tag.attributes().flatten().find(|one| one.key.as_ref().ends_with(":id")).map(|one| one.value.to_string());
                list.push((attribute(tag, "name").unwrap_or_default(), id.unwrap_or_default()));
            }
            _ => {}
        }
        true
    });
    for (name, id) in list {
        if text.full() {
            break;
        }
        // Charts have a tab of their own too, and are another kind of link.
        let Some((_, _, target)) = links.iter().find(|(link, kind, _)| *link == id && kind == "worksheet") else { continue };
        let Some(xml) = package.part(target) else { continue };
        one_sheet(&xml, &named(&name), &strings, &formats, since_1904, text);
    }
    Some(())
}

/// A row or a column that is hidden, or has no height or width left.
fn is_shut(tag: &BytesStart, size: &str) -> bool {
    attribute(tag, "hidden").is_some_and(|on| on == "1" || on == "true")
        || attribute(tag, size).and_then(|size| size.parse::<f64>().ok()).is_some_and(|size| size == 0.0)
}

fn one_sheet(xml: &str, name: &str, strings: &[String], formats: &[Format], since_1904: bool, text: &mut Text) {
    let mut hidden_columns: HashSet<usize> = HashSet::new();
    let (mut number, mut hidden_row, mut starts, mut widest) = (0usize, false, true, 0);
    let mut cells: Vec<String> = Vec::new();
    // The cell being read: its column, its kind, its number format, its value.
    let (mut at, mut kind, mut format, mut value, mut in_value) = (0usize, String::new(), Format::Number, String::new(), false);
    walk(xml, |step| {
        match step {
            Step::Open("col", tag) if is_shut(tag, "width") => {
                let edge = |name| attribute(tag, name).and_then(|edge| edge.parse::<usize>().ok()).unwrap_or(0);
                hidden_columns.extend((edge("min").max(1)..=edge("max").min(MAX_CELLS)).map(|column| column - 1));
            }
            Step::Open("row", tag) => {
                number = attribute(tag, "r").and_then(|row| row.parse().ok()).unwrap_or(number + 1);
                hidden_row = is_shut(tag, "ht");
                (cells, at) = (Vec::new(), 0);
            }
            Step::Open("c", tag) => {
                at = attribute(tag, "r").and_then(|name| column(&name)).unwrap_or(at);
                kind = attribute(tag, "t").unwrap_or_default();
                let style = attribute(tag, "s").and_then(|style| style.parse::<usize>().ok()).unwrap_or(0);
                format = formats.get(style).copied().unwrap_or(Format::Number);
                value.clear();
            }
            // `v` is the saved value and `t` a text kept in the cell itself; `f`, the formula, is passed over.
            Step::Open("v" | "t", _) => in_value = true,
            Step::Close("v" | "t") => in_value = false,
            Step::Text(part) if in_value => value.push_str(part),
            Step::Close("c") => {
                if at < MAX_CELLS && !hidden_row && !hidden_columns.contains(&at) {
                    let shown = match kind.as_str() {
                        _ if format == Format::Nothing => String::new(),
                        "s" => value.trim().parse::<usize>().ok().and_then(|index| strings.get(index)).cloned().unwrap_or_default(),
                        "b" => if value.trim() == "1" { "TRUE" } else { "FALSE" }.to_string(),
                        "" | "n" => shown(value.trim(), format, since_1904),
                        _ => value.clone(),
                    };
                    if cells.len() <= at {
                        cells.resize(at + 1, String::new());
                    }
                    cells[at] = shown;
                }
                at += 1;
            }
            Step::Close("row") => {
                // As wide as the widest row so far, so that a value stays in line with its heading.
                widest = widest.max(cells.len());
                cells.resize(widest, String::new());
                let line = row(&cells);
                if !line.is_empty() {
                    text.add(format!("sheet {name}, row {number}"), starts, false, [line]);
                    starts = false;
                }
            }
            _ => {}
        }
        !text.full()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs only when `the_box_is_shut` starts it: the limits last for as long as the program does.
    #[test]
    fn inside_the_box() {
        let Ok(folder) = std::env::var("PINGLESS_TEST_BOX") else { return };
        let there = Path::new(&folder).join("there.txt");
        assert!(File::open(&there).is_ok() && std::net::TcpListener::bind("127.0.0.1:0").is_ok());
        assert!(shut_the_box());
        let open = File::open(&there).is_ok();
        let made = std::fs::write(Path::new(&folder).join("made.txt"), "x").is_ok();
        let network = std::net::UdpSocket::bind("127.0.0.1:0").is_ok() || std::net::TcpStream::connect("127.0.0.1:80").is_ok();
        // SAFETY: a child, if one is made after all, leaves at once.
        let program = unsafe {
            let child = libc::fork();
            if child == 0 {
                libc::_exit(0);
            }
            child > 0
        };
        println!("open={open} made={made} network={network} program={program}");
    }

    #[test]
    fn the_box_is_shut() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("there.txt"), "x").unwrap();
        let run = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "office::tests::inside_the_box", "--nocapture", "--test-threads=1"])
            .env("PINGLESS_TEST_BOX", dir.path())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(said.contains("open=false made=false network=false program=false"), "{said}");
    }

    #[test]
    fn numbers_and_days_read_as_excel_shows_them() {
        let custom = HashMap::from([(164, r#"[$-409]d\-mmm\-yy;@"#.to_string()), (165, r#"0.0" days""#.to_string()), (166, "[h]:mm".to_string())]);
        let as_shown = |value, id| shown(value, format_of(id, &custom), false);
        assert_eq!(as_shown("46356", 14), "2026-11-30");
        assert_eq!(as_shown("46356.75", 164), "2026-11-30 18:00");
        assert_eq!(as_shown("0.75", 166), "18:00");
        assert_eq!(as_shown("1.5", 166), "36:00");
        assert_eq!(as_shown("0.75", 20), "18:00");
        assert_eq!(as_shown("3.5", 165), "3.5");
        assert_eq!(as_shown("0.30000000000000004", 0), "0.3");
        assert_eq!(as_shown("0.125", 10), "12.5%");
        assert_eq!(as_shown("1200", 0), "1200");
        assert!(format_of(170, &HashMap::from([(170, ";;;".to_string())])) == Format::Nothing);
        assert_eq!(as_shown("1e300", 14), "1e300");
        assert_eq!(as_shown("NaN", 14), "NaN");
        assert_eq!(shown("44894", Format::Day, true), "2026-11-30");
        assert_eq!((column("A1"), column("Z9"), column("AB12"), column("7")), (Some(0), Some(25), Some(27), None));
    }

    #[test]
    fn a_target_stays_inside_the_file() {
        assert_eq!(inside_package("ppt", "slides/1.xml"), "ppt/slides/1.xml");
        assert_eq!(inside_package("ppt/slides", "../media/1.png"), "ppt/media/1.png");
        assert_eq!(inside_package("xl", "/xl/a.xml"), "xl/a.xml");
        assert_eq!(inside_package("", "../../../etc/hosts"), "etc/hosts");
    }

    #[test]
    fn only_office_files_are_taken_for_one() {
        assert_eq!(Kind::of(Path::new("a/Report.DOCX")), Some(Kind::Word));
        assert_eq!(Kind::of(Path::new("a/~$Report.docx")), None);
        assert_eq!(Kind::of(Path::new("a/docx")), None);
        assert_eq!(Kind::of(Path::new("notes.md")), None);
    }
}
