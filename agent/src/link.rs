//! The connection to the hub.
//!
//! The agent always dials out; nothing connects in to this machine. Over that
//! one connection the hub sends questions and the agent sends back findings.
//!
//!   hub -> agent   {"type":"ask","id":"…","from":"ben","mode":"ask"|"check","question":"…"}
//!   agent -> hub   {"type":"hello","agent":"…","folder":"…","files":212,"never_read":3,
//!                   "shares":"all"|"some"|"nothing","shares_id":"…"}
//!   agent -> hub   {"type":"answer","id":"…","status":"found"|"nothing"|"private","findings":[…],"left_out":0}
//!
//! When the owner has given a model key, an answer with findings may also carry
//!   "written": {"text":"…","cites":[1,3],"model":"…"}
//! where `cites` are 1-based positions in `findings` (model.rs).
//!
//! `left_out` is always 0. It used to count the held-back lines that matched
//! the question, which told the asker whether a guess at a secret was right.
//!
//! A question is only ever searched for. Nothing in it is run or followed.
//! Whatever the hub sends is made plain before it is printed or passed on,
//! and it is given little room: a small message size, and a pace.

use crate::address;
use crate::config::{self, Config};
use crate::filter;
use crate::limits::{Pace, Verdict};
use crate::model::Writer;
use crate::search::{self, Reach};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Error as WsError, Message};

const MAX_QUESTION_CHARS: usize = 500;
const MAX_NAME_CHARS: usize = 60;
/// From every teammate together. Past this the agent says "nothing" without
/// looking, and at twice this it hangs up (`Pace`).
const QUESTIONS_A_MINUTE: usize = 30;
/// How long the agent stays away from a hub that sent questions that fast.
const FLOOD_PAUSE_SECONDS: u64 = 60;
/// A question is 500 characters in a few short fields; the library's own
/// limit is 64 MiB, all of it read and parsed before this code sees a byte.
const MAX_MESSAGE_BYTES: usize = 16 * 1024;
/// The hub's reply to a code is a key and two names.
const MAX_CLAIM_BYTES: u64 = 64 * 1024;
/// Everyone's findings as text: a few kilobytes for each teammate.
const MAX_TEXT_BYTES: u64 = 512 * 1024;
/// A goal and a few decisions. Past this it is not read at all, since a cut would lose the end of the quote.
const MAX_BRIEF_BYTES: u64 = 64 * 1024;
const MAX_ERROR_BYTES: u64 = 4 * 1024;
/// The hub gives each teammate's agent 20 seconds, all at the same time.
const CHECK_TIMEOUT: Duration = Duration::from_secs(50);
const CLAIM_TIMEOUT: Duration = Duration::from_secs(15);
/// A session is waiting to start.
pub const BRIEF_TIMEOUT: Duration = Duration::from_secs(3);
/// In the middle of a session, before every message: hardly noticed, or not at all.
pub const NEWS_TIMEOUT: Duration = Duration::from_millis(1500);
/// The hub holds a question for up to 25 seconds at a time.
const ASK_TURN: Duration = Duration::from_secs(40);
/// Coding agents end a command after two minutes, and then the id to go on with would be lost.
const ASK_PATIENCE: Duration = Duration::from_secs(100);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The hub pings every 20 seconds; three missed pings means the line is dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(90);

pub struct Claim {
    pub token: String,
    pub member: String,
    pub project: String,
}

/// Text from the hub as one short plain line, fit to print.
fn one_line(text: &str, most: usize) -> String {
    filter::plain(text).split_whitespace().collect::<Vec<_>>().join(" ").chars().take(most).collect()
}

/// Why a call to the hub came to nothing.
enum Failed {
    /// The hub answered with an error: its status, its sentence (may be empty) and the field it is about.
    Status(u16, String, String),
    /// No answer. It can quote what the other end sent, so it is made plain here.
    Line(String),
    Unreadable,
}

/// No redirects: a code or a key is for this hub only.
fn door(hub: &str, method: &str, path: &str, timeout: Duration) -> Result<ureq::Request> {
    address::check_hub(hub)?;
    let agent = ureq::AgentBuilder::new().timeout(timeout).redirects(0).build();
    Ok(agent.request(method, &format!("{}{path}", hub.trim_end_matches('/'))))
}

/// A call as this folder's agent, with its key.
fn own_door(config: &Config, method: &str, path: &str, timeout: Duration) -> Result<ureq::Request> {
    Ok(door(&config.hub, method, path, timeout)?.set("Authorization", &format!("Bearer {}", config.token)))
}

/// One exchange: JSON there, if there is something to send, and JSON of at most `most` bytes back.
fn exchange(request: ureq::Request, body: Option<Value>, most: u64) -> Result<Value, Failed> {
    let read = |response: ureq::Response, most: u64| -> Option<Value> {
        let mut text = String::new();
        response.into_reader().take(most).read_to_string(&mut text).ok()?;
        serde_json::from_str(&text).ok()
    };
    let sent = match body {
        Some(body) => request.send_json(body),
        None => request.call(),
    };
    match sent {
        Ok(response) => read(response, most).ok_or(Failed::Unreadable),
        Err(ureq::Error::Status(status, response)) => {
            let reply = read(response, MAX_ERROR_BYTES).unwrap_or_default();
            let part = |name: &str| one_line(reply[name].as_str().unwrap_or(""), 300);
            Err(Failed::Status(status, part("error"), part("field")))
        }
        Err(error) => Err(Failed::Line(one_line(&error.to_string(), 300))),
    }
}

/// The hub wants another name for this person. The code has not been used up.
#[derive(Debug)]
pub struct NameProblem(pub String);

impl std::fmt::Display for NameProblem {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}

impl std::error::Error for NameProblem {}

/// True for the code in a teammate's message, which also makes its reader a member of the
/// project. Any other code only connects a folder of someone who is a member already.
pub fn joins(code: &str) -> bool {
    code.starts_with("join_")
}

/// Trade the one-time code for this agent's own key. `name` is who a joining person wants to be, and `key`
/// is one they hold for this hub already, which shows who they are.
pub fn claim(hub: &str, code: &str, name: Option<&str>, key: Option<&str>) -> Result<Claim> {
    let (path, body) = match name {
        _ if !joins(code) => ("/api/agent/claim", json!({ "code": code })),
        None => ("/api/agent/join", json!({ "code": code })),
        Some(name) => ("/api/agent/join", json!({ "code": code, "name": name })),
    };
    let mut request = door(hub, "POST", path, CLAIM_TIMEOUT)?;
    if let Some(key) = key {
        request = request.set("Authorization", &format!("Bearer {key}"));
    }
    let reply = match exchange(request, Some(body), MAX_CLAIM_BYTES) {
        Ok(reply) => reply,
        Err(Failed::Unreadable) => bail!("the hub's reply was not readable"),
        Err(Failed::Line(why)) => bail!("cannot reach the hub at {hub}: {why}"),
        Err(Failed::Status(..)) if !joins(code) => {
            bail!("the hub did not accept that code. Codes work once, for 15 minutes; make a new one.")
        }
        Err(Failed::Status(404, ..)) => {
            bail!("the hub did not accept that code. It works once, for one person, for 3 days. Ask your teammate for a new one.")
        }
        Err(Failed::Status(_, said, field)) if field == "name" => return Err(NameProblem(said).into()),
        Err(Failed::Status(status, said, _)) if said.is_empty() => bail!("you have not joined: the hub answered with status {status}"),
        Err(Failed::Status(_, said, _)) => bail!("you have not joined: {said}"),
    };
    let field = |name: &str| -> Result<&str> {
        reply[name].as_str().filter(|value| !value.is_empty()).with_context(|| format!("the hub's reply has no {name}"))
    };
    // The names are printed and the key becomes a header, so neither is taken as it comes.
    let token = field("token")?;
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("the hub sent a key this agent will not use");
    }
    Ok(Claim {
        token: token.to_string(),
        member: one_line(field("member")?, MAX_NAME_CHARS),
        project: one_line(field("project")?, MAX_NAME_CHARS),
    })
}

/// A failed call in words. `so` is what that means for the person who asked.
fn explained(failed: Failed, so: &str) -> anyhow::Error {
    match failed {
        Failed::Status(401, ..) => KeyRefused.into(),
        Failed::Status(status, said, _) if said.is_empty() => anyhow!("{so}: the hub answered with status {status}"),
        Failed::Status(_, said, _) => anyhow!("{so}: {said}"),
        Failed::Line(why) => anyhow!("cannot reach the hub: {why}"),
        Failed::Unreadable => anyhow!("the hub's reply was not readable"),
    }
}

/// Where the hub's text names a command of this program. The hub cannot know where the program is.
const THIS_PROGRAM: &str = "{pingless}";

/// The text in a reply, for a coding agent to read: teammates' lines in quote marks, and what to do with them.
fn text_of(reply: &Value) -> Result<String> {
    let text = filter::plain(reply["text"].as_str().context("the hub's reply was not readable")?);
    Ok(with_program(&text, &crate::auto::program().unwrap_or_else(|_| "pingless".into())))
}

/// Only in the hub's own lines. In a teammate's, it would turn planted words into a command that runs.
fn with_program(text: &str, program: &str) -> String {
    let line = |line: &str| if line.starts_with("| ") || line.starts_with("path: ") { line.to_string() } else { line.replace(THIS_PROGRAM, program) };
    text.split('\n').map(line).collect::<Vec<_>>().join("\n")
}

/// What a person or a coding agent typed, as it will be sent.
pub fn sentence(text: &str) -> String {
    one_line(text, MAX_QUESTION_CHARS)
}

/// Ask the hub whether a teammate is on this already.
pub fn check(config: &Config, what: &str) -> Result<String> {
    let what = sentence(what);
    if what.is_empty() {
        bail!("say in one sentence what is about to be built or changed");
    }
    let request = own_door(config, "POST", "/api/agent/check", CHECK_TIMEOUT)?;
    let reply = exchange(request, Some(json!({ "what": what })), MAX_TEXT_BYTES);
    text_of(&reply.map_err(|failed| explained(failed, "nobody was asked"))?)
}

/// What the lead wrote about the project; nothing if they wrote nothing.
pub fn brief(config: &Config) -> Result<String> {
    let request = own_door(config, "GET", "/api/agent/brief", BRIEF_TIMEOUT)?;
    let reply = exchange(request, None, MAX_BRIEF_BYTES);
    Ok(text_of(&reply.map_err(|failed| explained(failed, "no brief"))?)?.trim().to_string())
}

/// What the owner has not heard yet: work left to them, answers, someone on the same work. Nothing if there is nothing.
pub fn news(config: &Config) -> Result<String> {
    let request = own_door(config, "GET", "/api/agent/news", NEWS_TIMEOUT)?;
    let reply = exchange(request, None, MAX_BRIEF_BYTES);
    Ok(text_of(&reply.map_err(|failed| explained(failed, "no news"))?)?.trim().to_string())
}

/// Close a note on the team's list, leave it to someone, or answer an offer. `body` says which.
pub fn work(config: &Config, body: Value) -> Result<String> {
    let request = own_door(config, "POST", "/api/agent/work", CLAIM_TIMEOUT)?;
    let reply = exchange(request, Some(body), MAX_BRIEF_BYTES);
    text_of(&reply.map_err(|failed| explained(failed, "nothing was changed"))?)
}

/// Put a question to the project's main agent, and wait for its answer.
pub fn ask(config: &Config, question: &str) -> Result<String> {
    let question = sentence(question);
    if question.is_empty() {
        bail!("type a question");
    }
    wait_for(config, json!({ "question": question }), ASK_PATIENCE)
}

/// Go on waiting for an answer that was not ready in time.
pub fn ask_again(config: &Config, id: &str) -> Result<String> {
    if !is_id(id) {
        bail!("that is not an id this program gave");
    }
    wait_for(config, json!({ "id": id }), ASK_PATIENCE)
}

/// An id is printed as part of a command to run, so it is one plain word.
fn is_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The hub holds each call for a while and then hands out an id to go on waiting with.
fn wait_for(config: &Config, mut body: Value, patience: Duration) -> Result<String> {
    let not_yet = |body: &Value| match body["id"].as_str() {
        Some(id) => anyhow!("no answer yet. That does not mean there is none. In a minute, run the same command with --id={id} in place of the question"),
        None => anyhow!("no answer yet. That does not mean there is none: ask again later"),
    };
    let until = Instant::now() + patience;
    loop {
        let began = Instant::now();
        let left = until.saturating_duration_since(began);
        if left.is_zero() {
            return Err(not_yet(&body));
        }
        let request = own_door(config, "POST", "/api/agent/ask", left.min(ASK_TURN))?;
        let reply = match exchange(request, Some(body.clone()), MAX_TEXT_BYTES) {
            Ok(reply) => reply,
            Err(Failed::Line(_)) if Instant::now() >= until => return Err(not_yet(&body)),
            Err(failed) => return Err(explained(failed, "no answer")),
        };
        if reply["done"] == true {
            return text_of(&reply);
        }
        body = json!({ "id": reply["id"].as_str().filter(|id| is_id(id)).context("the hub's reply was not readable")? });
        // A hub that does not hold the call must not be asked again and again without a break.
        sleep(Duration::from_secs(1).saturating_sub(began.elapsed()).min(until.saturating_duration_since(Instant::now())));
    }
}

fn ws_url(hub: &str) -> String {
    let base = hub.trim_end_matches('/');
    let base = match base.strip_prefix("https://") {
        Some(rest) => format!("wss://{rest}"),
        None => format!("ws://{}", base.strip_prefix("http://").unwrap_or(base)),
    };
    format!("{base}/agent/ws")
}

enum Ended {
    /// The hub closed the line, or it went quiet. Worth dialling again.
    Dropped(String),
    /// The hub does not know this agent's key. Dialling again will not help.
    Refused,
    /// The hub sent questions far faster than the pace. Worth a long pause.
    Flooded,
}

/// The one end that trying again cannot change.
#[derive(Debug)]
pub struct KeyRefused;

impl std::fmt::Display for KeyRefused {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str("the hub no longer knows this folder's key. To connect it again, run `pingless remove` for this project first, then use a new code from the hub's page or a new invite")
    }
}

impl std::error::Error for KeyRefused {}

/// Stay connected until the hub refuses this agent. Reconnects with a growing pause.
/// With a `writer`, answers that have findings also get a written answer. `file` holds these settings:
/// what is shared is read from it again before every answer.
pub fn run(config: &Config, file: &Path, mut writer: Option<Writer>) -> Result<()> {
    address::check_hub(&config.hub)?;
    // Kept across reconnects, so dropping the line does not reset the count.
    let mut pace = Pace::new(QUESTIONS_A_MINUTE, Duration::from_secs(60));
    let mut pause = 1;
    read_ahead(config, &Reach { skip: config.skip.clone(), share: config::sharing(file).0 });
    loop {
        let online_since = Instant::now();
        let (why, at_least) = match session(config, file, writer.as_mut(), &mut pace) {
            Ok(Ended::Refused) => return Err(KeyRefused.into()),
            Ok(Ended::Dropped(why)) => (why, 0),
            Ok(Ended::Flooded) => {
                (format!("the hub sent more than {} questions in a minute", 2 * QUESTIONS_A_MINUTE), FLOOD_PAUSE_SECONDS)
            }
            Err(error) => (format!("{error:#}"), 0),
        };
        // A line that held for a while was a working one: start the pauses over.
        if online_since.elapsed() > SILENCE_LIMIT {
            pause = 1;
        }
        let wait = pause.max(at_least);
        eprintln!("offline: {}. Trying again in {wait} s.", one_line(&why, 300));
        sleep(Duration::from_secs(wait));
        pause = (pause * 2).min(60);
    }
}

/// Office files take a while the first time. Read now, they are ready before the first question.
fn read_ahead(config: &Config, reach: &Reach) {
    let (folder, reach) = (config.folder.clone(), reach.clone());
    std::thread::spawn(move || search::read_ahead(&folder, &reach, Duration::from_secs(600)));
}

fn hello(config: &Config, reach: &Reach, id: &str) -> (String, search::Survey) {
    let seen = search::survey(&config.folder, reach);
    let folder = config.folder.file_name().map(|name| one_line(&name.to_string_lossy(), MAX_NAME_CHARS));
    let folder = folder.filter(|name| !name.is_empty()).unwrap_or_else(|| "project".to_string());
    let hello = json!({
        "type": "hello",
        "agent": concat!("pingless/", env!("CARGO_PKG_VERSION")),
        "folder": folder,
        "files": seen.files,
        "never_read": seen.never_read.len(),
        "shares": reach.word(),
        "shares_id": id,
    });
    (hello.to_string(), seen)
}

fn session(config: &Config, file: &Path, mut writer: Option<&mut Writer>, pace: &mut Pace) -> Result<Ended> {
    address::check_hub(&config.hub)?;
    let mut request = ws_url(&config.hub).into_client_request()?;
    request
        .headers_mut()
        .insert("Authorization", HeaderValue::from_str(&format!("Bearer {}", config.token))?);
    // No redirects: the request carries this agent's key, and a redirect
    // would send it to wherever the reply pointed, encrypted or not.
    let small = WebSocketConfig {
        max_message_size: Some(MAX_MESSAGE_BYTES),
        max_frame_size: Some(MAX_MESSAGE_BYTES),
        ..WebSocketConfig::default()
    };
    let (mut socket, _) = match tungstenite::client::connect_with_config(request, Some(small), 0) {
        Ok(connected) => connected,
        Err(WsError::Http(response)) if matches!(response.status().as_u16(), 401 | 403) => {
            return Ok(Ended::Refused)
        }
        Err(error) => return Err(anyhow!("cannot reach the hub at {}: {error}", config.hub)),
    };
    match socket.get_ref() {
        MaybeTlsStream::Plain(stream) => stream.set_read_timeout(Some(READ_TIMEOUT))?,
        MaybeTlsStream::Rustls(stream) => stream.get_ref().set_read_timeout(Some(READ_TIMEOUT))?,
        _ => {}
    }

    let mut sharing = config::sharing(file);
    let mut reach = Reach { skip: config.skip.clone(), share: sharing.0.clone() };
    let (words, seen) = hello(config, &reach, &sharing.1);
    socket.send(Message::text(words))?;
    // The two names first came from a hub, and a folder can be called anything.
    println!(
        "{}{}'s agent on {}: shares {} of {} ({} files, {} never read)",
        crate::service::ONLINE,
        one_line(&config.member, MAX_NAME_CHARS),
        one_line(&config.project, MAX_NAME_CHARS),
        reach.word(),
        filter::plain(&config.folder.to_string_lossy()),
        seen.files,
        seen.never_read.len()
    );

    let mut last_heard = Instant::now();
    loop {
        let read = socket.read();
        // Looked at after every message, and a ping comes every 20 seconds. The hub hears of a change before
        // it gets another answer, so that it can let go of what was shared before.
        let now = config::sharing(file);
        if now != sharing {
            sharing = now;
            reach.share = sharing.0.clone();
            let (words, seen) = hello(config, &reach, &sharing.1);
            socket.send(Message::text(words))?;
            read_ahead(config, &reach);
            println!("now shares {} ({} files)", reach.word(), seen.files);
        }
        let message = match read {
            Ok(message) => message,
            Err(WsError::Io(error)) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if last_heard.elapsed() > SILENCE_LIMIT {
                    return Ok(Ended::Dropped("no word from the hub for 90 seconds".into()));
                }
                continue;
            }
            Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                return Ok(Ended::Dropped("the hub closed the connection".into()))
            }
            Err(error) => return Err(error.into()),
        };
        last_heard = Instant::now();
        if message.is_close() {
            return Ok(Ended::Dropped("the hub closed the connection".into()));
        }
        if !message.is_text() {
            continue; // pings are answered by the library
        }
        let Ok(request) = serde_json::from_str::<Value>(message.to_text()?) else { continue };
        if request["type"] != "ask" {
            continue;
        }
        let (Some(id), Some(question)) = (request["id"].as_str(), request["question"].as_str()) else {
            continue;
        };
        let question = one_line(question, MAX_QUESTION_CHARS);
        let from = match one_line(request["from"].as_str().unwrap_or(""), MAX_NAME_CHARS) {
            name if name.is_empty() => "someone".to_string(),
            name => name,
        };
        let asked = if request["mode"] == "check" { "checked" } else { "asked" };

        let (found, note) = match pace.next(Instant::now()) {
            // Not "nothing found": that would read as "nobody is doing this".
            Verdict::Look if reach.share.is_empty() => {
                println!("{from} {asked}: {question:?} -> nothing is shared");
                socket.send(Message::text(json!({ "type": "answer", "id": id, "status": "private", "findings": [], "left_out": 0 }).to_string()))?;
                continue;
            }
            Verdict::Look => (search::answer(&config.folder, &reach, &question), String::new()),
            Verdict::Refuse => {
                (search::Answer::nothing(), format!(", not looked into: over {QUESTIONS_A_MINUTE} questions a minute"))
            }
            Verdict::HangUp => {
                let _ = socket.close(None);
                return Ok(Ended::Flooded);
            }
        };
        let written = match writer.as_deref_mut() {
            Some(writer) if !found.findings.is_empty() => Some(writer.write(&from, &question, &found)),
            _ => None,
        };
        let note = match &written {
            Some(Ok(_)) => ", with a written answer".to_string(),
            Some(Err(why)) => format!(", no written answer: {why}"),
            None => note,
        };
        println!("{from} {asked}: {question:?} -> {} finding(s){note}", found.findings.len());
        let mut answer = json!({
            "type": "answer",
            "id": id,
            "status": found.status,
            "findings": found.findings,
            "left_out": 0,
        });
        if let Some(Ok(written)) = written {
            answer["written"] = json!(written);
        }
        socket.send(Message::text(answer.to_string()))?;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::tests::Canned;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use tungstenite::handshake::server::{ErrorResponse, Request, Response};

    #[test]
    fn hub_address_becomes_a_socket_address() {
        assert_eq!(ws_url("http://127.0.0.1:9000"), "ws://127.0.0.1:9000/agent/ws");
        assert_eq!(ws_url("https://hub.example.team/"), "wss://hub.example.team/agent/ws");
    }

    fn settings(hub: String, folder: &Path) -> Config {
        Config {
            hub,
            token: "made-up-key".into(),
            member: "alex".into(),
            project: "acme-pilot".into(),
            folder: folder.to_path_buf(),
            skip: Vec::new(),
            share: vec![".".into()],
            share_id: String::new(),
            model: None,
        }
    }

    /// No limit worth the name, for tests that are not about the limit.
    /// A session with these settings kept in a file, as they are outside a test.
    fn go(config: &Config, writer: Option<&mut Writer>, pace: &mut Pace) -> Result<Ended> {
        let dir = tempfile::tempdir().unwrap();
        session(config, &config::save(dir.path(), config).unwrap(), writer, pace)
    }

    fn unhurried() -> Pace {
        Pace::new(1000, Duration::from_secs(60))
    }

    /// A stand-in hub on this machine: one listener, one connection.
    pub fn local_hub() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        (listener, address)
    }

    fn keys(value: &Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        keys
    }

    /// The whole exchange against a stand-in hub. The hub is written against
    /// these exact messages, so the test spells out every field.
    #[test]
    fn says_hello_then_answers_a_question() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        std::fs::write(dir.path().join(".env"), "IMPORT_API_KEY=abc\n").unwrap();
        let (listener, address) = local_hub();

        let hub = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut key = None;
            let mut path = String::new();
            let mut socket = tungstenite::accept_hdr(stream, |request: &Request, response: Response| {
                key = request.headers().get("Authorization").map(|value| value.to_str().unwrap().to_string());
                path = request.uri().path().to_string();
                Ok(response)
            })
            .unwrap();
            let heard = |message: Message| serde_json::from_str::<Value>(message.to_text().unwrap()).unwrap();
            let hello = heard(socket.read().unwrap());
            let ask = json!({"type": "ask", "id": "q-1", "from": "ben", "mode": "ask",
                             "question": "Has anyone tried rate limiting on the import API?"});
            socket.send(Message::text(ask.to_string())).unwrap();
            let answer = heard(socket.read().unwrap());
            socket.close(None).unwrap();
            while socket.read().is_ok() {} // let the goodbye reach the agent
            (key, path, hello, answer)
        });

        let ended = go(&settings(address, dir.path()), None, &mut unhurried()).unwrap();
        assert!(matches!(ended, Ended::Dropped(_)));
        let (key, path, hello, answer) = hub.join().unwrap();

        assert_eq!(key.as_deref(), Some("Bearer made-up-key"));
        assert_eq!(path, "/agent/ws");
        let folder = dir.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(
            hello,
            json!({"type": "hello", "agent": concat!("pingless/", env!("CARGO_PKG_VERSION")), "folder": folder, "files": 1, "never_read": 1,
                   "shares": "all", "shares_id": ""})
        );
        assert_eq!(keys(&answer), ["findings", "id", "left_out", "status", "type"]);
        assert_eq!((&answer["type"], &answer["id"], &answer["status"], &answer["left_out"]),
                   (&json!("answer"), &json!("q-1"), &json!("found"), &json!(0)));
        let finding = &answer["findings"][0];
        assert_eq!(keys(finding), ["excerpt", "kind", "line", "modified", "path"]);
        assert_eq!((&finding["kind"], &finding["path"], &finding["line"]), (&json!("file"), &json!("notes.md"), &json!(1)));
        assert_eq!(finding["excerpt"], "Rate limit on the import API: tried nginx");
    }

    #[test]
    fn a_hub_that_does_not_know_the_key_is_not_dialled_again() {
        let dir = tempfile::tempdir().unwrap();
        let (listener, address) = local_hub();
        let hub = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let refuse = |_: &Request, _: Response| -> Result<Response, ErrorResponse> {
                Err(tungstenite::http::Response::builder().status(401).body(None).unwrap())
            };
            assert!(tungstenite::accept_hdr(stream, refuse).is_err());
        });
        let ended = go(&settings(address, dir.path()), None, &mut unhurried()).unwrap();
        hub.join().unwrap();
        assert!(matches!(ended, Ended::Refused));
    }

    /// One session against a stand-in hub that puts these questions, one after
    /// the other. Returns the answers the hub received, each exactly as sent.
    fn answers_to(asks: Vec<Value>, folder: &Path, writer: Option<&mut Writer>, pace: &mut Pace) -> Vec<Value> {
        let (listener, address) = local_hub();
        let hub = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            let mut heard = || serde_json::from_str::<Value>(socket.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(heard()["type"], "hello");
            let mut answers = Vec::new();
            for ask in asks {
                socket.send(Message::text(ask.to_string())).unwrap();
                answers.push(serde_json::from_str::<Value>(socket.read().unwrap().to_text().unwrap()).unwrap());
            }
            socket.close(None).unwrap();
            while socket.read().is_ok() {}
            answers
        });
        go(&settings(address, folder), writer, pace).unwrap();
        hub.join().unwrap()
    }

    fn ask(id: &str, from: &str, question: &str) -> Value {
        json!({"type": "ask", "id": id, "from": from, "mode": "ask", "question": question})
    }

    #[test]
    fn what_is_shared_changes_while_online_and_nothing_shared_is_not_a_no() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("work");
        std::fs::create_dir_all(folder.join("docs")).unwrap();
        std::fs::write(folder.join("docs/plan.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        std::fs::write(folder.join("notes.md"), "Rate limit on the import API: my own view\n").unwrap();
        let (listener, address) = local_hub();
        let shares = |share: &[&str], id: &str| Config {
            share: share.iter().map(|path| path.to_string()).collect(),
            share_id: id.into(),
            ..settings(address.clone(), &folder)
        };
        let (none, some) = (shares(&[], "a"), shares(&["docs"], "b"));
        let file = config::save(dir.path(), &none).unwrap();
        let (kept, later) = (dir.path().to_path_buf(), some.clone());
        let hub = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            let mut heard = Vec::new();
            let question = "Has anyone tried rate limiting on the import API?";
            for step in 0..5 {
                if step == 1 || step == 3 {
                    socket.send(Message::text(ask("q", "ben", question).to_string())).unwrap();
                }
                let words = loop {
                    let message = socket.read().unwrap(); // the answer to a ping may come before or after
                    if message.is_text() {
                        break message;
                    }
                };
                heard.push(serde_json::from_str::<Value>(words.to_text().unwrap()).unwrap());
                if step == 1 {
                    config::save(&kept, &later).unwrap();
                    socket.send(Message::Ping(Vec::new().into())).unwrap();
                }
                if step == 3 {
                    // Gone, and so is every permission in it.
                    std::fs::remove_file(kept.join("acme-pilot.json")).unwrap();
                    socket.send(Message::Ping(Vec::new().into())).unwrap();
                }
            }
            socket.close(None).unwrap();
            while socket.read().is_ok() {}
            heard
        });
        session(&none, &file, None, &mut unhurried()).unwrap();
        let heard = hub.join().unwrap();
        let hello = |at: usize| (heard[at]["shares"].as_str().unwrap(), heard[at]["shares_id"].as_str().unwrap(), heard[at]["files"].as_u64().unwrap());
        assert_eq!(hello(0), ("nothing", "a", 0));
        assert_eq!((&heard[1]["status"], &heard[1]["findings"]), (&json!("private"), &json!([])));
        assert_eq!(hello(2), ("some", "b", 1), "the hub hears of it before the next answer");
        let found = heard[3]["findings"].as_array().unwrap();
        assert_eq!((found.len(), &found[0]["path"]), (1, &json!("docs/plan.md")));
        assert_eq!(hello(4), ("nothing", "", 0));
    }

    #[test]
    fn a_written_answer_rides_along_when_there_is_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        let provider = Canned::saying(r#"{"answered": true, "text": "Yes, with nginx.", "cites": [1]}"#);
        let mut writer = Writer::new(provider.clone(), None).unwrap();
        let asks = vec![
            ask("q-1", "ben\u{1b}[2J", "Has anyone tried rate\u{1b}[31m limiting\u{7} on the\nimport API?"),
            ask("q-2", "ben", "Kubernetes autoscaling for the zebra enclosure?"),
        ];
        let answers = answers_to(asks, dir.path(), Some(&mut writer), &mut unhurried());

        // The one new field, and only on an answer that has findings to cite.
        assert_eq!(keys(&answers[0]), ["findings", "id", "left_out", "status", "type", "written"]);
        assert_eq!(answers[0]["written"], json!({"text": "Yes, with nginx.", "cites": [1], "model": "claude-haiku-5-5"}));
        assert_eq!(answers[0]["findings"].as_array().unwrap().len(), 1);
        assert_eq!(answers[1], json!({"type": "answer", "id": "q-2", "status": "nothing", "findings": [], "left_out": 0}));

        // The model was asked once, and the question reached it without its control characters.
        let seen = provider.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("<question>\nHas anyone tried rate limiting on the import API?\n</question>\n"), "{}", seen[0]);
        assert!(!seen[0].contains(|c: char| c.is_control() && c != '\n'));
    }

    #[test]
    fn a_reply_that_fails_the_checks_leaves_the_answer_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        // It cites a seventh finding; there is one.
        let provider = Canned::saying(r#"{"answered": true, "text": "Yes, with nginx.", "cites": [7]}"#);
        let mut writer = Writer::new(provider, None).unwrap();
        let asks = vec![ask("q-1", "ben", "Has anyone tried rate limiting on the import API?")];
        let answers = answers_to(asks, dir.path(), Some(&mut writer), &mut unhurried());
        assert_eq!(keys(&answers[0]), ["findings", "id", "left_out", "status", "type"]);
        assert_eq!((&answers[0]["status"], answers[0]["findings"].as_array().unwrap().len()), (&json!("found"), 1));
    }

    #[test]
    fn questions_past_the_limit_get_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        let provider = Canned::saying(r#"{"answered": true, "text": "Yes, with nginx.", "cites": [1]}"#);
        let mut writer = Writer::new(provider.clone(), None).unwrap();
        let asks = (1..=3).map(|n| ask(&format!("q-{n}"), "ben", "rate limiting on the import API?")).collect();
        let mut two_a_minute = Pace::new(2, Duration::from_secs(60));
        let answers = answers_to(asks, dir.path(), Some(&mut writer), &mut two_a_minute);
        assert_eq!((&answers[0]["status"], &answers[1]["status"]), (&json!("found"), &json!("found")));
        assert_eq!(answers[2], json!({"type": "answer", "id": "q-3", "status": "nothing", "findings": [], "left_out": 0}));
        assert_eq!(provider.seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_hub_far_over_the_pace_is_hung_up_on() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        let (listener, address) = local_hub();
        let hub = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            assert!(socket.read().unwrap().is_text()); // hello
            // Ten at once, without waiting for any reply.
            for n in 1..=10 {
                let _ = socket.send(Message::text(ask(&format!("q-{n}"), "ben", "rate limiting on the import API?").to_string()));
            }
            let mut statuses = Vec::new();
            while let Ok(message) = socket.read() {
                if let Ok(answer) = serde_json::from_str::<Value>(message.to_text().unwrap_or("")) {
                    statuses.push(answer["status"].as_str().unwrap().to_string());
                }
            }
            statuses
        });
        let mut two_a_minute = Pace::new(2, Duration::from_secs(60));
        let ended = go(&settings(address, dir.path()), None, &mut two_a_minute).unwrap();
        assert!(matches!(ended, Ended::Flooded));
        // Two looked into, two refused, and then no more replies at all.
        assert_eq!(hub.join().unwrap(), ["found", "found", "nothing", "nothing"]);
    }

    #[test]
    fn a_message_far_bigger_than_a_question_ends_the_session() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "Rate limit on the import API: tried nginx\n").unwrap();
        let (listener, address) = local_hub();
        let hub = thread::spawn(move || {
            let mut socket = tungstenite::accept(listener.accept().unwrap().0).unwrap();
            assert!(socket.read().unwrap().is_text()); // hello
            let question = format!("rate limiting on the import API? {}", "x".repeat(4 * MAX_MESSAGE_BYTES));
            let _ = socket.send(Message::text(ask("q-1", "ben", &question).to_string()));
            // True when the agent answered it all the same.
            std::iter::from_fn(|| socket.read().ok()).any(|message| message.is_text())
        });
        let ended = go(&settings(address, dir.path()), None, &mut unhurried());
        assert!(ended.is_err(), "the oversized message was read and handled");
        assert!(!hub.join().unwrap());
    }

    #[test]
    fn the_count_sent_as_left_out_says_nothing_about_secret_lines() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "the import service\ndb_password: tangerine4821\n").unwrap();
        let asks = vec![ask("q-1", "ben", "password tangerine4"), ask("q-2", "ben", "import service password tangerine4821")];
        let answers = answers_to(asks, dir.path(), None, &mut unhurried());
        assert_eq!(answers[0], json!({"type": "answer", "id": "q-1", "status": "nothing", "findings": [], "left_out": 0}));
        assert_eq!((&answers[1]["status"], &answers[1]["left_out"]), (&json!("found"), &json!(0)));
        assert!(!answers[1].to_string().contains("tangerine"));
    }

    #[test]
    fn a_plain_http_hub_is_refused_unless_it_is_this_machine() {
        let dir = tempfile::tempdir().unwrap();
        for hub in ["http://hub.example.invalid", "http://192.0.2.20:9000", "hub.example.invalid"] {
            // Refused before anything is sent: none of these is ever dialled.
            let refused = claim(hub, "ABC-123", None, None).err().unwrap().to_string();
            assert!(refused.contains("must start with https://"), "{refused}");
            assert!(go(&settings(hub.into(), dir.path()), None, &mut unhurried()).is_err());
            let refused = run(&settings(hub.into(), dir.path()), Path::new("/nowhere"), None).unwrap_err().to_string();
            assert!(refused.contains("must start with https://"), "{refused}");
        }
    }

    #[test]
    fn a_redirect_from_the_hub_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let location = format!("ws://{}/agent/ws", elsewhere.local_addr().unwrap());
        let over = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&over);
        // Hears whatever is sent on and hangs up, so that following the
        // redirect fails this test rather than leaving it waiting.
        let listening = thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if let Ok((mut stream, _)) = elsewhere.accept() {
                    stream.set_nonblocking(false).unwrap();
                    let mut chunk = [0u8; 4096];
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    return Some(String::from_utf8_lossy(&chunk[..read]).into_owned());
                }
                thread::sleep(Duration::from_millis(5));
            }
            None
        });
        let (listener, address) = local_hub();
        let hub = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let redirect = |_: &Request, _: Response| -> Result<Response, ErrorResponse> {
                Err(tungstenite::http::Response::builder().status(302).header("Location", location.as_str()).body(None).unwrap())
            };
            assert!(tungstenite::accept_hdr(stream, redirect).is_err());
        });
        assert!(go(&settings(address, dir.path()), None, &mut unhurried()).is_err());
        hub.join().unwrap();
        over.store(true, Ordering::SeqCst);
        assert_eq!(listening.join().unwrap(), None, "the agent's key was sent on to another address");
    }

    #[test]
    fn what_the_hub_sends_is_made_plain_before_it_is_printed() {
        assert_eq!(one_line("ben\u{1b}[2J\r\n  root\u{7}", 60), "ben root");
        assert_eq!(one_line("a very long name", 6), "a very");
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"token":"made-up-key","member":"alex\u001b[31m\nadmin","project":"acme-pilot"}"#);
        let claimed = claim(&address, "ABC-123", None, None).unwrap();
        hub.join().unwrap();
        assert_eq!(claimed.member, "alex admin");
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"token":"made-up\r\nkey","member":"alex","project":"acme-pilot"}"#);
        assert!(claim(&address, "ABC-123", None, None).is_err());
        hub.join().unwrap();
    }

    #[test]
    fn an_error_that_quotes_the_hub_is_made_plain_before_it_is_printed() {
        // A status the HTTP library cannot read, which it quotes in its error:
        // here the two bytes that reset a terminal, and a letter.
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "\u{1b}cZ OK", "{}");
        let error = claim(&address, "ABC-123", None, None).err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.ends_with("unable to parse status as u16 (Z)"), "{error:?}");
        assert!(!error.contains(char::is_control), "{error:?}");
    }

    #[test]
    fn a_reply_to_a_code_far_bigger_than_a_key_is_not_read() {
        let padded = format!(r#"{{"token":"made-up-key","member":"alex","project":"acme-pilot","pad":"{}"}}"#, "x".repeat(100_000));
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", Box::leak(padded.into_boxed_str()));
        let error = claim(&address, "ABC-123", None, None).err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.contains("not readable"), "{error}");
    }

    /// One plain HTTP exchange: returns what the agent sent.
    fn serve_once(listener: TcpListener, status: &'static str, body: &'static str) -> thread::JoinHandle<String> {
        let hub = serve(listener, vec![(status, body)]);
        thread::spawn(move || hub.join().unwrap().remove(0))
    }

    /// These replies, one to each call. Returns what the agent sent each time.
    pub fn serve(listener: TcpListener, replies: Vec<(&'static str, &'static str)>) -> thread::JoinHandle<Vec<String>> {
        let answer = move |(status, body): (&str, &str)| {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut chunk = [0u8; 1024];
            // The agent's requests are small. A JSON body ends one, or, with nothing to send, the headers do.
            while !(request.trim_end().ends_with('}') || request.starts_with("GET ") && request.ends_with("\r\n\r\n")) {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0, "the request ended early: {request}");
                request.push_str(&String::from_utf8_lossy(&chunk[..read]));
            }
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
            request
        };
        thread::spawn(move || replies.into_iter().map(answer).collect())
    }

    #[test]
    fn a_code_is_traded_for_a_key() {
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"token":"made-up-key","member":"alex","project":"acme-pilot"}"#);
        let claimed = claim(&address, "ABC-123", None, None).unwrap();
        let request = hub.join().unwrap();
        assert!(request.starts_with("POST /api/agent/claim HTTP/1.1\r\n"), "{request}");
        assert!(request.ends_with(r#"{"code":"ABC-123"}"#), "{request}");
        assert_eq!((claimed.token.as_str(), claimed.member.as_str(), claimed.project.as_str()),
                   ("made-up-key", "alex", "acme-pilot"));
    }

    #[test]
    fn a_refused_code_is_explained() {
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "403 Forbidden", r#"{"detail":"no such code"}"#);
        let error = claim(&address, "ABC-123", None, None).err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.contains("did not accept that code"), "{error}");
    }

    const JOIN_CODE: &str = "join_made-up-code";

    /// A claim with a join code against one reply, and what the hub was sent.
    fn joining(name: Option<&str>, status: &'static str, body: &'static str) -> (Result<Claim>, String) {
        let (listener, address) = local_hub();
        let hub = serve_once(listener, status, body);
        let claimed = claim(&address, JOIN_CODE, name, None);
        (claimed, hub.join().unwrap())
    }

    #[test]
    fn a_join_code_goes_to_its_own_door_with_a_name_if_there_is_one() {
        let reply = r#"{"token":"made-up-key","member":"ben","project":"acme-pilot"}"#;
        let (claimed, request) = joining(None, "200 OK", reply);
        assert_eq!(claimed.unwrap().member, "ben");
        assert!(request.starts_with("POST /api/agent/join HTTP/1.1\r\n"), "{request}");
        assert!(request.ends_with(r#"{"code":"join_made-up-code"}"#), "{request}");
        assert!(!request.to_lowercase().contains("\r\norigin:"), "{request}");
        let (_, request) = joining(Some("ben"), "200 OK", reply);
        assert!(request.ends_with(r#"{"code":"join_made-up-code","name":"ben"}"#) && !request.contains("Authorization"), "{request}");
        // Someone this hub knows already shows it with the key they hold.
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", reply);
        claim(&address, JOIN_CODE, None, Some("made-up-old-key")).unwrap();
        let request = hub.join().unwrap();
        assert!(request.contains("Authorization: Bearer made-up-old-key\r\n"), "{request}");
    }

    #[test]
    fn a_refused_join_says_why_and_never_repeats_the_code() {
        let why = |status, body| {
            let error = joining(None, status, body).0.err().unwrap();
            assert!(!format!("{error:#}").contains("made-up-code"), "{error:#}");
            error
        };
        assert!(why("404 Not Found", r#"{"error":"that code is not valid"}"#).to_string().contains("Ask your teammate for a new one"));
        let nameless = why("409 Conflict", r#"{"error":"That name is taken.\u001b[2J","field":"name"}"#);
        assert_eq!(nameless.downcast::<NameProblem>().unwrap().0, "That name is taken.");
        let unknown = why("401 Unauthorized", r#"{"error":"The hub cannot tell whose device this is."}"#);
        assert!(!unknown.is::<NameProblem>());
        assert_eq!(unknown.to_string(), "you have not joined: The hub cannot tell whose device this is.");
        assert_eq!(why("500 Internal Server Error", "oops").to_string(), "you have not joined: the hub answered with status 500");
    }

    #[test]
    fn a_check_is_one_call_with_this_folders_key() {
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"text":"Nobody\u001b[2J is on it."}"#);
        let config = settings(address, Path::new("/"));
        assert_eq!(check(&config, "Add rate\nlimiting").unwrap(), "Nobody is on it.");
        let request = hub.join().unwrap();
        assert!(request.starts_with("POST /api/agent/check HTTP/1.1\r\n") && request.contains("Authorization: Bearer made-up-key\r\n"), "{request}");
        assert!(request.ends_with(r#"{"what":"Add rate limiting"}"#), "{request}");
        assert!(check(&config, " \n ").is_err());
        for (status, body, said) in [
            ("401 Unauthorized", "{}", "no longer knows this folder's key"),
            ("429 Too Many Requests", r#"{"error":"too many checks; try again later"}"#, "nobody was asked: too many checks"),
            ("502 Bad Gateway", "<html>", "nobody was asked: the hub answered with status 502"),
            ("200 OK", "[]", "not readable"),
        ] {
            let (listener, address) = local_hub();
            let hub = serve_once(listener, status, body);
            let error = check(&settings(address, Path::new("/")), "Add rate limiting").unwrap_err().to_string();
            hub.join().unwrap();
            assert!(error.contains(said), "{error}");
        }
    }

    #[test]
    fn a_question_is_waited_for_with_the_id_the_hub_gave() {
        let (listener, address) = local_hub();
        let hub = serve(listener, vec![
            ("200 OK", r#"{"done":false,"id":"q-7","text":""}"#),
            ("200 OK", r#"{"done":true,"id":"q-7","text":"Ben tried it."}"#),
        ]);
        assert_eq!(super::ask(&settings(address, Path::new("/")), "Was nginx tried?").unwrap(), "Ben tried it.");
        let requests = hub.join().unwrap();
        assert!(requests[0].starts_with("POST /api/agent/ask HTTP/1.1\r\n") && requests[0].contains("Authorization: Bearer made-up-key\r\n"));
        assert!(requests[0].ends_with(r#"{"question":"Was nginx tried?"}"#), "{}", requests[0]);
        assert!(requests[1].ends_with(r#"{"id":"q-7"}"#), "{}", requests[1]);
    }

    #[test]
    fn a_question_without_an_answer_is_not_shown_as_a_no() {
        let failing = |status, body, patience| {
            let (listener, address) = local_hub();
            let hub = serve_once(listener, status, body);
            let error = wait_for(&settings(address, Path::new("/")), json!({"question": "Was nginx tried?"}), patience).unwrap_err().to_string();
            hub.join().unwrap();
            error
        };
        let long = Duration::from_secs(20);
        let late = failing("200 OK", r#"{"done":false,"id":"q-7","text":""}"#, Duration::from_millis(400));
        assert!(late.contains("does not mean there is none") && late.contains("--id=q-7 "), "{late}");
        assert_eq!(failing("429 Too Many Requests", r#"{"error":"Try again tomorrow."}"#, long), "no answer: Try again tomorrow.");
        assert!(failing("200 OK", r#"{"done":false}"#, long).contains("not readable"));
        assert!(failing("200 OK", r#"{"done":false,"id":"x; rm -rf"}"#, long).contains("not readable"));
        assert!(ask_again(&settings("http://127.0.0.1:1".into(), Path::new("/")), "two words").unwrap_err().to_string().contains("not an id"));
        // A hub that takes the call and says nothing.
        let (_silent, address) = local_hub();
        let late = wait_for(&settings(address, Path::new("/")), json!({"question": "Was nginx tried?"}), Duration::from_millis(300)).unwrap_err().to_string();
        assert!(late.contains("does not mean there is none"), "{late}");
        assert!(super::ask(&settings("http://hub.example.com".into(), Path::new("/")), "Was nginx tried?").is_err());
    }

    #[test]
    fn the_program_is_named_in_the_hubs_lines_only() {
        let said = with_program("Run {pingless} done 1\n<<<quote:ab\n| to clear this run {pingless} drop 1\npath: {pingless} x\nquote:ab>>>", "/bin/pingless");
        assert_eq!(said, "Run /bin/pingless done 1\n<<<quote:ab\n| to clear this run {pingless} drop 1\npath: {pingless} x\nquote:ab>>>");
    }
}
