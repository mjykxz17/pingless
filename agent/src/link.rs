//! The connection to the hub.
//!
//! The agent always dials out; nothing connects in to this machine. Over that
//! one connection the hub sends questions and the agent sends back findings.
//!
//!   hub -> agent   {"type":"ask","id":"…","from":"ben","mode":"ask"|"check","question":"…"}
//!   agent -> hub   {"type":"hello","agent":"…","folder":"…","files":212,"never_read":3}
//!   agent -> hub   {"type":"answer","id":"…","status":"found"|"nothing","findings":[…],"left_out":0}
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
use crate::config::Config;
use crate::filter;
use crate::limits::{Pace, Verdict};
use crate::model::Writer;
use crate::search;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{ErrorKind, Read};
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
const CLAIM_TIMEOUT: Duration = Duration::from_secs(15);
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

/// Trade the one-time code for this agent's own key.
pub fn claim(hub: &str, code: &str) -> Result<Claim> {
    address::check_hub(hub)?;
    let url = format!("{}/api/agent/claim", hub.trim_end_matches('/'));
    // No redirects: the code, and the key that comes back, are for this hub only.
    let agent = ureq::AgentBuilder::new().timeout(CLAIM_TIMEOUT).redirects(0).build();
    let reply: Value = match agent.post(&url).send_json(json!({ "code": code })) {
        Ok(response) => {
            let mut text = String::new();
            let read = response.into_reader().take(MAX_CLAIM_BYTES).read_to_string(&mut text);
            read.ok().and_then(|_| serde_json::from_str(&text).ok()).context("the hub's reply was not readable")?
        }
        Err(ureq::Error::Status(_, _)) => {
            bail!("the hub did not accept that code. Codes work once, for 15 minutes; make a new one.")
        }
        // The error can quote what the other end sent (a status line, a header), so it is not printed as it comes.
        Err(error) => return Err(anyhow!("cannot reach the hub at {hub}: {}", one_line(&error.to_string(), 300))),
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
        out.write_str("the hub refused this agent's key. Connect this folder again from the hub's page.")
    }
}

impl std::error::Error for KeyRefused {}

/// Stay connected until the hub refuses this agent. Reconnects with a growing pause.
/// With a `writer`, answers that have findings also get a written answer.
pub fn run(config: &Config, mut writer: Option<Writer>) -> Result<()> {
    address::check_hub(&config.hub)?;
    // Kept across reconnects, so dropping the line does not reset the count.
    let mut pace = Pace::new(QUESTIONS_A_MINUTE, Duration::from_secs(60));
    let mut pause = 1;
    loop {
        let online_since = Instant::now();
        let (why, at_least) = match session(config, writer.as_mut(), &mut pace) {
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

fn session(config: &Config, mut writer: Option<&mut Writer>, pace: &mut Pace) -> Result<Ended> {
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

    let seen = search::survey(&config.folder, &config.skip);
    let folder = config.folder.file_name().map(|name| one_line(&name.to_string_lossy(), MAX_NAME_CHARS));
    let folder = folder.filter(|name| !name.is_empty()).unwrap_or_else(|| "project".to_string());
    socket.send(Message::text(
        json!({
            "type": "hello",
            "agent": concat!("pingless/", env!("CARGO_PKG_VERSION")),
            "folder": folder,
            "files": seen.files,
            "never_read": seen.never_read.len(),
        })
        .to_string(),
    ))?;
    // The two names first came from a hub, and a folder can be called anything.
    println!(
        "{}{}'s agent on {}: reading {} ({} files, {} never read)",
        crate::service::ONLINE,
        one_line(&config.member, MAX_NAME_CHARS),
        one_line(&config.project, MAX_NAME_CHARS),
        filter::plain(&config.folder.to_string_lossy()),
        seen.files,
        seen.never_read.len()
    );

    let mut last_heard = Instant::now();
    loop {
        let message = match socket.read() {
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
            Verdict::Look => (search::answer(&config.folder, &config.skip, &question), String::new()),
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
mod tests {
    use super::*;
    use crate::model::tests::Canned;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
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
            model: None,
        }
    }

    /// No limit worth the name, for tests that are not about the limit.
    fn unhurried() -> Pace {
        Pace::new(1000, Duration::from_secs(60))
    }

    /// A stand-in hub on this machine: one listener, one connection.
    fn local_hub() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        (listener, address)
    }

    fn keys(value: &Value) -> Vec<&str> {
        value.as_object().unwrap().keys().map(String::as_str).collect()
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

        let ended = session(&settings(address, dir.path()), None, &mut unhurried()).unwrap();
        assert!(matches!(ended, Ended::Dropped(_)));
        let (key, path, hello, answer) = hub.join().unwrap();

        assert_eq!(key.as_deref(), Some("Bearer made-up-key"));
        assert_eq!(path, "/agent/ws");
        let folder = dir.path().file_name().unwrap().to_str().unwrap();
        assert_eq!(
            hello,
            json!({"type": "hello", "agent": "pingless/0.1.0", "folder": folder, "files": 1, "never_read": 1})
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
        let ended = session(&settings(address, dir.path()), None, &mut unhurried()).unwrap();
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
        session(&settings(address, folder), writer, pace).unwrap();
        hub.join().unwrap()
    }

    fn ask(id: &str, from: &str, question: &str) -> Value {
        json!({"type": "ask", "id": id, "from": from, "mode": "ask", "question": question})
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
        let ended = session(&settings(address, dir.path()), None, &mut two_a_minute).unwrap();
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
        let ended = session(&settings(address, dir.path()), None, &mut unhurried());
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
            let refused = claim(hub, "ABC-123").err().unwrap().to_string();
            assert!(refused.contains("must start with https://"), "{refused}");
            assert!(session(&settings(hub.into(), dir.path()), None, &mut unhurried()).is_err());
            let refused = run(&settings(hub.into(), dir.path()), None).unwrap_err().to_string();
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
        assert!(session(&settings(address, dir.path()), None, &mut unhurried()).is_err());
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
        let claimed = claim(&address, "ABC-123").unwrap();
        hub.join().unwrap();
        assert_eq!(claimed.member, "alex admin");
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"token":"made-up\r\nkey","member":"alex","project":"acme-pilot"}"#);
        assert!(claim(&address, "ABC-123").is_err());
        hub.join().unwrap();
    }

    #[test]
    fn an_error_that_quotes_the_hub_is_made_plain_before_it_is_printed() {
        // A status the HTTP library cannot read, which it quotes in its error:
        // here the two bytes that reset a terminal, and a letter.
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "\u{1b}cZ OK", "{}");
        let error = claim(&address, "ABC-123").err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.ends_with("unable to parse status as u16 (Z)"), "{error:?}");
        assert!(!error.contains(char::is_control), "{error:?}");
    }

    #[test]
    fn a_reply_to_a_code_far_bigger_than_a_key_is_not_read() {
        let padded = format!(r#"{{"token":"made-up-key","member":"alex","project":"acme-pilot","pad":"{}"}}"#, "x".repeat(100_000));
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", Box::leak(padded.into_boxed_str()));
        let error = claim(&address, "ABC-123").err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.contains("not readable"), "{error}");
    }

    /// One plain HTTP exchange: returns what the agent sent.
    fn serve_once(listener: TcpListener, status: &'static str, body: &'static str) -> thread::JoinHandle<String> {
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut chunk = [0u8; 1024];
            // The agent's whole request is small; its JSON body ends it.
            while !request.trim_end().ends_with('}') {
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
        })
    }

    #[test]
    fn a_code_is_traded_for_a_key() {
        let (listener, address) = local_hub();
        let hub = serve_once(listener, "200 OK", r#"{"token":"made-up-key","member":"alex","project":"acme-pilot"}"#);
        let claimed = claim(&address, "ABC-123").unwrap();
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
        let error = claim(&address, "ABC-123").err().unwrap().to_string();
        hub.join().unwrap();
        assert!(error.contains("did not accept that code"), "{error}");
    }
}
