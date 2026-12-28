//! The leave-out filter: what this agent never reads and never sends.
//!
//! Two levels. Whole files are refused by name (`denied`), and single lines
//! are refused when they look like they hold a secret (`find_secret`, and
//! `held_back` for the lines of a whole file). The hub runs a line check again
//! on everything it receives (hub/rules.py), so a mistake here is not the only
//! thing standing between a key and a teammate.
//!
//! The line check is a backstop for accidents. It recognises the shape of a
//! password or key, and a long string that looks random; it cannot tell that
//! a sentence is confidential.
//!
//! `plain` is the third thing here: text from a file, a commit, the hub or a
//! model is made safe to print before anything else looks at it.

use regex::{Captures, Regex};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Component, Path};
use std::sync::{LazyLock, OnceLock};

/// Names that are never entered: build output, dependencies, and version
/// control internals (a `.git` can also be a file that points somewhere else).
const SKIPPED_DIRS: &[&str] = &[
    ".git", ".hg", ".svn", ".jj", "node_modules", "target", ".venv", "venv", "__pycache__", "dist",
    "build", ".next", ".idea", ".vscode",
];

/// Folders whose contents are never read, and counted as "never read".
const DENIED_DIRS: &[&str] = &["secrets", ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".pingless"];

/// Refused wherever they appear in a file's name, so `id_rsa_deploy`,
/// `aws-credentials.json` and `secrets.yml` are refused along with the plain
/// names. A harmless `secretary.md` is refused too: the owner is shown the
/// list of refused files, and a file wrongly read cannot be taken back.
const DENIED_NAMES: &[&str] = &[
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc", ".pgpass",
    ".htpasswd", ".dockercfg", ".git-credentials", "credentials", "secret",
];

/// Refused as any dot-separated part after the first, not only the last: a
/// copy keeps its contents when it is renamed `prod.env.bak` or `x.tfstate.backup`.
const DENIED_EXTENSIONS: &[&str] =
    &["pem", "key", "p12", "pfx", "ppk", "keystore", "jks", "kdbx", "env", "tfstate", "tfvars"];

// Names are compared in lower case: on macOS and Windows `.ENV` and `.env`
// are the same file. Names that are not valid text are compared as far as they
// can be read, so a stray byte does not turn `.env` into something readable.
fn lowered(name: &OsStr) -> String {
    name.to_string_lossy().to_lowercase()
}

pub fn skipped_dir(name: &OsStr) -> bool {
    SKIPPED_DIRS.contains(&lowered(name).as_str())
}

/// True when a file (path relative to the project folder) must not be read.
pub fn denied(relative: &Path) -> bool {
    let in_denied_dir = relative.components().any(|part| match part {
        Component::Normal(name) => DENIED_DIRS.contains(&lowered(name).as_str()),
        _ => false,
    });
    if in_denied_dir {
        return true;
    }
    let name = relative.file_name().map(lowered).unwrap_or_default();
    // An editor's copy ends in "~" or "#": `server.key~` is still a key.
    let mut extensions = name.split('.').skip(1).map(|part| part.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()));
    name.starts_with(".env")
        || (name.starts_with('.') && name.ends_with("_history")) // shell and database prompts
        || DENIED_NAMES.iter().any(|denied| name.contains(denied))
        || extensions.any(|extension| DENIED_EXTENSIONS.contains(&extension))
        // The path itself is sent with every finding, so it must not carry a
        // secret either (a scan saved as `S1234567D.pdf.txt`, say).
        || find_secret(&relative.to_string_lossy()).is_some()
}

const KEY_BLOCK: &str = r"-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----";

fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        // hub/rules.py holds the hub's copy (SECRET_PATTERNS). This list is the
        // wider of the two; whatever is added here should be added there.
        [
            ("a private key", KEY_BLOCK),
            (
                "an API key or token",
                r"\b(sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|AGE-SECRET-KEY-1[0-9A-Z]{20,}|[sr]k_(live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,})",
            ),
            (
                "a signed token",
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
            ),
            (
                // The name before the colon may be empty: redis://:password@host.
                "an address with a password in it",
                r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:[^\s/@]+@",
            ),
            (
                // The label may sit inside a longer name (DB_PASSWORD,
                // client_secret, AWS_SECRET_ACCESS_KEY) and may be quoted, as in
                // JSON, or set in bold. No spaces inside the name, so "the
                // password flow is next" stays an ordinary sentence.
                "a password or secret",
                r#"(?i)(pass(word|wd|phrase|code)|pwd|secret|api[_ -]?key|(private|master|encryption|signing)[_ -]?key|access[_ -]?(key|token)|auth[_ -]?token)[a-z0-9_-]*["'*`]*\s*[:=]\s*\S+"#,
            ),
            (
                // "pass" and "pw" are parts of too many words (bypass, compass)
                // to count anywhere, so they count as the last part of a name
                // that is being given a value: DB_PASS=, smtp.pw:
                "a password in a short name",
                r#"(?i)[a-z0-9][_.-](pass|pw)["'*`]*\s*[:=]\s*\S+"#,
            ),
            (
                // Any name that says key, secret, token, salt or seed, given a
                // long run of hex: SESSION_KEY=9f8e…, "salt": "00ab…".
                "a key written in hex",
                r#"(?i)(key|secret|token|salt|seed)[a-z0-9_-]*["'*`]*\s*[:=]\s*["']?[0-9a-f]{20,}\b"#,
            ),
            (
                // Basic is a name and password in base64: as good as plain text.
                "a sign-in header",
                r#"(?i)authorization["']?\s*[:=]\s*["']?(basic|digest|negotiate)\s+[A-Za-z0-9+/=_-]{8,}"#,
            ),
            (
                // "token" alone is too common a word (max_tokens: 512, token =
                // parser.next_token()), so it counts only next to a long value
                // that ends where a value would, not where a call begins.
                "a token",
                r#"(?i)\b(token["']?\s*[:=]|bearer)\s*["']?[A-Za-z0-9._~+/=-]{16,}(["'\s,;)]|$)"#,
            ),
            ("an NRIC/FIN number", r"\b[STFGM]\d{7}[A-Z]\b"),
        ]
        .into_iter()
        .map(|(name, pattern)| (name, Regex::new(pattern).expect("pattern compiles")))
        .collect()
    })
}

// ------------------------------------- a password or code in an ordinary sentence
//
// "The door code for the second floor is 4821." The words are everyday words, so what
// decides is the shape of what stands near them. Same steps and same lists as `told_in_words`
// in hub/rules.py; hub/secret_lines.json holds examples that both must judge alike.

macro_rules! pattern {
    ($pattern:expr) => {
        LazyLock::new(|| Regex::new($pattern).expect("pattern compiles"))
    };
}

/// Characters looked at after a label and before it, and words after it.
const AFTER: usize = 100;
const BEFORE: usize = 60;
const WORDS_AFTER: usize = 14;

static LABEL: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)(?:\b|_)(?:(?P<password>pass(?:word|wd|phrase|code)s?|pwd|pw)|(?P<both>credentials?|creds)"#,
    r#"|(?P<key>secret|otp|(?:api|access|private|master|encryption|signing|wi-?fi|network|wpa2?)[ _-]?key"#,
    r#"|ssid:? \S{1,32} key|(?:api|access|auth|bearer|session|refresh)[ _-]?token)|(?P<code>(?:access|demo|invite"#,
    r#"|invitation|join|door|gate|lift|entry|entrance|log-?in|sign-?in|unlock|building|locker|safe|alarm|wi-?fi"#,
    r#"|security|verification|activation|backup|recovery|admin|staff|guest|meeting|one-time|pin|secret)[ _-]?codes?"#,
    r#"|(?:(?:the|our|your|this|that|new) )?codes? (?:for|to)|(?:the|your|my|our|door|gate|lift|card|phone) pin"#,
    r#"|(?-i:PINs?))|(?P<any>(?:the|our|your|new|this|that|today's) code|pin|pass))(?:\b|_)"#,
));
static LABEL_ZH: LazyLock<Regex> = pattern!(concat!(
    r#"(?:密码|密碼|密钥|密鑰|口令|验证码|驗證碼|邀请码|邀請碼|访问码|訪問碼|门禁码|門禁碼|提取码|登录码|暗号|PIN码"#,
    r#"|PIN碼)(?: ?[(（][^)）]{0,20}[)）])?([^\x00-\x7f。，；！？]{0,8}(?:，(?:现在|現在|新的|改成"#,
    r#"|改为)[^\x00-\x7f。，；！？]{0,4})?)([ :=\"'`*]{0,6})([\x21-\x7e]{4,64})"#,
));
/// "Use 4821 to get in": no label, but it says what it opens.
static OPENS: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)\b(?:use|enter|type|key in|punch in|press|dial)\s+(\S{4,40})\s+(?:to|at|for|on)\s+(?:the\s+)?(?:get in"#,
    r#"|unlock|open|enter|log ?in|sign ?in|access|door|gate|lift|alarm|safe|keypad)\b"#,
));
static SIGN_IN: LazyLock<Regex> = pattern!(r#"(?i)\b(?:log(?:ged)?[ -]?in|sign(?:ed)?[ -]?in|account|credentials?|creds|wi-?fi|ssid)\b"#);
/// "Log in with admin / hunter3": a name and a password side by side.
static PAIR: LazyLock<Regex> = pattern!(r#"(?:^|[\s(\"'`])[A-Za-z0-9._@+-]{2,40}(?: ?/ ?|:)([^\s/:]{4,40})(?:\s|$)"#);
static EMAIL_AND: LazyLock<Regex> = pattern!(r#"[^\s@,;|]{1,60}@[^\s@,;|/]{1,60}\.[A-Za-z]{2,12}\s{0,3}[/,:|]\s{0,3}(\S{4,40})"#);
/// The same with a password of letters only, where the words around it leave no doubt.
static NAME_AND_WORD: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)\b(?:credentials?|creds)\s?[:=]\s?\S{1,40} ?/ ?(\S{4,40})\s*$|\buser(?:name)?:? \S{1,40} ?[,;/] ?(?:and "#,
    r#"|with )?(?:the )?(?:password|passcode|pwd|pw)(?: is)? (\S{4,40})\s*(?:$|[.,;)])|(?:账号|帳號|用户名"#,
    r#"|用戶名)[:： ]{0,2}[\x21-\x7e]{1,40}[ ，,;/]{1,3}(?:密码|密碼)[:： ]{0,2}([\x21-\x7e]{4,40})"#,
));
static PHRASE: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)\b(?:seed|recovery|mnemonic|backup) (?:phrase|words)\s?(?:is|:"#,
    r#"|=)\s?(?:[a-z]{3,12}[ ,]{1,2}){4,}[a-z]{3,12}"#,
));
/// "The door code was changed. It's 4821 now."
static AND_THEN: LazyLock<Regex> = pattern!(r#"(?i)^\s*(?:now )?(?:it['’]?s|it is|the new one is|the new one['’]s)\b"#);
static SHORT_DATE: LazyLock<Regex> = pattern!(r#"^\d{2}-\d{2}-\d{2}$"#);
static IN_A_LINK: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)[?&#](?:access_?|invite_?|auth_?|secret_?|api_?)?(?:code|pass|passwd|password|passcode|pwd|pin|key|token"#,
    r#"|secret|invite|access|auth|otp|sig|signature)=([^\s&#\"'`<>)]{4,200})"#,
));
/// "Hunter3 is the password": what stands before the label, with only small words between.
static SAID_BEFORE: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)(?:^|\s)(\S{4,40})\s+(?:is|was|as|=)\s+(?:(?:the|our|my|your|its|a|an|new|old|current|temporary|temp"#,
    r#"|default|staging|demo|admin|guest|test|shared|main|wifi)\s+){0,4}$"#,
));
static DIGIT_GROUPS: LazyLock<Regex> = pattern!(r#"^\W{0,4}\d{1,4}(?: \d{1,4}){1,5}\b"#);
/// Letters and digits together that are not a code: a unit, a date, a version, a numbered thing, a known name.
static NOT_A_CODE: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)^(?:\d+(?:st|nd|rd|th|ms|s|secs?|mins?|h|hrs?|d|days?|w|weeks?|x|k|m|b|kb|mb|gb|tb|px|pt|r?em|bits?"#,
    r#"|bytes?|[gmk]?hz|[gmk]bps|am|pm|chars?|%)|\d+-[a-z]+(?:-[a-z]+)?|v?\d+(?:\.\d+)+[a-z0-9.+-]*|v\d+|rfc-?\d+"#,
    r#"|\d{1,4}[-/.]\d{1,2}(?:[-/.]\d{1,4})?|\d{1,2}:\d{2}(?::\d{2})?(?:am|pm)?|(?:phase|week|step|part|task|day"#,
    r#"|sprint|version|level|round|stage|chapter|lab|tutorial|lecture|item|issue|pr|ticket|release|test|case|option"#,
    r#"|plan|tier|table|figure|fig|room|page|slide|unit|section|sem|year|group|team|node|server|gpu|port|line|row"#,
    r#"|col|field|form|screen|build|draft|rev|hub|app|api|web|db|prod|dev|staging|sg|us|eu|ap|python|java|php|vue"#,
    r#"|react|next|nuxt|angular|bootstrap|postgres|postgresql|mysql|redis|mongo|django|rails|laravel|spring|ubuntu"#,
    r#"|debian|windows|win|ios|macos|h|q|y|p|t|m|s|es|hs|rs|ps)-?\d{1,2}|(?:saml|sso|argon2|bcrypt|scrypt|pbkdf2"#,
    r#"|sha|aes|rsa|md|crc|base|utf|http|ipv|oauth|ed25519|x25519|x509|mp|es|hs"#,
    r#"|rs)-?\d{0,4}(?:[a-z]{1,3})?(?:\.\d)?|1password|2fa|k8s|i18n|l10n|a11y|totp|web3|auth0|neo4j|log4j)$"#,
));
static SETTING: LazyLock<Regex> = pattern!(r#"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$"#);
static TICKET: LazyLock<Regex> = pattern!(r#"^(?:[A-Z]{2,10}-\d{1,6}|[A-Z]{2,4}\d{4}[A-Z]?|[0-9a-f]{7,40})$"#);
static A_PLACE: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)^(?:https?:|/|\./|~/|@|#)|^[^@\s]+@[^@\s]+\.[a-z]{2,}$|\.(?:md|txt|py|rs|js|jsx|ts|tsx|json|ya?ml|toml"#,
    r#"|html?|css|sh|pdf|docx?|xlsx?|pptx?|csv|env|png|jpe?g|com|org|net|io|ai|dev)$"#,
));
static UNITS: LazyLock<Regex> = pattern!(concat!(
    r#"(?i)^\s*(?:more |fewer |new )?(?:characters?|chars?|letters?|digits?|bits?|bytes?|lines?|users?|rows?|times?"#,
    r#"|tokens?|days?|hours?|weeks?|months?|years?|minutes?|mins?|seconds?|secs?|people|words?|files?|percent|%"#,
    r#"|dollars?|requests?|attempts?|tries|steps?|pages?|sent|used|left|sold|loc|calls?|tests?|commits?|位|秒|分|个|次|天"#,
    r#"|字)"#,
));

const SIGNS: &[&str] = &[":", "=", "->", "=>", "→", "-", "–", "—", ","];
const WRAP: &str = " \t\"'`*_“”‘’「」『』()[]{}<>,.;:!?=|。，；：！？";
/// Words that follow "the password is" without being one. So does any word with one of `ENDINGS`.
const SAID_OF_IT: &str = "
a above all already also always an any as asked at available based below blank both by case checked common compulsory
confidential correct different done due easy empty enough exactly fine for free from good hard here how important in
incorrect inside invalid it kept known less like local long longer lost mandatory more never no none not now null off ok
okay old on once one one-time one-use only optional or our out over per personal plain private public ready right safe
same sent set short similar simple single so stale still strong that the their there this to too unique unknown unset
up valid very weak what when where with wrong yes yet your yours case-sensitive read-only write-only per-member per-user
per-project password passwords passcode username user email string text varchar number boolean false true tbd todo
pending expired forgotten hidden read part then minimum maximum whatever plaintext great live done ready broken currently
temporarily finally usually normally really actually probably simply automatically properly correctly likely apparently
clearly partly mostly fully entirely rarely string text varchar integer boolean
";
/// "The password reset ticket is ACME-482": what follows one of these is its number.
const TICKETS: &[&str] = &["ticket", "issue", "bug", "task", "pr", "case", "jira", "story", "card"];
const ENDINGS: &[&str] = &["ed", "ing", "able", "ible", "ten"];

/// How firmly a word is joined to its label.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tie {
    /// Nothing joins them, so the word has to look very little like a word.
    None,
    Loose,
    /// By "is" or ":", or by standing next to it.
    Firm,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Password,
    /// Credentials: a name and a password may both follow.
    Both,
    Key,
    Code,
    /// "The code": mostly source code, so only "the code is 4821" counts.
    Any,
}

fn unwrap_word(raw: &str) -> &str {
    raw.trim_matches(|c| WRAP.contains(c))
}

fn first_chars(text: &str, most: usize) -> &str {
    text.char_indices().nth(most).map_or(text, |(end, _)| &text[..end])
}

fn last_chars(text: &str, most: usize) -> &str {
    text.char_indices().rev().nth(most.saturating_sub(1)).map_or(text, |(start, _)| &text[start..])
}

fn all_digits(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether a word looks like a password or a code.
fn codelike(word: &str, tie: Tie) -> bool {
    static LETTERS_AND_SIGNS: LazyLock<Regex> = pattern!(r"^[A-Za-z]+[!@#$%^*]+[A-Za-z!@#$%^*]*$");
    if !word.is_ascii() || !(4..=200).contains(&word.len()) || word.contains('(') || word.starts_with(['<', '%', '{', '$']) {
        return false;
    }
    if NOT_A_CODE.is_match(word) || SETTING.is_match(word) || A_PLACE.is_match(word) {
        return false;
    }
    let digits = word.bytes().filter(u8::is_ascii_digit).count();
    let letters = word.bytes().filter(u8::is_ascii_alphabetic).count();
    if letters == 0 {
        return tie > Tie::None && (4..=12).contains(&digits) && digits + 3 >= word.len();
    }
    if tie < Tie::Firm && TICKET.is_match(word) {
        return false;
    }
    if tie > Tie::None {
        return digits > 0 || tie == Tie::Firm && LETTERS_AND_SIGNS.is_match(word);
    }
    let kinds: Vec<bool> = word.bytes().filter(u8::is_ascii_alphanumeric).map(|byte| byte.is_ascii_digit()).collect();
    digits > 0 && word.len() >= 8 && kinds.windows(2).filter(|pair| pair[0] != pair[1]).count() >= 3
}

/// A word that says something about a password, rather than being one.
fn a_plain_word(word: &str) -> bool {
    static SAID: LazyLock<HashSet<&str>> = LazyLock::new(|| SAID_OF_IT.split_whitespace().collect());
    let lower = word.to_lowercase();
    !word.is_ascii()
        || word.len() < 4
        || SAID.contains(lower.as_str())
        || ENDINGS.iter().any(|ending| lower.ends_with(ending))
        || SETTING.is_match(word)
        || A_PLACE.is_match(word)
        || NOT_A_CODE.is_match(word)
        || word.starts_with(['<', '%', '{', '$'])
}

/// Whether a value for the label just before `tail` stands in the same sentence, or in a
/// next one that starts "It's ...". `letters`: a value may be a word of letters only.
fn told_after(tail: &str, kind: Kind, letters: bool) -> bool {
    // "Door code (level 2) 4821", and "the password's hunter3".
    let aside = if tail.trim_start().starts_with('(') { tail.split_once(')') } else { None };
    let tail = aside.map_or(tail, |(_, after)| after);
    let owned;
    let tail = match tail.strip_prefix("'s ").or_else(|| tail.strip_prefix("’s ")) {
        Some(after) => {
            owned = format!(" is {after}");
            &owned
        }
        None => tail,
    };
    let (line, rest) = tail.split_once('\n').unwrap_or((tail, ""));
    // A value may sit on the line below its label, when the label ends the way a label does.
    let joined;
    let line = if line.trim_end_matches([' ', '\t', '"', '\'', '`', '*']).ends_with([':', '=']) {
        joined = format!("{line} {}", rest.trim_start().lines().next().unwrap_or(""));
        &joined
    } else {
        line
    };
    // `said`: the word before was "is" or a colon, so even a word of letters only can be the value.
    let (mut tie, mut said, mut colon, mut about) = (Tie::Firm, false, false, false);
    let (mut fillers, mut cells, mut last) = (0, 0, String::new());
    let mut at = 0;
    for (count, raw) in line.split_whitespace().take(WORDS_AFTER).enumerate() {
        let start = at + line[at..].find(raw).unwrap_or(0);
        at = start + raw.len();
        let after = &line[at..];
        let mut word = unwrap_word(raw);
        if raw.starts_with([':', '=', '：']) {
            (tie, said, colon) = (Tie::Firm, true, true);
        }
        if !word.contains(char::is_alphanumeric) {
            if raw == "|" {
                cells += 1;
                tie = if cells == 1 { Tie::Loose } else { Tie::None };
            } else if SIGNS.contains(&raw) {
                tie = tie.max(Tie::Loose);
            }
            continue;
        }
        let lower = word.to_lowercase();
        if kind == Kind::Any && !(fillers == 0 && (matches!(lower.as_str(), "is" | "was") || said)) {
            return false;
        }
        if tie > Tie::None {
            if let Some(group) = DIGIT_GROUPS.find(&line[start..]) {
                let digits = group.as_str().chars().filter(char::is_ascii_digit).count();
                if digits >= 5 && !UNITS.is_match(after) && !UNITS.is_match(&line[start + group.end()..]) {
                    return true;
                }
            }
        }
        if kind == Kind::Code && tie == Tie::Firm {
            word = word.strip_prefix('#').unwrap_or(word);
        }
        if kind == Kind::Code && said && fillers == 0 && SHORT_DATE.is_match(word) {
            return true;
        }
        let firmness = if kind == Kind::Any || TICKETS.contains(&last.as_str()) { tie.min(Tie::Loose) } else { tie };
        if codelike(word, firmness) && !(all_digits(word) && UNITS.is_match(after)) {
            return true;
        }
        // A value of letters only: "password is sunshine", "Access code: sunrise", "is `sunrise`".
        if letters && said && (fillers == 0 || about) && kind != Kind::Any && !a_plain_word(word) {
            let quoted = raw.trim_start_matches(['(', '[', '*', ':', '=', '：']).starts_with(['"', '\'', '`', '“', '‘']);
            let ends = after.trim_matches([' ', '*', '|', '"', '\'', '`']).is_empty()
                || raw.trim_end_matches(['*', '"', '\'', '`', '”', '’']).ends_with(['.', '!', ',', ';', '。']);
            if quoted || kind == Kind::Password && !colon || ends {
                return true;
            }
        }
        if raw.starts_with('(') && raw.ends_with(')') {
            continue; // an aside, as in "Password (staging) ..."
        }
        let was_said = std::mem::replace(&mut said, false);
        if raw.ends_with([':', '=', '：']) {
            (tie, said, colon, fillers) = (Tie::Firm, true, true, fillers + 1);
        } else if matches!(lower.as_str(), "is" | "was" | "are") {
            (tie, said) = (Tie::Firm, true);
        } else if matches!(lower.as_str(), "be" | "been" | "to" | "as" | "now" | "still" | "not") {
            tie = if tie > Tie::None && fillers == 0 && count > 0 { tie } else { Tie::Loose };
            said = was_said && matches!(lower.as_str(), "now" | "still");
        } else if kind != Kind::Both || !colon {
            if fillers == 0 {
                about = matches!(lower.as_str(), "for" | "to" | "of" | "on" | "at");
            }
            (fillers, tie, colon, last) = (fillers + 1, Tie::None, false, lower);
        } // else "credentials: admin hunter3"
        if raw.trim_end_matches(['"', '\'', '`', '*', ')', '”', '’']).ends_with(['.', '!', '?', ';', '。', '！', '？', '；']) {
            let then = if kind != Kind::Any && letters { AND_THEN.find(after) } else { None };
            return then.is_some_and(|then| told_after(&format!(" is{}", &after[then.end()..]), kind, false));
        }
    }
    false
}

/// Full-width digits and letters, as typed with a Chinese keyboard, are read as the plain ones.
fn is_wide(c: char) -> bool {
    matches!(c, '０'..='９' | 'Ａ'..='Ｚ' | 'ａ'..='ｚ')
}

/// Whether a sentence gives away a password, a PIN or an access code.
fn told_in_words(text: &str) -> bool {
    let narrow;
    let text = if text.contains(is_wide) {
        narrow = text.chars().map(|c| if is_wide(c) { char::from_u32(c as u32 - 0xfee0).unwrap_or(c) } else { c }).collect::<String>();
        &narrow
    } else {
        text
    };
    // The one group of these patterns that matched.
    fn value<'t>(found: Captures<'t>) -> &'t str {
        unwrap_word(found.iter().skip(1).flatten().next().map_or("", |value| value.as_str()))
    }
    let digits = |word: &str| word.bytes().filter(u8::is_ascii_digit).count();
    if IN_A_LINK.captures_iter(text).map(value).any(|word| codelike(word, Tie::Firm))
        || OPENS.captures_iter(text).map(value).any(|word| codelike(word, Tie::Firm) && digits(word) > 1)
        || PHRASE.is_match(text)
        || EMAIL_AND.captures_iter(text).map(value).any(|word| codelike(word, Tie::Loose) && !all_digits(word))
        || NAME_AND_WORD.captures_iter(text).map(value).any(|word| !a_plain_word(word))
    {
        return true;
    }
    for found in SIGN_IN.find_iter(text) {
        let near = first_chars(&text[found.end()..], AFTER);
        let near = near.split('\n').next().unwrap_or("");
        for pair in PAIR.captures_iter(near) {
            let word = unwrap_word(&pair[1]);
            if codelike(word, Tie::Loose) && !all_digits(word) {
                return true;
            }
        }
    }
    for found in LABEL.captures_iter(text) {
        let label = found.get(0).expect("the whole match");
        let kinds = [("password", Kind::Password), ("both", Kind::Both), ("key", Kind::Key), ("code", Kind::Code)];
        let kind = kinds.into_iter().find(|(name, _)| found.name(name).is_some()).map_or(Kind::Any, |(_, kind)| kind);
        if told_after(first_chars(&text[label.end()..], AFTER), kind, true) {
            return true;
        }
        let before = last_chars(&text[..label.start()], BEFORE);
        let before = before.rsplit('\n').next().unwrap_or("");
        let said = SAID_BEFORE.captures(before);
        if kind != Kind::Any && said.is_some_and(|said| codelike(unwrap_word(&said[1]), Tie::Loose)) {
            return true;
        }
    }
    LABEL_ZH.captures_iter(text).any(|found| {
        let word = unwrap_word(&found[3]);
        let after = &text[found.get(0).expect("the whole match").end()..];
        if found[1].contains("错误") || found[1].contains("返回") {
            return false;
        }
        codelike(word, Tie::Firm) && !(all_digits(word) && UNITS.is_match(first_chars(after, 12)))
            || (found[1].ends_with(['是', '为', '為', '：']) || found[2].contains([':', '='])) && !a_plain_word(word)
    })
}

// ------------------------------------- what stands around a line

/// What a heading, a column or a sheet is called when passwords or codes are what it holds.
static HEADING: LazyLock<Regex> = pattern!(concat!(
    r"(?i)^(?:[\w&,'’-]+ ){0,5}(?:pass(?:word|wd|phrase|code)|pwd|pw|pin(?: code| number)?|otp|secret|credential|cred|log-?in detail|keypad",
    r"|(?:api|access|private|secret|wi-?fi|network|wpa2?) key|(?:access|auth|api) token|(?:recovery|seed) phrase",
    r"|(?:access|door|gate|lift|entry|unlock|building|locker|safe|alarm|wi-?fi|invite|login|security|verification|recovery|backup|staff|guest) code)s?$",
    r"|(?:密码|密碼|密钥|口令|验证码|邀请码|访问码|门禁码|提取码)$"
));
/// Those of them whose values can be plain words.
static OF_WORDS: LazyLock<Regex> = pattern!(r"(?i)pass|\bpw|cred|secret|log-?in|key|密|口令");
/// Work on passwords, rather than a list of them: "Forgot password", "Change password".
static WORK_ON: LazyLock<Regex> = pattern!(
    r"(?i)\b(?:forg[eo]t\w*|reset\w*|chang\w+|wrong|set|enter|typ\w+|missing|no|invalid|show|hide|without|incorrect|bad|with|a|for|need\w*|add|remove|update|store|hash\w*|check|test\w*|fix\w*|build|support|generate|validate|require\w*)\b"
);
/// Headings that count only next to one of `GOES_WITH`, or under a heading that has said what they are.
static SHORT_HEADING: LazyLock<Regex> = pattern!(r"(?i)^(?:code|key|pass|combination|number)s?$");
static GOES_WITH: LazyLock<Regex> = pattern!(r"(?i)^(?:room|door|gate|lift|building|locker|entrance|safe|user(?: ?name)?|log-?in|e-?mail|account)s?$");
/// Other words that head a column, so that "Password | Owner" is read as headings.
static OTHER_HEADING: LazyLock<Regex> = pattern!(
    r"(?i)^(?:type|status|owner|name|user(?: ?name)?|log-?in|site|service|url|link|e-?mail|notes?|comments?|floor|room|seats?|door|required|description|(?:last )?changed|expir\w+|date|location|device|role|level|system|account|default|field|value|example|format|length|min|max|app|tool|host|server|network|ssid|used (?:by|for)|where|who|what|for|id)s?$"
);
/// In a PDF, where the cells of a row have run together: words that go with a password.
static HAS_ONE: LazyLock<Regex> = pattern!(
    r"(?i)\b(?:name|users?|username|login|account|service|site|url|link|e-?mail|system|room|floor|device|host|role|door|location|id|network|ssid|app|tool)\b|姓名|用户|账号|帳號|系统|服务"
);

/// What passwords or codes a heading announces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Holds {
    /// PINs and door codes, which have digits.
    Codes,
    /// Passwords, which can be plain words.
    Words,
}

/// A heading as it is compared: no marks around it, no "(old)", no year, no colon.
fn bare(text: &str) -> String {
    static EXTRA: LazyLock<Regex> = pattern!(r#" ?\([^)]*\)| ?（[^）]*）|[\s:：=*_`#"']+$| \d{1,4}$"#);
    let mut text = text.trim_matches([' ', '\t', '"', '\'', '`', '*', '_', '#', '•', '-', '–', ':', '：']).replace('_', " ");
    for _ in 0..2 {
        text = EXTRA.replace_all(&text, "").into_owned();
    }
    text
}

/// Whether a line, a cell or a name is a heading over passwords or codes: "Door codes (2026)", "Username/Password".
fn announces(text: &str) -> Option<Holds> {
    if text.len() > 200 {
        return None;
    }
    let text = bare(text);
    if text.split_whitespace().count() > 6 || WORK_ON.is_match(&text) {
        return None;
    }
    let part = text.split('/').map(str::trim).filter(|part| HEADING.is_match(part)).map(|part| OF_WORDS.is_match(part)).max()?;
    Some(if part { Holds::Words } else { Holds::Codes })
}

/// The same for a line, a file or a sheet by itself. "Pins" there are more often the ones on
/// a board or a page than PINs.
fn announces_alone(text: &str) -> Option<Holds> {
    announces(text).filter(|_| !matches!(bare(text).as_str(), "pins" | "Pins"))
}

/// A table being read: what parts its cells, how many it has, and which columns hold secrets.
struct Columns {
    mark: char,
    cells: usize,
    secret: Vec<usize>,
}

fn cell_text(cell: &str) -> &str {
    cell.trim_matches([' ', '\t', '"', '\'', '`', '*', '_'])
}

/// Whether a cell can be a password or a code.
fn a_value(cell: &str) -> bool {
    cell.contains(|c: char| c.is_ascii_digit()) || cell.contains(char::is_alphanumeric) && !a_plain_word(cell)
}

/// The cells of a line, if it can be a row of a table, and the mark between them.
fn row_of(line: &str) -> Option<(char, Vec<&str>)> {
    ['|', '\t', ',', ';'].into_iter().find_map(|mark| {
        let cells: Vec<&str> = line.split(mark).map(cell_text).collect();
        // Commas are in ordinary sentences too.
        let table = !matches!(mark, ',' | ';') || !line.trim_end().ends_with(['.', '?', '!']) && cells.iter().all(|cell| cell.split(' ').count() <= 5);
        (cells.len() > 1 && table).then_some((mark, cells))
    })
}

impl Columns {
    /// The table that starts at this line, if the line has headings and one of them announces
    /// secrets. `first`: nothing of a table stands right above it. `under`: a heading above has
    /// said that this is about passwords or codes, so that "Code" alone is enough.
    fn starting_at(line: &str, first: bool, under: bool) -> Option<Self> {
        let (mark, cells) = row_of(line)?;
        let goes_with = under || cells.iter().any(|cell| GOES_WITH.is_match(cell));
        let holds = |cell: &str| announces(cell).is_some() || goes_with && SHORT_HEADING.is_match(&bare(cell));
        let secret: Vec<usize> = (0..cells.len()).filter(|index| holds(cells[*index])).collect();
        let filled: Vec<&str> = cells.iter().copied().filter(|cell| !cell.is_empty()).collect();
        // In the middle of a table a row is a new set of headings only if every cell is one.
        // "Password | string" in a list of fields, and "Password | tangerine", are not.
        let all = filled.len() > 1 && filled.iter().all(|cell| holds(cell) || OTHER_HEADING.is_match(&bare(cell)));
        let heads = all || first && filled.len() > 1 && !holds(filled[0]);
        (!secret.is_empty() && heads).then(|| Columns { mark, cells: cells.len(), secret })
    }

    /// Whether the line is another row of the table, and whether that row gives a value away.
    fn row(&self, line: &str) -> Option<bool> {
        let cells: Vec<&str> = line.split(self.mark).map(cell_text).collect();
        let same = if matches!(self.mark, ',' | ';') { cells.len() == self.cells } else { cells.len() > 1 };
        same.then(|| {
            // In a sheet a later row can be wider, with its first cells still under their headings.
            // Anywhere else a row of another width may have moved its values along, so any cell
            // from the first such column on counts.
            if cells.len() == self.cells || self.mark == '|' && cells.len() > self.cells {
                self.secret.iter().any(|index| a_value(cells[*index]))
            } else {
                cells[self.secret[0].min(cells.len())..].iter().any(|cell| a_value(cell))
            }
        })
    }
}

/// "Password | tangerine": a heading and its value side by side.
fn a_pair(line: &str) -> bool {
    row_of(line).is_some_and(|(_, cells)| {
        let filled: Vec<&str> = cells.into_iter().filter(|cell| !cell.is_empty()).collect();
        filled.windows(2).any(|pair| {
            announces(pair[0]) == Some(Holds::Words)
                && !a_plain_word(pair[1])
                && pair[1].split(' ').count() <= 2
                && announces(pair[1]).is_none()
                && !OTHER_HEADING.is_match(&bare(pair[1]))
        })
    })
}

/// Whether a line under such a heading gives one of them away.
fn listed(line: &str, holds: Holds) -> bool {
    if words_of(line).any(|word| codelike(word.trim_start_matches('#'), Tie::Loose) || word.len() == 3 && all_digits(word)) {
        return true;
    }
    if holds == Holds::Codes {
        return false;
    }
    // "Orchid printer: tangerine", "Orchid printer | tangerine", or the word alone.
    let line = line.trim_start_matches([' ', '-', '*', '•', '+']);
    let parts: Vec<&str> = line.split(['|', '\t', ':', '=', '→', '–']).flat_map(|part| part.split(" - ")).map(cell_text).filter(|part| !part.is_empty()).collect();
    parts.last().is_some_and(|last| !last.contains(' ') && !a_plain_word(last) && !OTHER_HEADING.is_match(&bare(last)))
}

/// Name of the first secret-looking thing in the text, if any.
pub fn find_secret(text: &str) -> Option<&'static str> {
    patterns()
        .iter()
        .find(|(_, pattern)| pattern.is_match(text))
        .map(|(name, _)| *name)
        .or_else(|| told_in_words(text).then_some("a password or code in a sentence"))
        .or_else(|| looks_random(text).then_some("a long random-looking string"))
}

/// True when the text holds a key with no label and no known shape: 32 or
/// more base64-like characters that look drawn at random.
fn looks_random(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/_-".contains(c)))
        .filter(|run| run.len() >= 32)
        .any(drawn_at_random)
}

/// Deliberately hard to trip: a file path, a long identifier or a commit id
/// must not be held back. All three of these have to be true of the run.
///   - it has lower case, upper case and digits (a 40-character commit id has
///     no upper case; a path rarely has all three)
///   - its characters are spread like a random draw: entropy per character at
///     or above a bar that rises with length, since a longer name also uses
///     more of the alphabet (4.35 bits at 32 characters, 4.9 from 60 on)
///   - letters and digits alternate often. Words keep to one case for several
///     letters; a random run changes between lower, upper and digit at about
///     60% of its steps, and 35% is asked for here.
/// Measured on about 25,000 long runs in public source code and documents,
/// this held back base64 data (test keys, certificates) and no path or name.
fn drawn_at_random(run: &str) -> bool {
    let kind = |byte: u8| match byte {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let kinds: Vec<u8> = run.bytes().map(kind).filter(|kind| *kind != 0).collect();
    if !(1..=3).all(|kind| kinds.contains(&kind)) {
        return false;
    }
    let changes = kinds.windows(2).filter(|pair| pair[0] != pair[1]).count() as f64 / (kinds.len() - 1) as f64;
    let mut counts = [0u32; 128];
    for byte in run.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let length = run.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let share = f64::from(*count) / length;
            -share * share.log2()
        })
        .sum();
    entropy >= (4.35 + 0.02 * (length - 32.0)).min(4.9) && changes >= 0.35
}

/// Characters that take up no room on screen: Unicode's format characters
/// (zero-width spaces and joiners, the soft hyphen, the byte-order mark), the
/// fillers, the variation selectors, and the whole "tag" block, which can spell
/// out a second text that a person never sees and a model reads.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
        | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200d}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// Text made safe to print and to send. Terminal escape sequences are removed
/// whole, and so are characters that cannot be seen; every other control
/// character, and the characters that reorder or break text on screen, become
/// spaces. Line breaks are kept.
///
/// Applied where text comes in, before the secret check, so that a key split
/// by an escape sequence is judged the way a terminal would show it.
pub fn plain(text: &str) -> String {
    static ESCAPES: OnceLock<Regex> = OnceLock::new();
    let escapes = ESCAPES.get_or_init(|| {
        // Colours and cursor moves (CSI), window titles and links (OSC, kept
        // to one line), then the short sequences such as "reset".
        Regex::new(r"(?:\x1b\[|\u{9b})[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\n]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]").expect("pattern compiles")
    });
    escapes
        .replace_all(text, "")
        .chars()
        .filter_map(|c| match c {
            '\n' => Some(c),
            // Direction marks and overrides, and the two Unicode line breaks.
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => Some(' '),
            _ if c.is_control() => Some(' '),
            _ if invisible(c) => None,
            _ => Some(c),
        })
        .collect()
}

/// What kind of text the lines are from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    /// Program code and settings, where a line means what it says by itself.
    Code,
    /// Notes, Word files and slides.
    Prose,
    /// A sheet: rows can have empty rows between them and still be one table.
    Sheet,
    /// A PDF, where the cells of a table have run together.
    Pdf,
}

/// For each line of a file, whether it must never be quoted.
///
/// A line is judged on its own first. Then by what stands around it, since a
/// value is often not on the line that says what it is:
///   - inside a private key the body is plain base64 and looks like nothing, so
///     everything from the BEGIN line to the END line is held back (to the end
///     of the file if the block never ends)
///   - a value can sit on the line after its label ("password:", then "hunter3"),
///     and a sentence can run over two lines
///   - under a column headed "Password" or "Door code", every row with a value there
///   - under a heading, a sheet or a file called "Passwords" or "Door codes", every line
///     that could give one away, until the next heading or an ordinary sentence
///   - a code that one line gives away is held back on every line of the file, also
///     where it stands alone
///
/// `title` gives the names that begin at a line: the file's, a sheet's.
pub fn held_back(lines: &[&str], layout: Layout, title: impl Fn(usize) -> Vec<String>) -> Vec<bool> {
    static BEGIN: LazyLock<Regex> = pattern!(KEY_BLOCK);
    let mut held = vec![false; lines.len()];
    let mut inside_key = false;
    let mut columns: Option<Columns> = None;
    // The last line with anything on it: when it ends the way a label does, and when it is a heading.
    let mut label: Option<&str> = None;
    let mut after_heading: Option<Holds> = None;
    // What the headings above say, and what holds for the whole file or sheet.
    let (mut under, mut whole): (Option<Holds>, Option<Holds>) = (None, None);
    // In a PDF, under a row of headings, any word could be the password.
    let mut any_word = false;
    // Whether the line above was a row of a table.
    let mut in_table = false;
    // Codes that held-back lines gave away.
    let mut known: HashSet<&str> = HashSet::new();
    for (index, line) in lines.iter().copied().enumerate() {
        let names = title(index);
        if !names.is_empty() {
            whole = names.iter().filter_map(|name| announces_alone(name)).max_by_key(|holds| *holds == Holds::Words);
            (under, columns, any_word, in_table) = (whole, None, false, false);
        }
        let ends = line.contains("-----END ");
        // A key written on one line opens and closes at once.
        if BEGIN.is_match(line) && !ends {
            inside_key = true;
        }
        if line.trim().is_empty() {
            held[index] = inside_key;
            in_table = false;
            if layout != Layout::Sheet {
                columns = None;
            }
            if layout == Layout::Pdf {
                (under, any_word) = (whole, false);
            }
            continue;
        }

        let mut secret = find_secret(line).is_some() || label.is_some_and(|label| find_secret(&format!("{label}\n{line}")).is_some());
        if let Some(new) = Columns::starting_at(line, !in_table, under.is_some()) {
            columns = Some(new);
        } else {
            let row = columns.as_ref().and_then(|columns| columns.row(line));
            if row.is_none() {
                columns = None;
            }
            secret = secret || row == Some(true) || a_pair(line);
        }
        if let Some(holds) = after_heading {
            // "Door code" in one box of a slide, or one cell of a page, and "4821" in the next.
            let word = unwrap_word(line.trim_start_matches(['•', '-', '*', ' ']));
            let alone = !word.contains(char::is_whitespace);
            let a_word = holds == Holds::Words && layout != Layout::Code && !a_plain_word(word) && !OTHER_HEADING.is_match(&bare(word));
            secret = secret || alone && (codelike(word, Tie::Firm) || a_word);
        }

        let announced = announces_alone(line).filter(|_| !secret && !line.contains(['|', '\t']));
        if layout != Layout::Code {
            let words = line.split_whitespace().count();
            let bullet = line.trim_start().starts_with(['-', '*', '•', '+']);
            let sentence = !bullet && (words > 14 || line.trim_end().ends_with(['.', '?', '!', '。', '？', '！']));
            if announced.is_some() {
                (under, any_word) = (announced, false);
            } else if line.starts_with('#') || sentence || OTHER_HEADING.is_match(&bare(line)) {
                (under, any_word) = (if sentence { None } else { whole }, false);
            } else if let Some(holds) = under.filter(|_| !line.trim_end().ends_with([':', '：'])) {
                secret = secret || listed(line, holds) || any_word;
            }
            if layout == Layout::Pdf && !secret && !sentence && words <= 10 {
                // "Room Door code Seats": headings side by side, with nothing between them.
                let mut labels = LABEL.captures_iter(line).filter(|found| found.name("any").is_none()).peekable();
                if labels.peek().is_some() || LABEL_ZH_ALONE.is_match(line) {
                    let word = labels.any(|found| found.name("password").or(found.name("both")).is_some()) || LABEL_ZH_ALONE.is_match(line);
                    under = Some(if word { Holds::Words } else { Holds::Codes });
                    any_word = word && HAS_ONE.is_match(&LABEL.replace_all(line, " "));
                }
            }
            // A sentence that runs over two lines: "... the door code is" and "4821, and it ...".
            if let Some(above) = index.checked_sub(1).map(|above| lines[above]).filter(|above| !secret && runs_on(above, line)) {
                // Only what the two say together counts, not what the first said by itself.
                let end = [AFTER, 40].into_iter().map(|most| last_chars(above.trim_end(), most)).find(|end| !told_in_words(end));
                if end.is_some_and(|end| told_in_words(&format!("{end} {}", first_chars(line.trim_start(), AFTER)))) {
                    held[index - 1] = true;
                    secret = true;
                }
            }
        }

        if secret && !inside_key && known.len() < MAX_KNOWN {
            known.extend(words_of(line).filter(|word| worth_remembering(word)));
        }
        label = line.trim_end().ends_with([':', '=']).then_some(line);
        after_heading = announced;
        in_table = row_of(line).is_some();
        held[index] = held[index] || inside_key || secret;
        if ends {
            inside_key = false;
        }
    }
    if !known.is_empty() {
        for (held, line) in held.iter_mut().zip(lines) {
            *held = *held || words_of(line).any(|word| known.contains(word));
        }
    }
    held
}

static LABEL_ZH_ALONE: LazyLock<Regex> = pattern!(r"密码|密碼|口令|访问码|门禁码|提取码");

/// Whether a sentence goes on from one line to the next, rather than each being its own.
fn runs_on(above: &str, line: &str) -> bool {
    above.split_whitespace().take(4).count() == 4
        && !above.contains(['|', '\t'])
        && !line.contains(['|', '\t'])
        && !above.trim_end().ends_with(['.', '?', '!', ':', '。', '？', '！'])
        && !above.trim_start().starts_with('#')
        && !line.trim_start().starts_with(['#', '-', '*', '•', '+', '>'])
}

/// Codes remembered from one file.
const MAX_KNOWN: usize = 1_000;

/// The words of a line, parted also where a link, a table or a setting parts its values.
fn words_of(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| c.is_whitespace() || "=&?|,;:/\"'`<>()[]{}".contains(c)).map(unwrap_word).filter(|word| !word.is_empty())
}

/// Whether a word on a held-back line is the code itself, rather than a word next to it:
/// letters and digits, six or more, and none of the things that only look like a code.
fn worth_remembering(word: &str) -> bool {
    word.len() >= 6 && !all_digits(word) && word.contains(|c: char| c.is_ascii_digit()) && !TICKET.is_match(word) && codelike(word, Tie::Firm)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of a note.
    fn held(lines: &[&str]) -> Vec<bool> {
        held_back(lines, Layout::Prose, |_| Vec::new())
    }

    /// The lines that are not held back.
    fn kept(text: &str, layout: Layout, names: &[&str]) -> Vec<String> {
        let lines: Vec<&str> = text.lines().collect();
        let names = |index| if index == 0 { names.iter().map(|name| name.to_string()).collect() } else { Vec::new() };
        let held = held_back(&lines, layout, names);
        lines.iter().zip(held).filter(|(line, held)| !held && !line.is_empty()).map(|(line, _)| line.to_string()).collect()
    }

    #[test]
    fn catches_the_shapes_the_first_scan_missed() {
        for line in [
            "password is hunter3",
            "password: hunter3",
            "postgres://app:S3cretPw@db.internal:5432/prod",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "AWS key AKIAIOSFODNN7EXAMPLE",
            "IC number S1234567D",
        ] {
            assert!(find_secret(line).is_some(), "missed: {line}");
        }
    }

    #[test]
    fn catches_a_label_inside_a_longer_name_or_in_quotes() {
        for line in [
            "DB_PASSWORD=hunter3",
            "export OPENAI_API_KEY=abc123",
            r#"  "password": "hunter3","#,
            "client_secret: 9f8e7d",
            "**Password**: hunter3",
            "AWS_SECRET_ACCESS_KEY = wJalrXUtnFEMI",
            "SECRET_KEY = 'django-insecure-1'",
            "auth_token=abc",
            r#""token": "3f9a1c7e5b2d4f6a8c0e""#,
            "Authorization: Bearer 3f9a1c7e5b2d4f6a8c0e",
        ] {
            assert!(find_secret(line).is_some(), "missed: {line}");
        }
    }

    #[test]
    fn catches_the_shapes_the_review_found_missing() {
        for line in [
            "cache: redis://:S3cretPw@cache.internal:6379/0",
            "DB_PASS=hunter3",
            "smtp.pw: hunter3",
            "RAILS_MASTER_KEY=0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "SESSION_KEY = '9f8e7d6c5b4a39281706f5e4d3c2b1a0'",
            r#""salt": "00ab11cd22ef33ab44cd55ef","#,
            "Authorization: Basic YWlkZW46aHVudGVyMw==",
            "curl -H 'Proxy-Authorization: Basic YWlkZW46aHVudGVyMw==' https://example.team",
            "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "passphrase: correct horse",
            "the passcode is 4821",
            "ENCRYPTION_KEY: abc",
            "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        ] {
            assert!(find_secret(line).is_some(), "missed: {line}");
        }
    }

    #[test]
    fn leaves_ordinary_lines_alone() {
        for line in [
            "bypass: true",
            "compass = north",
            "the first pass: read every file, then sort",
            "cache_key: user-profile-v2",
            "sort key = created_at",
            "The cache is at redis://cache.internal:6379/0",
            "Basic authentication is required for the import API",
            "Authorization: Bearer <your token> goes in the header",
            "keyboard: 0-9 and a-f only",
            "Tried a Redis token bucket for the export API",
            "The staging URL is https://staging.example.team/login",
            "Reset the password flow is next on the list",
            "commit 7d3e0b1 reverts the VPN change",
            "max_tokens: 512",
            "tokenizer = \"bert-base-multilingual-cased\"",
            "token = self.tokenizer.decode(ids)",
            "headers = {\"Authorization\": \"Bearer \" + token}",
            "-----BEGIN CERTIFICATE-----",
        ] {
            assert_eq!(find_secret(line), None, "wrongly flagged: {line}");
        }
    }

    #[test]
    fn catches_a_bare_token_with_no_label_and_no_known_shape() {
        for line in [
            "nxS2PFOiTAZpffpskcYqSUXm7LcT4Tps",
            "the new one is HMN1Rq41Bab2XD0h7lbwyYIiLXpUq3DDfSJlgnCW, rotate by Friday",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY9",
            "mKVx01QT2WDz9UtmT/rx7iASjbSsV7FFY6GsdqnC+w==",
            "curl -H 'X-Auth: fzVCzk-z3FShgGJ6DOXqM1ydxms_8Ue1fXwsBOxo' https://example.team",
        ] {
            assert_eq!(find_secret(line), Some("a long random-looking string"), "missed: {line}");
        }
    }

    #[test]
    fn long_names_paths_and_commit_ids_are_not_taken_for_tokens() {
        for line in [
            "Tried a Redis token bucket for the export API, then gave up and went back to nginx limits.",
            "src/components/UserProfileCard2/index.tsx",
            "docs/architecture/2026-Q3-Roadmap-Planning-Notes-v2.md",
            "hub/machines/ben/acme-pilot/notes/2026-11-30-import-api.md",
            "/Users/someone/Library/CloudStorage/OneDrive-SomeUniversityWithALongName/Course101/Lab3",
            "x86_64-unknown-linux-gnu/release/deps/libAgentHub-1a2b3c4d.rlib",
            "node_modules/@types/react-dom/v18/index-B4kd92.d.ts",
            "https://github.com/example/Some-Project2/blob/main/docs/MIGRATION-Guide-v3.md#Step-2",
            "feature/JIRA-1234-add-rate-limiting-to-import-api",
            "getUserProfileByEmailAddressAndTenantIdV2(request)",
            "AbstractSingletonProxyFactoryBean2ImplTestCaseForJava17",
            "test_Handles_Utf8_And_Latin1_Input_Without_Panicking_V2",
            "NEXT_PUBLIC_API_BASE_URL_V2_staging_fallback",
            "ERR_HTTP2_STREAM_CANCEL_while_reading_Response3",
            "iPhone15ProMax256GBNaturalTitanium",
            "MacBookPro18-3-Apple-M1-Pro-16GB-512GB-Sonoma",
            "Course101-Lab3-BufferOverflow-Report-Final-v2-Alex.pdf",
            "Screenshot-2026-11-30-at-10-42-17-PM-Copy-2-Final.png",
            "commit 7d3e0b1 reverts the VPN change",
            "see 9fceb02d0ae598e95dc970b74767f19372d61af8 for the fix",
            "SEE 9FCEB02D0AE598E95DC970B74767F19372D61AF8 FOR THE FIX",
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "id 123e4567-e89b-12d3-a456-426614174000 and 123E4567-E89B-12D3-A456-426614174000",
            "golang.org/x/sys v0.0.0-20210220032951-036812b2e83c",
            "AAAAAAAAAAAAAAAAaaaaaaaaaaaaaaaa0000000000000000",
        ] {
            assert_eq!(find_secret(line), None, "wrongly flagged: {line}");
        }
    }

    /// The hub's copy of the check is tried on the same file (hub/test_live.py).
    #[test]
    fn judges_the_shared_examples_as_the_hub_does() {
        let shared: serde_json::Value = serde_json::from_str(include_str!("../../hub/secret_lines.json")).unwrap();
        let lines = |name: &str| shared[name].as_array().unwrap().iter().map(|line| line.as_str().unwrap()).collect::<Vec<_>>();
        let missed: Vec<_> = lines("hold").into_iter().filter(|line| find_secret(line).is_none()).collect();
        let wrong: Vec<_> = lines("pass").into_iter().filter(|line| find_secret(line).is_some()).collect();
        assert!(missed.is_empty() && wrong.is_empty(), "missed: {missed:#?}\nwrongly flagged: {wrong:#?}");
    }

    #[test]
    fn a_column_of_passwords_is_held_back_row_by_row() {
        let held = |text: &str| super::tests::held(&text.lines().collect::<Vec<_>>());
        let sheet = "Name | Wifi password | Floor\nLobby | sunshine | 1\nStore | | 2\nLab | n/a | 3\n\nLobby | sofa | 1";
        assert_eq!(held(sheet), [false, true, false, false, false, false]);
        let csv = "user,password,role\nben,\"hunter3\",admin\nchloe,tangerine,guest\nNotes on the test, by Ben";
        assert_eq!(held(csv), [false, true, true, false]);
        let table = "| Door | PIN |\n|---|---|\n| Lab | 482 |\n\nThe lab is on level 2.";
        assert_eq!(held(table), [false, false, true, false, false]);
        // Rows of a sheet can be wider than the row with the headings.
        let wide = "Service | Password | Floor\nPrinter | | 2 | broken\nScanner | tangerine | 4 | fine";
        assert_eq!(held(wide), [false, false, true]);
        let boxes = "Door code\n4821\nSeats\n4821 people came";
        assert_eq!(held(boxes), [false, true, false, false]);
        let docs = "| Field | Type |\n| password | string |\n| email | string |";
        assert_eq!(held(docs), [false, false, false]);
    }

    #[test]
    fn a_table_in_a_pdf_is_held_back_though_its_cells_have_run_together() {
        let held = |text: &str| held_back(&text.lines().collect::<Vec<_>>(), Layout::Pdf, |_| Vec::new());
        let doors = "The lab opens at nine.\nRoom Door code Seats\nOrchid lab 7731 12\nStore closed\nThe rest of the page, with 4821 people.\nBuilt in 2024";
        assert_eq!(held(doors), [false, false, true, false, false, false]);
        let logins = "Service Login Password Floor\nPrinter front desk tangerine 2\n\nNext page";
        assert_eq!(held(logins), [false, true, false, false]);
        let policy = "Password policy\nAt least 12 characters\nChanged every 90 days\nNever written down";
        assert_eq!(held(policy), [false; 4]);
    }

    #[test]
    fn what_a_heading_announces_is_held_back_below_it() {
        use Layout::{Code, Pdf, Prose, Sheet};
        let none: [&str; 0] = [];
        for (text, layout, names, expected) in [
            ("## Passwords\n\n- Orchid printer: tangerine42\n- Orchid staging box: tangerine\n\n## Next\n- Floor: basement", Prose, vec![], vec!["## Passwords", "## Next", "- Floor: basement"]),
            ("Door codes:\n- Orchid lab 4821\n- Main gate: 7731\nThe lab opens at nine.\nBuilt in 2024", Prose, vec![], vec!["Door codes:", "The lab opens at nine.", "Built in 2024"]),
            ("GitHub backup codes:\n8f3k-29dk\n3kd9-11ab\n77dq-90xz\nKeep the orchid list in the drawer.", Prose, vec![], vec!["GitHub backup codes:", "Keep the orchid list in the drawer."]),
            ("Service | Value\nOrchid printer | tangerine", Sheet, vec!["Passwords"], vec!["Service | Value"]),
            ("Room | Code\nOrchid lab | 4821", Sheet, vec!["door codes", "Sheet1"], vec!["Room | Code"]),
            ("Room | Code\nOrchid lab | 48", Prose, vec![], vec!["Room | Code"]),
            ("Passwords\nOrchid staging box: tangerine", Pdf, vec![], vec!["Passwords"]),
            ("Service Login Password\nOrchid printer admin tangerine\n\nThe lab opens at nine", Pdf, vec![], vec!["Service Login Password", "The lab opens at nine"]),
            ("Pin OpenPapr first, then 4821", Prose, vec!["pins"], vec!["Pin OpenPapr first, then 4821"]),
            ("Lab: 4821", Prose, vec!["PINs"], vec![]),
            ("# Passwords\nMIN_LENGTH = 1200\nname: orchid", Code, vec!["passwords"], vec!["# Passwords", "MIN_LENGTH = 1200", "name: orchid"]),
        ] {
            assert_eq!(kept(text, layout, &names), expected, "{text}");
        }
        assert_eq!(kept("Username | admin\nPassword | tangerine\nWifi password | sunflower", Prose, &[]), ["Username | admin"]);
        assert_eq!(kept("Password\nsunflower", Prose, &[]), ["Password"]);
        assert_eq!(kept("sunflower", Prose, &["Password"]), none);
    }

    #[test]
    fn headings_of_a_column_come_in_many_shapes() {
        for (heading, row) in [
            ("Site | User | Pass", "Orchid | ben | tangerine"), ("Site,Username/Password", "Orchid,ben / tangerine"), ("Site | Password / PIN", "Orchid | tangerine"),
            ("Site | Password 2026", "Orchid | tangerine"), ("| Site | **Password:** |", "| Orchid | tangerine |"), ("Door | Keypad", "Orchid | 482"),
        ] {
            // The year makes "Password 2026" look like a password itself: held back too, which costs nothing.
            let kept = kept(&format!("{heading}\n{row}"), Layout::Prose, &[]);
            assert!(!kept.iter().any(|line| line == row), "{heading}");
        }
    }

    #[test]
    fn a_second_table_has_its_own_headings() {
        let two = "Service | Login | URL | Password\nPrinter | front | orchid | tangerine\n\nRoom | Door code\nOrchid lobby | 482";
        for layout in [Layout::Prose, Layout::Sheet] {
            assert_eq!(kept(two, layout, &[]), ["Service | Login | URL | Password", "Room | Door code"]);
        }
        // An empty row in a sheet does not end its table.
        assert_eq!(kept("Service | Password\n\nPrinter | tangerine", Layout::Sheet, &[]), ["Service | Password"]);
    }

    #[test]
    fn a_row_about_passwords_does_not_hide_the_rows_after_it() {
        for text in [
            "Task | Owner | State\nForgot password | Chloe | in progress\nExport CSV | Ben | blocked by the import API",
            "Code | Meaning\n401 | Wrong password\n429 | Too many requests, wait 1200 ms",
            "Field | Type | Kept as\nPassword | string | hashed\nAvatar | file | up to 2000 KB",
            "Test | Pass | Fail\nImport | 120 | 3",
            "Day | Work\nMon | Change password\nTue | Export 2000 rows",
        ] {
            assert_eq!(kept(text, Layout::Prose, &[]), text.lines().collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_sentence_over_two_lines_is_read_as_one() {
        let text = "The code for the second floor is changed often, and the door code is\n4821 and it changes on Monday.\nNothing else is on this page.";
        assert_eq!(kept(text, Layout::Prose, &[]), ["Nothing else is on this page."]);
        let split = "Everyone who works late should know the door\ncode is 4821 and that it changes on Monday";
        assert!(kept(split, Layout::Pdf, &[]).is_empty());
        let list = "- Build the page for the door code\n- 4821 people came to the open day";
        assert_eq!(kept(list, Layout::Prose, &[]).len(), 2);
    }

    #[test]
    fn a_code_given_away_once_is_held_back_in_the_whole_file() {
        let lines = [
            "maple-47k2p9", "Demo page for CS4238, build 7d3e0b1", "- Access code: `maple-47k2p9` (CS4238 demo)",
            "opened https://example.team/x/maple-47k2p9 on Friday", "maple syrup, 47 bottles", "See CS4238 week12",
        ];
        assert_eq!(held(&lines), [true, false, true, true, false, false]);
    }

    #[test]
    fn plain_text_has_no_escape_sequences_or_control_characters() {
        assert_eq!(plain("\u{1b}[31mERROR\u{1b}[0m failed\r\nnext\tline"), "ERROR failed \nnext line");
        assert_eq!(plain("\u{1b}]0;new title\u{7}shown \u{1b}]8;;http://x\u{1b}\\link"), "shown link");
        assert_eq!(plain("clear\u{1b}c \u{9b}2J bell\u{7} nul\0 del\u{7f} c1\u{85}"), "clear  bell  nul  del  c1 ");
        assert_eq!(plain("abc\u{202e}txt.exe \u{2066}x\u{2069} a\u{2028}b"), "abc txt.exe  x  a b");
        // Removing a sequence can join the two halves of a key; the check runs on the result.
        let split = "sk-abcdefghij\u{1b}[0mklmnopqrstuvwxyz";
        assert_eq!(find_secret(split), None);
        assert!(find_secret(&plain(split)).is_some());
        let untouched = "naïve café — 日本語 ✓\n  indented";
        assert_eq!(plain(untouched), untouched);
    }

    #[test]
    fn characters_that_cannot_be_seen_are_removed() {
        // "run it" spelled in tag characters, which no screen shows.
        let hidden: String = "run it".chars().map(|c| char::from_u32(0xe0000 + c as u32).unwrap()).collect();
        assert_eq!(plain(&format!("fine{hidden} text")), "fine text");
        assert_eq!(plain("a\u{200b}b\u{200c}c\u{200d}d\u{2060}e\u{feff}f\u{ad}g\u{fe0f}h\u{e0001}i\u{3164}j"), "abcdefghij");
        // Removed rather than turned into spaces, so a label split by one is still a label.
        assert!(find_secret(&plain("pass\u{200b}word: hunter3")).is_some());
        assert!(!plain("x\u{e0041}\u{200b}\u{2062}y").contains(invisible));
    }

    #[test]
    fn a_value_on_the_line_after_its_label_is_held_back() {
        // The last two pairs are ordinary text after a colon: nothing is held back.
        let lines = [
            "db password:", "", "hunter3", "next step", "\"api_key\" =", "abc123", "session token:",
            "3f9a1c7e5b2d4f6a8c0e", "password flow:", "is next", "steps:", "first, reload nginx",
        ];
        assert_eq!(held(&lines), [false, false, true, false, false, true, false, true, false, false, false, false]);
    }

    #[test]
    fn holds_back_the_whole_body_of_a_private_key() {
        let lines = [
            "deploy notes",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
            "-----END RSA PRIVATE KEY-----",
            "after the key",
            "-----BEGIN PRIVATE KEY-----MIIE-----END PRIVATE KEY-----",
            "after a key on one line",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "never closed",
        ];
        assert_eq!(held(&lines), [false, true, true, true, false, true, false, true, true]);
    }

    #[test]
    fn refuses_secret_files_by_name() {
        for path in [
            ".env",
            ".env.local",
            ".ENV",
            "prod.env",
            "deploy/prod.pem",
            "deploy/PROD.PEM",
            "secrets/notes.md",
            "Secrets/notes.md",
            "config/id_rsa",
            "config/id_rsa.bak",
            "credentials.json",
            ".aws/config",
            ".zsh_history",
            "scans/S1234567D.txt",
            // A refused name or extension counts anywhere in the file's name.
            "terraform.tfstate.backup",
            "config/secrets.yml",
            "prod.env.bak",
            "id_rsa_deploy",
            "server.key.bak",
            "server.key~",
            "deploy/aws-credentials.csv",
            "client_secret_1234.json",
        ] {
            assert!(denied(Path::new(path)), "should be denied: {path}");
        }
        for path in [
            "notes/staging.md",
            "src/keys.rs",
            "README.md",
            "environment.md",
            "docs/history.md",
            "src/env.d.ts",
            "notes/key.md",
            "docs/keynote.pdf.txt",
            "src/tfstate_reader.rs",
        ] {
            assert!(!denied(Path::new(path)), "should be readable: {path}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_valid_text_is_still_refused() {
        use std::os::unix::ffi::OsStrExt;
        assert!(denied(Path::new(OsStr::from_bytes(b".env\xff"))));
        assert!(denied(Path::new(OsStr::from_bytes(b"secrets/\xff.md"))));
    }
}
