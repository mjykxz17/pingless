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

use regex::Regex;
use std::ffi::OsStr;
use std::path::{Component, Path};
use std::sync::OnceLock;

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
                r#"(?i)(pass(word|wd|phrase|code)|pwd|secret|api[_ -]?key|(private|master|encryption|signing)[_ -]?key|access[_ -]?(key|token)|auth[_ -]?token)[a-z0-9_-]*["'*`]*\s*(is\b|[:=])\s*\S+"#,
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

/// Name of the first secret-looking thing in the text, if any.
pub fn find_secret(text: &str) -> Option<&'static str> {
    patterns()
        .iter()
        .find(|(_, pattern)| pattern.is_match(text))
        .map(|(name, _)| *name)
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

/// For each line of a file, whether it must never be quoted.
///
/// A line is judged on its own, with two exceptions. Inside a private key the
/// body is plain base64 and looks like nothing, so everything from the BEGIN
/// line to the END line is held back (to the end of the file if the block
/// never ends). And a value can sit on the line after its label ("password:",
/// then "hunter3"): a line that makes a secret together with a line before it
/// that ends in ":" or "=" is held back, since it is the half worth having.
pub fn held_back(lines: &[&str]) -> Vec<bool> {
    static BEGIN: OnceLock<Regex> = OnceLock::new();
    let begin = BEGIN.get_or_init(|| Regex::new(KEY_BLOCK).expect("pattern compiles"));
    let mut inside_key = false;
    // The last line with anything on it, when it ends the way a label does.
    let mut label: Option<&str> = None;
    lines
        .iter()
        .map(|line| {
            let ends = line.contains("-----END ");
            // A key written on one line opens and closes at once.
            if begin.is_match(line) && !ends {
                inside_key = true;
            }
            let after_label = || label.is_some_and(|label| find_secret(&format!("{label}\n{line}")).is_some());
            let held = inside_key || find_secret(line).is_some() || after_label();
            if !line.trim().is_empty() {
                label = line.trim_end().ends_with([':', '=']).then_some(*line);
            }
            if ends {
                inside_key = false;
            }
            held
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(held_back(&lines), [false, false, true, false, false, true, false, true, false, false, false, false]);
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
        assert_eq!(held_back(&lines), [false, true, true, true, false, true, false, true, true]);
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
