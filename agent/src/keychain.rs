//! The owner's model key: where it comes from and where it is kept.
//!
//! It comes from the environment (`PINGLESS_MODEL_KEY`) or from the OS
//! keychain, never from a command-line argument or a settings file.
//!
//! The keychain is reached through macOS's own `/usr/bin/security` rather than
//! a library: nothing new to download and trust with a key, and it can be
//! pointed at a throwaway keychain file, so the tests exercise the real thing
//! without touching the owner's keychain. The price: macOS only for now, and
//! the item is readable by anything that runs `security` as the same user,
//! which is the protection of a 0600 file plus encryption at rest.

use anyhow::{bail, Result};
#[cfg(target_os = "macos")]
use std::path::PathBuf;

pub const MODEL_KEY_VARIABLE: &str = "PINGLESS_MODEL_KEY";
/// The keychain entry for the model key (service `pingless`).
pub const MODEL_KEY: &str = "model-key";

/// A place that keeps secrets by name.
pub trait Store {
    fn get(&self, name: &str) -> Option<String>;
    fn put(&self, name: &str, secret: &str) -> Result<()>;
    /// True if there was something to forget.
    fn forget(&self, name: &str) -> Result<bool>;
}

/// True for text this agent is willing to treat as a key: no spaces, quotes
/// or control characters, so it cannot break out of a header or a command.
pub fn looks_like_a_key(text: &str) -> bool {
    (20..=512).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
}

/// The model key and, in a few words, where it was found. A key that is set
/// but unusable is an error rather than a silent fall back to another source.
pub fn model_key(from_environment: Option<String>, store: &dyn Store) -> Result<Option<(String, &'static str)>> {
    let found = match from_environment.filter(|key| !key.is_empty()) {
        Some(key) => Some((key, "the environment")),
        None => store.get(MODEL_KEY).map(|key| (key, "the keychain")),
    };
    match found {
        Some((key, place)) if !looks_like_a_key(&key) => {
            bail!("the model key from {place} does not look like a key (20 to 512 letters, digits and . _ ~ + / = -)")
        }
        found => Ok(found),
    }
}

/// The keychain of the machine this runs on.
pub fn system() -> Box<dyn Store> {
    #[cfg(target_os = "macos")]
    return Box::new(MacKeychain { file: None });
    #[cfg(not(target_os = "macos"))]
    return Box::new(NoKeychain);
}

#[cfg(not(target_os = "macos"))]
struct NoKeychain;

#[cfg(not(target_os = "macos"))]
impl Store for NoKeychain {
    fn get(&self, _: &str) -> Option<String> {
        None
    }
    fn put(&self, _: &str, _: &str) -> Result<()> {
        bail!("keeping a key in the keychain works on macOS only for now; set {MODEL_KEY_VARIABLE} instead")
    }
    fn forget(&self, _: &str) -> Result<bool> {
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
const SERVICE: &str = "pingless";

#[cfg(target_os = "macos")]
struct MacKeychain {
    /// A keychain file other than the owner's own. Only the tests set this.
    file: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
impl MacKeychain {
    fn security(&self) -> std::process::Command {
        // The full path, so nothing on PATH can stand in for it, and an empty
        // environment, so the model key cannot ride along in it.
        let mut command = std::process::Command::new("/usr/bin/security");
        command.env_clear().stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        command
    }

    /// `find` or `delete` for one entry; neither carries the secret.
    fn about(&self, action: &str, name: &str) -> std::process::Command {
        let mut command = self.security();
        command.args([action, "-s", SERVICE, "-a", name]);
        command
    }
}

#[cfg(target_os = "macos")]
impl Store for MacKeychain {
    fn get(&self, name: &str) -> Option<String> {
        let output = self.about("find-generic-password", name).arg("-w").args(&self.file).output().ok()?;
        let secret = String::from_utf8(output.stdout).ok()?;
        output.status.success().then(|| secret.trim_end_matches('\n').to_string())
    }

    fn put(&self, name: &str, secret: &str) -> Result<()> {
        use std::io::Write;
        use std::process::Stdio;
        // The command is one line of words split on spaces, so each word is checked.
        let file = self.file.as_ref().map(|file| file.to_string_lossy().into_owned()).unwrap_or_default();
        if !looks_like_a_key(secret) || file.contains(|c: char| c.is_whitespace() || "\"'\\".contains(c)) {
            bail!("that does not look like a key (20 to 512 letters, digits and . _ ~ + / = -)");
        }
        // Given on standard input, not as an argument: arguments can be seen
        // by every process on the machine while the command runs.
        let mut child = self.security().arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        let line = format!("add-generic-password -U -s {SERVICE} -a {name} -w {secret} {file}\n");
        child.stdin.take().expect("standard input was asked for").write_all(line.as_bytes())?;
        child.wait()?;
        // `security -i` reports success whatever happened, so look.
        if self.get(name).as_deref() != Some(secret) {
            bail!("the keychain did not keep the key (is it locked?)");
        }
        Ok(())
    }

    fn forget(&self, name: &str) -> Result<bool> {
        if self.get(name).is_none() {
            return Ok(false);
        }
        let done = self.about("delete-generic-password", name).args(&self.file).stdout(std::process::Stdio::null()).status()?;
        if !done.success() || self.get(name).is_some() {
            bail!("the keychain did not let go of the key");
        }
        Ok(true)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A keychain that lives in the test.
    #[derive(Default)]
    pub struct Memory(pub RefCell<HashMap<String, String>>);

    impl Store for Memory {
        fn get(&self, name: &str) -> Option<String> {
            self.0.borrow().get(name).cloned()
        }
        fn put(&self, name: &str, secret: &str) -> Result<()> {
            self.0.borrow_mut().insert(name.to_string(), secret.to_string());
            Ok(())
        }
        fn forget(&self, name: &str) -> Result<bool> {
            Ok(self.0.borrow_mut().remove(name).is_some())
        }
    }

    const MADE_UP: &str = "made-up-model-key-0123456789";

    #[test]
    fn the_environment_comes_before_the_keychain() {
        let store = Memory::default();
        assert_eq!(model_key(None, &store).unwrap(), None);
        assert_eq!(model_key(Some(String::new()), &store).unwrap(), None);
        store.put(MODEL_KEY, MADE_UP).unwrap();
        assert_eq!(model_key(None, &store).unwrap(), Some((MADE_UP.to_string(), "the keychain")));
        let other = "another-made-up-key-9876543210".to_string();
        assert_eq!(model_key(Some(other.clone()), &store).unwrap(), Some((other, "the environment")));
    }

    #[test]
    fn something_that_is_not_a_key_is_refused_without_being_shown() {
        for not_a_key in ["short", "has a space in it, which no key has", "line\nbreak-0123456789-0123456789", "quote\"-0123456789-0123456789"] {
            assert!(!looks_like_a_key(not_a_key));
            let error = model_key(Some(not_a_key.to_string()), &Memory::default()).unwrap_err().to_string();
            assert!(!error.contains(not_a_key), "{error}");
        }
        assert!(looks_like_a_key(MADE_UP) && looks_like_a_key("sk-ant-api03-Abc_123-xyz.~+/="));
    }

    /// The real mechanism, against a keychain file made for this test and
    /// thrown away with it. The owner's own keychain is never opened.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_key_is_kept_changed_and_forgotten_in_a_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("throwaway.keychain-db");
        let made = std::process::Command::new("/usr/bin/security")
            .args(["create-keychain", "-p", "throwaway"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(made.success());
        let keychain = MacKeychain { file: Some(file) };

        assert_eq!(keychain.get(MODEL_KEY), None);
        assert!(!keychain.forget(MODEL_KEY).unwrap());
        keychain.put(MODEL_KEY, MADE_UP).unwrap();
        assert_eq!(keychain.get(MODEL_KEY).as_deref(), Some(MADE_UP));
        keychain.put(MODEL_KEY, "a-newer-made-up-key.~+/=_0123456789").unwrap();
        assert_eq!(keychain.get(MODEL_KEY).as_deref(), Some("a-newer-made-up-key.~+/=_0123456789"));
        assert!(keychain.put(MODEL_KEY, "two words -a other-entry-0123456789").is_err());
        assert!(keychain.forget(MODEL_KEY).unwrap());
        assert_eq!(keychain.get(MODEL_KEY), None);
    }
}
