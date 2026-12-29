//! Where the agent keeps what it needs to reconnect: one small file per
//! project, outside the project folder, readable only by the owner.
//!
//! The owner's model key is not kept here, in any form (see keychain.rs).

use crate::search::Reach;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub hub: String,
    /// This agent's own key for the hub. Not the owner's sign-in.
    pub token: String,
    pub member: String,
    pub project: String,
    /// The one folder this agent may read.
    pub folder: PathBuf,
    /// Extra files or folders to leave out, as glob patterns.
    #[serde(default)]
    pub skip: Vec<String>,
    /// What teammates may ask about: files and folders inside the folder, "." for all of it, and nothing when
    /// empty, which is how a new connection starts. A file from before there was a choice has no such field:
    /// its owner connected the whole folder, and that stays as it was.
    #[serde(default = "whole")]
    pub share: Vec<String>,
    /// Changes with every `pingless share`, so that the hub can tell which earlier answers are from before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub share_id: String,
    /// The model that writes answers, when it is not the usual one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

fn whole() -> Vec<String> {
    vec![".".into()]
}

impl Config {
    pub fn reach(&self) -> Reach {
        Reach { skip: self.skip.clone(), share: self.share.clone() }
    }
}

/// What is shared now: `pingless share` changes the file while the agent runs. If it cannot be read, nothing is.
pub fn sharing(file: &Path) -> (Vec<String>, String) {
    let read = fs::read_to_string(file).ok().and_then(|text| serde_json::from_str::<Config>(&text).ok());
    read.map_or_else(Default::default, |config| (config.share, config.share_id))
}

pub fn dir(given: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = given {
        return Ok(dir);
    }
    if let Some(dir) = std::env::var_os("PINGLESS_HOME") {
        return Ok(PathBuf::from(dir));
    }
    let home = std::env::var_os("HOME").context("HOME is not set; pass --config-dir")?;
    Ok(PathBuf::from(home).join(".config").join("pingless"))
}

pub fn file_for(dir: &Path, project: &str) -> Result<PathBuf> {
    let safe = project.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && project.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'));
    if !safe {
        bail!("the hub sent a project name this agent will not use as a file name: {project:?}");
    }
    Ok(dir.join(format!("{project}.json")))
}

/// Its time says when news was last looked for (auto.rs). It holds nothing.
pub fn news_stamp(dir: &Path, project: &str) -> PathBuf {
    file_for(dir, project).map_or_else(|_| dir.join("news"), |settings| settings.with_extension("news"))
}

/// Write a file only its owner can read.
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    // It must not be readable by others even for a moment, so the file
    // is created private rather than tightened after it is written.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| format!("cannot write {}", path.display()))?;
    // A file left by an earlier setup keeps the mode it had, so set it again.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", path.display()))
}

pub fn save(dir: &Path, config: &Config) -> Result<PathBuf> {
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let path = file_for(dir, &config.project)?;
    // The running agent reads this file too, and must never find half of it.
    let fresh = path.with_extension("json.new");
    write_private(&fresh, &(serde_json::to_string_pretty(config)? + "\n"))?;
    fs::rename(&fresh, &path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

/// Prove that a file can be kept here. For before a code is used: it works only once.
pub fn ready(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let probe = dir.join(format!("{}.new", std::process::id()));
    write_private(&probe, "")?;
    fs::remove_file(&probe).with_context(|| format!("cannot write {}", dir.display()))
}

/// Every project set up here whose settings can be read.
pub fn all(dir: &Path) -> Vec<Config> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let files = entries.flatten().map(|entry| entry.path()).filter(|path| path.extension().is_some_and(|ext| ext == "json"));
    files.filter_map(|path| serde_json::from_str(&fs::read_to_string(path).ok()?).ok()).collect()
}

/// Is any project set up here?
pub fn any(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(|entry| entry.path().extension().is_some_and(|ext| ext == "json")))
}

pub fn load(dir: &Path, project: Option<&str>) -> Result<Config> {
    let path = match project {
        Some(project) => file_for(dir, project)?,
        None => {
            let mut found: Vec<PathBuf> = fs::read_dir(dir)
                .with_context(|| format!("no agent is set up yet (looked in {})", dir.display()))?
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
                .collect();
            match found.len() {
                0 => bail!("no agent is set up yet (looked in {})", dir.display()),
                1 => found.remove(0),
                _ => bail!("more than one project is set up; say which with --project"),
            }
        }
    };
    let text = fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a valid agent file", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(project: &str) -> Config {
        Config {
            hub: "http://127.0.0.1:9000".into(),
            token: "made-up-key".into(),
            member: "alex".into(),
            project: project.into(),
            folder: PathBuf::from("/somewhere/project"),
            skip: vec!["drafts/".into()],
            share: whole(),
            share_id: String::new(),
            model: None,
        }
    }

    #[test]
    fn saved_settings_load_again_and_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = save(dir.path(), &sample("acme-pilot")).unwrap();
        assert_eq!(path, dir.path().join("acme-pilot.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // With one project set up there is no need to name it.
        let loaded = load(dir.path(), None).unwrap();
        assert_eq!((loaded.token.as_str(), loaded.skip.len()), ("made-up-key", 1));
        save(dir.path(), &sample("other")).unwrap();
        assert!(load(dir.path(), None).is_err());
        assert_eq!(load(dir.path(), Some("other")).unwrap().project, "other");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_is_found_out_first() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("settings");
        ready(&dir).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "nothing is left behind");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(ready(&dir).unwrap_err().to_string().starts_with("cannot write "));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn the_model_is_an_optional_setting() {
        let dir = tempfile::tempdir().unwrap();
        // A file written before the setting existed still loads, and saving
        // without one writes the same fields as before.
        let path = save(dir.path(), &sample("acme-pilot")).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let mut fields: Vec<&String> = saved.as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["folder", "hub", "member", "project", "share", "skip", "token"]);
        assert_eq!(load(dir.path(), None).unwrap().model, None);

        let chosen = Config { model: Some("claude-sonnet-5-5".into()), ..sample("acme-pilot") };
        save(dir.path(), &chosen).unwrap();
        assert_eq!(load(dir.path(), None).unwrap().model.as_deref(), Some("claude-sonnet-5-5"));
    }

    #[test]
    fn what_is_shared_is_read_again_and_nothing_is_when_it_cannot_be() {
        let dir = tempfile::tempdir().unwrap();
        let path = save(dir.path(), &Config { share: vec!["docs".into()], share_id: "a1".into(), ..sample("acme-pilot") }).unwrap();
        assert_eq!(sharing(&path), (vec!["docs".to_string()], "a1".to_string()));
        // From before there was a choice: the whole folder was connected, and stays so.
        let mut old: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().retain(|field, _| !field.starts_with("share"));
        fs::write(&path, old.to_string()).unwrap();
        assert_eq!(sharing(&path), (vec![".".to_string()], String::new()));
        fs::write(&path, "{").unwrap();
        assert_eq!(sharing(&path), (Vec::new(), String::new()));
        fs::remove_file(&path).unwrap();
        assert!(sharing(&path).0.is_empty());
    }

    #[test]
    fn a_project_name_cannot_point_outside_the_settings_folder() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["../escape", "a/b", "", "Acme Pilot", ".."] {
            assert!(save(dir.path(), &sample(name)).is_err(), "accepted {name:?}");
        }
    }
}
