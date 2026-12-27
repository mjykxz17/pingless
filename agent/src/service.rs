//! Keeping the agent running on a Mac: one launchd job for each project, for this user only.
//!
//! The job runs `pingless run --service` from login on, and again if it ends badly. It has no
//! more rights than the user has, and its file holds no key: only where this program and its
//! settings are.

use crate::config;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

const MOST_LOG_BYTES: u64 = 1024 * 1024;
/// What `link::run` prints first once the hub has taken the connection.
pub const ONLINE: &str = "online as ";

fn label(project: &str) -> String {
    format!("pingless.{project}")
}

fn job_file(home: &Path, project: &str) -> PathBuf {
    home.join("Library/LaunchAgents").join(label(project) + ".plist")
}

pub fn log_file(dir: &Path, project: &str) -> Result<PathBuf> {
    Ok(config::file_for(dir, project)?.with_extension("json.log"))
}

pub fn home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).context("HOME is not set")
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn job(program: &Path, dir: &Path, project: &str, log: &Path) -> Result<String> {
    let words = |path: &Path| path.to_str().map(xml).context("a path here is not plain text");
    let arguments = [words(program)?, "run".into(), "--service".into(), "--project".into(), xml(project), "--config-dir".into(), words(dir)?]
        .map(|word| format!("<string>{word}</string>"))
        .concat();
    let (label, log) = (xml(&label(project)), words(log)?);
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array>{arguments}</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>30</integer>
<key>ProcessType</key><string>Background</string>
<key>StandardOutPath</key><string>{log}</string>
<key>StandardErrorPath</key><string>{log}</string>
</dict></plist>
"#
    ))
}

fn launchctl(arguments: &[&str]) -> Result<bool> {
    Ok(Command::new("/bin/launchctl").args(arguments).output().context("cannot run launchctl")?.status.success())
}

fn domain() -> String {
    #[cfg(unix)]
    // SAFETY: getuid takes nothing and cannot fail.
    return format!("gui/{}", unsafe { libc::getuid() });
    #[cfg(not(unix))]
    String::new()
}

/// Stop the job if it runs, and wait until it is gone.
fn stop(project: &str) -> Result<()> {
    let target = format!("{}/{}", domain(), label(project));
    launchctl(&["bootout", &target])?;
    for _ in 0..50 {
        if !launchctl(&["print", &target])? {
            return Ok(());
        }
        sleep(Duration::from_millis(100));
    }
    bail!("the agent that was already running for {project} would not stop")
}

/// Can this program stay running by itself here?
pub fn check() -> Result<()> {
    if cfg!(target_os = "macos") {
        return Ok(());
    }
    bail!("--stay works on a Mac only for now. Leave it out, and keep `pingless run` going another way")
}

/// Run the agent for this project from now on. True once it is online, false if that takes longer than `patience`.
pub fn start(dir: &Path, project: &str, patience: Duration) -> Result<bool> {
    let (file, log) = (job_file(&home()?, project), log_file(dir, project)?);
    let program = std::env::current_exe()?.canonicalize()?;
    stop(project)?;
    config::write_private(&log, "")?;
    fs::create_dir_all(file.parent().context("no folder for the job")?)?;
    config::write_private(&file, &job(&program, dir, project, &log)?)?;
    let path = file.to_str().context("a path here is not plain text")?;
    if !launchctl(&["bootstrap", &domain(), path])? {
        bail!("macOS would not start the agent");
    }
    let since = Instant::now();
    let mut told = false;
    while since.elapsed() < patience {
        if fs::read_to_string(&log).unwrap_or_default().contains(ONLINE) {
            return Ok(true);
        }
        if !told && since.elapsed() > Duration::from_secs(6) {
            told = true;
            println!("Waiting for it to come online. If your Mac asks to let pingless read this folder, click Allow.");
        }
        sleep(Duration::from_millis(300));
    }
    Ok(false)
}

/// Stop the agent for this project and delete what it kept. The project folder is not touched.
pub fn remove(dir: &Path, project: &str) -> Result<()> {
    let settings = config::file_for(dir, project)?;
    if cfg!(target_os = "macos") {
        stop(project)?;
        let _ = fs::remove_file(job_file(&home()?, project));
    }
    let _ = fs::remove_file(log_file(dir, project)?);
    let _ = fs::remove_file(config::news_stamp(dir, project));
    fs::remove_file(&settings).with_context(|| format!("cannot delete {}", settings.display()))
}

/// Called as the job begins: keep the log from growing for ever.
pub fn trim_log(dir: &Path, project: &str) {
    let Ok(log) = log_file(dir, project) else { return };
    if fs::metadata(&log).is_ok_and(|about| about.len() > MOST_LOG_BYTES) {
        let _ = config::write_private(&log, "");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_runs_this_project_only_and_cannot_be_broken_out_of() {
        let made = job(Path::new("/Users/a&b/<x>/pingless"), Path::new("/c"), "acme-pilot", Path::new("/c/l")).unwrap();
        assert!(made.contains("<string>/Users/a&amp;b/&lt;x&gt;/pingless</string><string>run</string><string>--service</string>"), "{made}");
        assert!(made.contains("<string>--project</string><string>acme-pilot</string>"), "{made}");
        assert!(made.contains("<key>Label</key><string>pingless.acme-pilot</string>"), "{made}");
    }

    #[test]
    fn a_long_log_is_emptied_and_a_short_one_kept() {
        let dir = tempfile::tempdir().unwrap();
        let log = log_file(dir.path(), "p").unwrap();
        fs::write(&log, "short").unwrap();
        trim_log(dir.path(), "p");
        assert_eq!(fs::read_to_string(&log).unwrap(), "short");
        fs::write(&log, vec![b'x'; MOST_LOG_BYTES as usize + 1]).unwrap();
        trim_log(dir.path(), "p");
        assert_eq!(fs::metadata(&log).unwrap().len(), 0);
    }
}
