//! Local Unix mail delivery and append-only diagnostic log writer.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

pub fn append_log(log_path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    file.write_all(text.as_bytes())
}

pub fn send_local_mail(mail_bin: &Path, to: &str, subject: &str, body: &str) -> Result<(), String> {
    let mut child = Command::new(mail_bin)
        .args(["-s", subject, to])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn {} failed: {err}", mail_bin.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .map_err(|err| format!("write mail body failed: {err}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("wait for {} failed: {err}", mail_bin.display()))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        Err(format!("mail exited with {}: {detail}", output.status))
    }
}
