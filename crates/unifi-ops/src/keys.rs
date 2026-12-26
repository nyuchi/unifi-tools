//! `unifi-ops keys`: the named API keys in the key file. A key is tested against Site Manager
//! before it is saved, and no key is ever printed.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use unifi_client::config::{parse_keys, valid_key_name};
use unifi_client::{Unifi, UnifiCfg};

use crate::common::{Exit, Res};

pub const DEFAULT_FILE: &str = "/etc/unifi-mcp/secrets/unifi-api-key";

/// The file's lines, and its keys as (name, key).
type KeyFile = (Vec<String>, Vec<(String, String)>);

fn read(file: &Path) -> Res<KeyFile> {
    let raw = std::fs::read_to_string(file).map_err(|e| Exit::new(1, format!("{}: {e}", file.display())))?;
    let keys = parse_keys(&raw)?;
    Ok((raw.lines().map(str::to_string).collect(), keys))
}

/// Replace the file in one step, readable by its owner only.
fn write(file: &Path, lines: &[String]) -> Res {
    let mut tmp: PathBuf = file.to_path_buf();
    tmp.as_mut_os_string().push(".new");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(format!("{}\n", lines.join("\n")).as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, file)?;
    Ok(())
}

/// The line of the key called `name`: keys are the lines that are not blank or comments, in order.
fn line_of(lines: &[String], keys: &[(String, String)], name: &str) -> Res<usize> {
    let at = keys
        .iter()
        .position(|(n, _)| n == name)
        .ok_or_else(|| Exit::new(1, format!("there is no key called \"{name}\"")))?;
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .nth(at)
        .map(|(i, _)| i)
        .ok_or_else(|| Exit::new(1, "the key file changed while it was read"))
}

fn free_name(keys: &[(String, String)], name: &str) -> Res {
    if !valid_key_name(name) {
        return Err(Exit::new(1, "a name is 1 to 32 letters, digits, - or _"));
    }
    if keys.iter().any(|(n, _)| n == name) {
        return Err(Exit::new(1, format!("there is already a key called \"{name}\"")));
    }
    Ok(())
}

pub fn list(file: &Path) -> Res<Vec<String>> {
    Ok(read(file)?.1.into_iter().map(|(n, _)| n).collect())
}

/// The names of the consoles `key` can see, asked of Site Manager at `base_url`.
async fn consoles(base_url: &str, key: &str) -> Res<Vec<String>> {
    let cfg = UnifiCfg::load(
        &|k| match k {
            "UNIFI_BASE_URL" => Some(base_url.to_string()),
            "UNIFI_API_KEY" => Some(key.to_string()),
            _ => None,
        },
        true,
    )?;
    Ok(Unifi::new(&cfg, None)?
        .host_list()
        .await?
        .into_iter()
        .map(|(_, name)| name)
        .collect())
}

/// Test `key` and add it as `name`; answers the consoles it sees.
pub async fn add(file: &Path, base_url: &str, name: &str, key: &str) -> Res<Vec<String>> {
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) || key.contains(':') {
        return Err(Exit::new(1, "that does not look like an API key; nothing changed"));
    }
    let (mut lines, keys) = read(file)?;
    free_name(&keys, name)?;
    if let Some((other, _)) = keys.iter().find(|(_, k)| k == key) {
        return Err(Exit::new(1, format!("that key is already saved as \"{other}\"")));
    }
    let seen = consoles(base_url, key).await?;
    lines.push(format!("{name}: {key}"));
    write(file, &lines)?;
    Ok(seen)
}

pub fn remove(file: &Path, name: &str) -> Res {
    let (mut lines, keys) = read(file)?;
    let at = line_of(&lines, &keys, name)?;
    if keys.len() == 1 {
        return Err(Exit::new(1, "that is the only key; add another before removing it"));
    }
    lines.remove(at);
    write(file, &lines)
}

pub fn rename(file: &Path, from: &str, to: &str) -> Res {
    let (mut lines, keys) = read(file)?;
    let at = line_of(&lines, &keys, from)?;
    free_name(&keys, to)?;
    let key = &keys.iter().find(|(n, _)| n == from).expect("found above").1;
    lines[at] = format!("{to}: {key}");
    write(file, &lines)
}

/// One key from stdin. At a terminal, typing is not echoed.
pub fn read_key() -> Res<String> {
    let tty = std::io::stdin().is_terminal();
    let stty = |arg: &str| std::process::Command::new("stty").arg(arg).status();
    if tty {
        eprint!("Paste the API key, then press Enter: ");
        if !stty("-echo")?.success() {
            return Err(Exit::new(1, "cannot hide typing here; pipe the key in instead"));
        }
    }
    let mut line = String::new();
    let got = std::io::stdin().read_line(&mut line);
    if tty {
        stty("echo")?;
        eprintln!();
    }
    got?;
    Ok(line.trim().to_string())
}
