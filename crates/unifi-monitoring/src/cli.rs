//! The `monitoring` command line (`unifi-ops monitoring ...`). Anything that
//! writes is a dry run unless `--apply` is given, and every applied change
//! prints its rollback.

use unifi_client::Unifi;
use unifi_client::env::Env;

use crate::bindings::{self, Outcome, Spec};
use crate::{Config, Monitor, checks, prepare, settings};

pub const USAGE: &str = "unifi-ops monitoring <command> [options]

  check [--strict]                     read-only acceptance checks, JSON array
  prepare                              read-only: what the site still needs
  bind list | verify
  bind add <src> <dst> <ports> [--proto tcp|udp|both] [--label text]
  bind remove <src> <dst> <ports> [--proto ...] [--label text] | --name text
  bind sync                            add every binding listed in the config
  settings show
  settings snmpv3 | ipfix | syslog | tcp-timeout
  settings set <snmp|netflow|rsyslogd|usg> field=value ...

Options: --config <path> (or UNIFI_MONITORING_CONFIG, default unifi-monitoring.config.json),
--apply (without it nothing is written).
Secrets: UNIFI_API_KEY or UNIFI_API_KEY_FILE; UNIFI_SNMP_V3_PASSPHRASE or UNIFI_SNMP_V3_PASSPHRASE_FILE.";

#[derive(Default)]
struct Flags {
    apply: bool,
    strict: bool,
    proto: Option<String>,
    label: Option<String>,
    name: Option<String>,
    pos: Vec<String>,
}

fn parse(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |what: &str| it.next().cloned().ok_or_else(|| format!("{what} needs a value"));
        match a.as_str() {
            "--apply" => f.apply = true,
            "--strict" => f.strict = true,
            "--proto" => f.proto = Some(val("--proto")?),
            "--label" => f.label = Some(val("--label")?),
            "--name" => f.name = Some(val("--name")?),
            _ => f.pos.push(a.clone()),
        }
    }
    Ok(f)
}

fn report_binding(r: &Outcome) {
    let tag = match r.action {
        "create" => "bound",
        "exists" => "already bound",
        "dry-run" => "would bind",
        "remove" => "removed",
        "absent" => "no such binding",
        o => o,
    };
    println!("{tag}: {}", r.summary.as_deref().unwrap_or(&r.name));
    if let Some(rb) = &r.rollback {
        println!("  rollback: {rb}");
    }
}

fn report_setting(r: &settings::SettingResult) {
    if r.action == "unchanged" {
        println!("{}: already as configured", r.key);
        return;
    }
    println!(
        "{}: {}",
        r.key,
        if r.action == "applied" {
            "changed"
        } else {
            "would change"
        }
    );
    for c in &r.changes {
        println!("  {}", settings::describe_change(c));
    }
    for f in &r.missing {
        println!("  note: field {f} not present on this controller's {} setting", r.key);
    }
    for l in &r.rollback {
        println!("  rollback: {l}");
    }
}

const DRY: &str = "DRY RUN: nothing was changed. Re-run with --apply to change it.";

/// Run one command. Returns the process exit code.
pub async fn run(unifi: &Unifi, cfg: &Config, env: &Env, args: &[String]) -> Result<i32, String> {
    let f = parse(args)?;
    let (cmd, sub) = (
        f.pos.first().map(String::as_str).unwrap_or(""),
        f.pos.get(1).map(String::as_str).unwrap_or(""),
    );
    let rest: Vec<String> = f.pos.iter().skip(2).cloned().collect();
    if cmd.is_empty() {
        println!("{USAGE}");
        return Ok(0);
    }
    let m = Monitor::connect(unifi, cfg).await?;
    match cmd {
        "check" => {
            let out = checks::run(&m).await?;
            println!(
                "{}",
                serde_json::Value::Array(out.iter().map(checks::Check::json).collect())
            );
            Ok(i32::from(f.strict && out.iter().any(|c| c.ok == Some(false))))
        }
        "prepare" => {
            for l in prepare::run(&m).await? {
                println!("{l}");
            }
            Ok(0)
        }
        "bind" => match sub {
            "list" => {
                let l = bindings::list(&m).await?;
                println!("{} monitoring binding(s):", l.len());
                for b in l {
                    println!(
                        "  {} -> {}  {}{}",
                        b.from,
                        b.to,
                        b.name,
                        if b.enabled { "" } else { " [disabled]" }
                    );
                }
                Ok(0)
            }
            "verify" => {
                let problems = bindings::verify(&m).await?;
                for p in &problems {
                    println!("PROBLEM: {p}");
                }
                println!(
                    "{}",
                    if problems.is_empty() {
                        "OK: bindings verified".to_string()
                    } else {
                        format!("{} problem(s)", problems.len())
                    }
                );
                Ok(i32::from(!problems.is_empty()))
            }
            "add" | "remove" | "sync" => {
                if sub == "sync" {
                    let s = bindings::sync(&m, f.apply).await?;
                    s.results.iter().for_each(report_binding);
                    for n in s.unlisted {
                        println!("note: managed binding not in config: {n}");
                    }
                } else {
                    let spec = || -> Result<Spec, String> {
                        let (a, b, p) = (rest.first(), rest.get(1), rest.get(2));
                        let (Some(a), Some(b), Some(p)) = (a, b, p) else {
                            return Err(USAGE.into());
                        };
                        Spec::from_parts(a, b, p, f.proto.as_deref(), f.label.as_deref())
                    };
                    let r = if sub == "add" {
                        bindings::add(&m, &spec()?, f.apply).await?
                    } else if let Some(n) = &f.name {
                        bindings::remove(&m, None, Some(n), f.apply).await?
                    } else {
                        bindings::remove(&m, Some(&spec()?), None, f.apply).await?
                    };
                    report_binding(&r);
                }
                if !f.apply {
                    println!("{DRY}");
                }
                Ok(0)
            }
            _ => Err(USAGE.into()),
        },
        "settings" => {
            if sub == "show" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&settings::show(&m).await?).unwrap_or_default()
                );
                return Ok(0);
            }
            let r = if sub == "set" {
                let key = rest.first().ok_or(USAGE)?;
                settings::set_fields(&m, key, &rest[1..], f.apply).await?
            } else if settings::PROFILES.contains(&sub) {
                settings::apply_profile(&m, env, sub, f.apply).await?
            } else {
                return Err(USAGE.into());
            };
            report_setting(&r);
            if !f.apply {
                println!("{DRY}");
            }
            Ok(0)
        }
        _ => Err(USAGE.into()),
    }
}
