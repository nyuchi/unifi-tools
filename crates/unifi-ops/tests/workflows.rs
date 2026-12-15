//! The workflow policy script, run on the real workflows and on fixtures of
//! every YAML form that must be caught (and the ones that must pass).

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(dir: &Path) -> (bool, String) {
    let out = Command::new("sh")
        .arg(root().join(".github/check-workflows.sh"))
        .arg(dir)
        .output()
        .expect("sh runs");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn fixture(name: &str, yaml: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("w.yml"), yaml).unwrap();
    d
}

const PIN: &str = "actions/checkout@3d3c42e5d6d3a8c7f1a2b3c4d5e6f708192a3b4c";

#[test]
fn the_real_workflows_pass() {
    let (ok, out) = run(&root().join(".github/workflows"));
    assert!(ok, "{out}");
}

#[test]
fn every_form_of_pull_request_target_is_caught() {
    let forms = [
        ("block-key", "on:\n  pull_request_target:\n    branches: [main]\n"),
        ("flow-list", "on: [push, pull_request_target]\n"),
        ("flow-map", "on: {pull_request_target: {types: [opened]}}\n"),
        ("scalar", "on: pull_request_target\n"),
        ("quoted", "on:\n  \"pull_request_target\":\n"),
        ("list-item", "on:\n  - push\n  - pull_request_target\n"),
        ("inline-comment-after-code", "on: [pull_request_target] # nope\n"),
        ("upper-indent", "on:\n\t  pull_request_target : {}\n"),
    ];
    for (name, yaml) in forms {
        let (ok, out) = run(&fixture(name, yaml));
        assert!(
            !ok && out.contains("pull_request_target"),
            "{name} slipped through: {out}"
        );
    }
}

#[test]
fn comments_and_lookalikes_do_not_trip_it() {
    let ok_forms = [
        ("comment", "# no pull_request_target here\non: push\n"),
        (
            "indented-comment",
            "on: push\njobs:\n  # pull_request_target is banned\n  a:\n    runs-on: x\n",
        ),
        ("lookalike", "on: push\nenv:\n  X: pull_request_targets_are_not_used\n"),
    ];
    for (name, yaml) in ok_forms {
        let (ok, out) = run(&fixture(name, yaml));
        assert!(ok, "{name}: {out}");
    }
}

#[test]
fn unpinned_actions_are_caught() {
    for (name, uses) in [
        ("tag", "actions/checkout@v4"),
        ("branch", "actions/checkout@main"),
        ("short-sha", "actions/checkout@3d3c42e"),
        ("none", "actions/checkout"),
    ] {
        let yaml = format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {uses}\n");
        let (ok, out) = run(&fixture(name, &yaml));
        assert!(!ok && out.contains("unpinned"), "{name}: {out}");
    }
    let yaml = format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {PIN} # v4\n");
    assert!(run(&fixture("pinned", &yaml)).0);
}
