//! The shipped skills: valid layout and frontmatter, every tool they name exists,
//! the safe workflow is stated, and each evaluation answer is findable in its skill.

use std::path::{Path, PathBuf};

use unifi_mcp::execute::OPS;
use unifi_mcp::tools::TOOLS;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn skills() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(root().join("plugin/skills")).unwrap().flatten() {
        let dir = e.file_name().to_string_lossy().to_string();
        let text =
            std::fs::read_to_string(e.path().join("SKILL.md")).unwrap_or_else(|_| panic!("{dir}/SKILL.md is missing"));
        v.push((dir, text));
    }
    v.sort();
    v
}

fn frontmatter(text: &str) -> (String, String) {
    let body = text.strip_prefix("---\n").expect("frontmatter starts the file");
    let (fm, _) = body.split_once("\n---\n").expect("frontmatter closes");
    let get = |k: &str| {
        fm.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}: ")))
            .unwrap_or("")
            .to_string()
    };
    (get("name"), get("description"))
}

#[test]
fn every_skill_has_valid_frontmatter_and_real_tool_names() {
    let all = skills();
    assert_eq!(all.len(), 6);
    let known: Vec<&str> = TOOLS.iter().map(|t| t.0).collect();
    for (dir, text) in &all {
        let (name, desc) = frontmatter(text);
        assert_eq!(&name, dir, "name matches the folder");
        assert!(name.len() <= 64 && name.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        assert!(desc.len() > 40 && desc.len() <= 1024, "{dir}: description length");
        for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if w.starts_with("unifi_") {
                assert!(known.contains(&w), "{dir} names a tool that does not exist: {w}");
            }
        }
        // A name in `code` with an underscore is an operation, an argument or a tool.
        let arguments = [
            "host_id",
            "site_id",
            "dry_run",
            "bindings_only",
            "has_more",
            "client_ip",
            "to_zone",
        ];
        for w in text.split('`').skip(1).step_by(2) {
            let name = w.split(':').next().unwrap_or("");
            if name.contains('_') && name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                assert!(
                    known.contains(&name) || arguments.contains(&name) || OPS.iter().any(|o| o.name == name),
                    "{dir} names an operation that does not exist: {name}"
                );
            }
        }
        assert!(
            text.contains("Never") || text.contains("never"),
            "{dir} states what not to do"
        );
    }
}

#[test]
fn the_write_skills_teach_dry_run_then_confirm() {
    let all = skills();
    for dir in ["unifi-firewall-bindings", "unifi-safe-writes"] {
        let t = &all.iter().find(|s| s.0 == dir).unwrap().1;
        assert!(t.contains("dry_run: true") && t.contains("confirm: true"), "{dir}");
    }
    let read_only = [
        "unifi-network-overview",
        "unifi-troubleshoot-client",
        "unifi-security-review",
    ];
    for dir in read_only {
        let t = &all.iter().find(|s| s.0 == dir).unwrap().1;
        assert!(
            !t.contains("`unifi_change`") || t.contains("Never call `unifi_change`"),
            "{dir} must not change anything"
        );
        for o in OPS.iter().filter(|o| o.change) {
            assert!(!t.contains(&format!("`{}`", o.name)), "{dir} must not use {}", o.name);
        }
    }
}

#[test]
fn each_evaluation_answer_is_in_its_skill() {
    let xml = std::fs::read_to_string(root().join("eval/skills-eval.xml")).unwrap();
    let all = skills();
    let mut n = 0;
    for part in xml.split("<qa_pair skill=\"").skip(1) {
        let skill = part.split('"').next().unwrap();
        let answer = part
            .split("<answer>")
            .nth(1)
            .unwrap()
            .split("</answer>")
            .next()
            .unwrap();
        let text = &all
            .iter()
            .find(|s| s.0 == skill)
            .unwrap_or_else(|| panic!("no skill {skill}"))
            .1;
        assert!(
            text.to_lowercase().contains(&answer.to_lowercase()),
            "{skill}: answer {answer:?} not in the skill"
        );
        n += 1;
    }
    assert_eq!(n, 6);
}
