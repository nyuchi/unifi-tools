//! Static bearer tokens stored as SHA-256 hashes, with a tier per token.

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Read,
    Write,
    Admin,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s.to_ascii_lowercase().as_str() {
            "read" => Some(Level::Read),
            "write" => Some(Level::Write),
            "admin" => Some(Level::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub level: Level,
    pub label: String,
}

#[derive(Debug, Default)]
pub struct TokenStore {
    entries: Vec<([u8; 32], Entry)>,
}

/// The SHA-256 of a token, lower-case hex: what goes in the token file.
/// Shortest presentable token: 43 characters is 32 bytes in base64url (hex tokens are 64).
pub const MIN_TOKEN_LEN: usize = 43;

pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A new random 256-bit token (hex). Show it once; keep only its hash.
pub fn generate() -> String {
    let b: [u8; 32] = rand::random();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Constant-time equality of two 32-byte digests.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl TokenStore {
    /// `<sha256 hex> <read|write|admin> [label]` per line; `#` starts a comment.
    pub fn parse(text: &str) -> Result<TokenStore, String> {
        let mut entries = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut p = line.split_whitespace();
            let hash = p
                .next()
                .and_then(unhex)
                .ok_or_else(|| format!("line {}: expected a 64-character SHA-256 hex hash", n + 1))?;
            let level = p
                .next()
                .and_then(Level::parse)
                .ok_or_else(|| format!("line {}: the tier must be read, write or admin", n + 1))?;
            let label = p.collect::<Vec<_>>().join(" ");
            entries.push((
                hash,
                Entry {
                    level,
                    label: if label.is_empty() {
                        format!("token-{}", n + 1)
                    } else {
                        label
                    },
                },
            ));
        }
        Ok(TokenStore { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry whose hash matches the presented token. Every entry is
    /// compared, in constant time per entry, so timing does not reveal which
    /// one (or how many bytes) matched.
    pub fn authenticate(&self, presented: &str) -> Option<Entry> {
        // A token under 32 bytes of entropy is never accepted. The store keeps only hashes,
        // so this is enforced when a token is presented: `generate()` makes 64 hex characters
        // (256 bits), and anything shorter than 43 characters cannot hold 32 random bytes.
        if presented.len() < MIN_TOKEN_LEN {
            return None;
        }
        let h: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        let mut found = None;
        for (stored, e) in &self.entries {
            if ct_eq(stored, &h) {
                found = Some(e.clone());
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_under_32_bytes_is_never_accepted_even_if_its_hash_is_stored() {
        let short = "hunter2-but-short";
        let store = TokenStore::parse(&format!("{} read t\n", hash_token(short))).unwrap();
        assert!(store.authenticate(short).is_none());
        let ok = generate();
        let store = TokenStore::parse(&format!("{} read t\n", hash_token(&ok))).unwrap();
        assert!(store.authenticate(&ok).is_some());
    }

    #[test]
    fn a_token_matches_only_its_own_hash_and_tier() {
        let (a, b) = (generate(), generate());
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        let file = format!(
            "# tokens\n{} read laptop\n{} admin ops console  # comment\n",
            hash_token(&a),
            hash_token(&b)
        );
        let s = TokenStore::parse(&file).unwrap();
        assert_eq!(
            s.authenticate(&a),
            Some(Entry {
                level: Level::Read,
                label: "laptop".into()
            })
        );
        assert_eq!(s.authenticate(&b).unwrap().level, Level::Admin);
        assert_eq!(s.authenticate(&b).unwrap().label, "ops console");
        assert!(s.authenticate("").is_none());
        assert!(s.authenticate(&format!("{a}x")).is_none());
        assert!(
            s.authenticate(&hash_token(&a)).is_none(),
            "the hash itself is not a credential"
        );
    }

    #[test]
    fn bad_files_are_refused_with_a_line_number() {
        assert!(TokenStore::parse("short read").unwrap_err().contains("line 1"));
        let h = hash_token("x");
        assert!(TokenStore::parse(&format!("{h} root")).unwrap_err().contains("tier"));
        assert!(TokenStore::parse("\n# only comments\n").unwrap().is_empty());
    }

    #[test]
    fn known_vector() {
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
