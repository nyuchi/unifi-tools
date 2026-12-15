//! The on-disk history: one file per UTC day, `history-YYYY-MM-DD.jsonl`, one
//! [`Tick`] per line, appended (a crash loses at most the line being written).
//! Days older than today can be compacted to `history-YYYY-MM-DD.jsonl.gz`
//! (pure-Rust deflate; about a tenth of the size) and pruned after a retention
//! period. The reader takes both forms, so the files the Node poller wrote
//! need no migration: they are read as they are and compacted on request.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::bucket::parse_ms;
use crate::tick::Tick;

pub struct Store {
    dir: PathBuf,
}

/// `YYYY-MM-DD` (UTC) of an epoch-millisecond time.
pub fn day_of(ms: i64) -> String {
    let d = OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    d.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

pub fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

fn valid_day(s: &str) -> bool {
    s.len() == 10
        && s.chars()
            .enumerate()
            .all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() })
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Store {
        Store { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn plain(&self, day: &str) -> PathBuf {
        self.dir.join(format!("history-{day}.jsonl"))
    }

    fn gz(&self, day: &str) -> PathBuf {
        self.dir.join(format!("history-{day}.jsonl.gz"))
    }

    /// Append one tick to the file of its own UTC day.
    pub fn append(&self, tick: &Tick) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let day = tick
            .t
            .get(..10)
            .filter(|d| valid_day(d))
            .map(str::to_string)
            .unwrap_or_else(|| day_of(now_ms()));
        let mut f = OpenOptions::new().create(true).append(true).open(self.plain(&day))?;
        let mut line = serde_json::to_string(tick).map_err(std::io::Error::other)?;
        line.push('\n');
        f.write_all(line.as_bytes())
    }

    fn parse_lines(r: impl BufRead, out: &mut Vec<Tick>) {
        for line in r.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            // A malformed line (a torn write) is skipped, never fatal.
            if let Ok(t) = serde_json::from_str::<Tick>(&line) {
                out.push(t);
            }
        }
    }

    /// Every tick of one day, oldest first, from the plain and/or gzip file.
    pub fn read_day(&self, day: &str) -> Vec<Tick> {
        let mut out = Vec::new();
        if let Ok(f) = File::open(self.gz(day)) {
            Self::parse_lines(BufReader::new(GzDecoder::new(f)), &mut out);
        }
        if let Ok(f) = File::open(self.plain(day)) {
            Self::parse_lines(BufReader::new(f), &mut out);
        }
        out
    }

    /// The latest `ticks` samples across yesterday and today, oldest first.
    pub fn read_history(&self, ticks: usize, now: i64) -> Vec<Tick> {
        let mut all: Vec<Tick> = [now - 86_400_000, now]
            .iter()
            .flat_map(|m| self.read_day(&day_of(*m)))
            .collect();
        let n = all.len();
        if n > ticks {
            all.drain(..n - ticks);
        }
        all
    }

    /// Every tick of the last `hours` hours, oldest first.
    pub fn read_range(&self, hours: u32, now: i64) -> Vec<Tick> {
        let since = now - i64::from(hours) * 3_600_000;
        let days = i64::from(hours.div_ceil(24)) + 1;
        let mut out = Vec::new();
        for i in (0..days).rev() {
            out.extend(self.read_day(&day_of(now - i * 86_400_000)));
        }
        out.retain(|t| parse_ms(&t.t).is_some_and(|m| m >= since));
        out
    }

    /// The days that have a file, sorted, as (day, is_compressed).
    pub fn days(&self) -> Vec<(String, bool)> {
        let mut v: Vec<(String, bool)> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().into_string().ok()?;
                let rest = n.strip_prefix("history-")?;
                let (day, gz) = if let Some(d) = rest.strip_suffix(".jsonl.gz") {
                    (d, true)
                } else {
                    (rest.strip_suffix(".jsonl")?, false)
                };
                valid_day(day).then(|| (day.to_string(), gz))
            })
            .collect();
        v.sort();
        v
    }

    /// Compress every plain day file older than today's. Returns how many.
    /// The plain file is removed only after the gzip file is complete.
    pub fn compact(&self, now: i64) -> std::io::Result<usize> {
        let today = day_of(now);
        let mut n = 0;
        for (day, gz) in self.days() {
            if gz || day >= today {
                continue;
            }
            let src = self.plain(&day);
            let tmp = self.dir.join(format!("history-{day}.jsonl.gz.tmp"));
            let mut enc = GzEncoder::new(File::create(&tmp)?, Compression::default());
            enc.write_all(&fs::read(&src)?)?;
            enc.finish()?.sync_all()?;
            // An existing .gz for the day is merged by the reader; keep both lines by appending.
            if self.gz(&day).exists() {
                fs::remove_file(&tmp)?;
                continue;
            }
            fs::rename(&tmp, self.gz(&day))?;
            fs::remove_file(&src)?;
            n += 1;
        }
        Ok(n)
    }

    /// Delete day files older than `retain_days`. Returns how many files.
    pub fn prune(&self, retain_days: u32, now: i64) -> std::io::Result<usize> {
        let cutoff = day_of(now - i64::from(retain_days) * 86_400_000);
        let mut n = 0;
        for (day, gz) in self.days() {
            if day < cutoff {
                fs::remove_file(if gz { self.gz(&day) } else { self.plain(&day) })?;
                n += 1;
            }
        }
        Ok(n)
    }
}
