//! JSONL event repository.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use axiom_ports::EventStore;
use axiom_types::{AxiomError, Event, Result};

pub struct JsonlEventStore {
    dir: PathBuf,
}

impl JsonlEventStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }
}

impl EventStore for JsonlEventStore {
    fn append_event(&mut self, event: &Event) -> Result<()> {
        let day = event.ts.day_utc();
        let path = self.dir.join(format!("{day}.jsonl"));
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        serde_json::to_writer(&mut f, event).map_err(|e| AxiomError::Other(e.to_string()))?;
        f.write_all(b"\n")?;
        f.sync_data()?;
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        if !self.dir.exists() {
            return Ok(events);
        }
        let mut files: Vec<_> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
            .collect();
        files.sort();
        for path in files {
            let f = File::open(&path)?;
            for line in BufReader::new(f).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                events.push(
                    serde_json::from_str(&line).map_err(|e| AxiomError::Other(e.to_string()))?,
                );
            }
        }
        // AXIOM-SEC-010 (Option A): day-file names are wall-clock derived, so
        // a clock step-back across a day boundary puts later events in an
        // earlier-sorting file. Sort by seq (stable: duplicates keep file
        // order and are still caught by the caller's continuity check)
        // instead of trusting filename order. No event bytes change.
        events.sort_by_key(|e| e.seq);
        Ok(events)
    }

    fn next_seq_hint(&self) -> Result<u64> {
        Ok(self
            .load_all()?
            .into_iter()
            .map(|e| e.seq + 1)
            .max()
            .unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_types::EventCategory;

    fn ev(seq: u64) -> Event {
        Event::new(
            EventCategory::Boot,
            "dev",
            seq,
            serde_json::json!({"seq": seq}),
        )
    }

    fn write_file(dir: &Path, name: &str, events: &[Event]) {
        let mut text = String::new();
        for e in events {
            text.push_str(&serde_json::to_string(e).unwrap());
            text.push('\n');
        }
        std::fs::write(dir.join(name), text).unwrap();
    }

    fn seqs(dir: &Path) -> Vec<u64> {
        JsonlEventStore::open(dir)
            .unwrap()
            .load_all()
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect()
    }

    #[test]
    fn sec010_clock_stepback_files_load_in_seq_order() {
        let dir = tempfile::tempdir().unwrap();
        // Clock stepped back: seq 2,3 landed in an earlier-sorting day file.
        write_file(dir.path(), "2026-01-01.jsonl", &[ev(2), ev(3)]);
        write_file(dir.path(), "2026-01-02.jsonl", &[ev(0), ev(1)]);
        assert_eq!(seqs(dir.path()), vec![0, 1, 2, 3]);
    }

    #[test]
    fn sec010_duplicate_and_gap_still_surface_after_sort() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "2026-01-01.jsonl", &[ev(1), ev(2)]);
        write_file(dir.path(), "2026-01-02.jsonl", &[ev(0), ev(1), ev(4)]);
        // Duplicates and the gap are preserved for the continuity check to
        // reject; sorting must not hide them.
        assert_eq!(seqs(dir.path()), vec![0, 1, 1, 2, 4]);
    }
}
