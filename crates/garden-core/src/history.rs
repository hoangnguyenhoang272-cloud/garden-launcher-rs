//! Transactional installation history & SHA-256 verified rollback journal.
//! Mirrors `ModGarden/History.m` using JSON journal files (`journal.json`) and `done` markers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{GardenError, Result};
use crate::json::{parse_json_bytes, JsonValue};
use crate::localization::tr;
use crate::sha256::{sha256_file_hex, sha256_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub rel_path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub backup_file: String,
}

#[derive(Debug, Clone)]
pub struct HistoryTransaction {
    pub id: String,
    pub dir: PathBuf,
    pub rows: Vec<JournalRow>,
}

pub struct HistoryManager {
    history_root: PathBuf,
    game_root: PathBuf,
}

impl HistoryManager {
    pub fn new(support_dir: &Path, game_root: &Path) -> Self {
        let key = sha256_hex(game_root.to_string_lossy().as_bytes());
        let history_root = support_dir.join("GardenHistory").join(key);
        Self {
            history_root,
            game_root: game_root.to_path_buf(),
        }
    }

    pub fn history_dir(&self) -> &Path {
        &self.history_root
    }

    /// Starts a new transaction folder under `GardenHistory/<root_hash>/<timestamp>`.
    pub fn begin(&self) -> Result<HistoryTransaction> {
        fs::create_dir_all(&self.history_root)?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!("{ts:024}");
        let dir = self.history_root.join(&id);
        fs::create_dir_all(&dir)?;
        let tx = HistoryTransaction {
            id,
            dir,
            rows: Vec::new(),
        };
        write_journal(&tx)?;
        Ok(tx)
    }

    /// Backs up an existing target file (if present), writes `new_bytes`, and records the row.
    pub fn record_write(
        &self,
        tx: &mut HistoryTransaction,
        rel_path: &str,
        new_bytes: &[u8],
    ) -> Result<()> {
        let target = self.game_root.join(rel_path);
        let (before_hash, backup_file) = if target.is_file() {
            let old_data = fs::read(&target)?;
            let h = sha256_hex(&old_data);
            let bk_name = format!("bk_{}.bin", tx.rows.len());
            fs::write(tx.dir.join(&bk_name), &old_data)?;
            (h, bk_name)
        } else {
            (String::new(), String::new())
        };

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, new_bytes)?;
        let after_hash = sha256_hex(new_bytes);

        tx.rows.push(JournalRow {
            rel_path: rel_path.to_string(),
            before_hash,
            after_hash,
            backup_file,
        });
        write_journal(tx)?;
        Ok(())
    }

    /// Marks the transaction completed and prunes older completed transactions.
    pub fn commit(&self, tx: &HistoryTransaction, keep_max: usize) -> Result<()> {
        write_journal(tx)?;
        fs::write(tx.dir.join("done"), b"ok")?;
        self.prune_completed(keep_max)?;
        Ok(())
    }

    pub fn prune_completed(&self, keep_max: usize) -> Result<()> {
        if !self.history_root.is_dir() {
            return Ok(());
        }
        let mut done_dirs: Vec<PathBuf> = fs::read_dir(&self.history_root)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir() && p.join("done").is_file())
            .collect();
        done_dirs.sort();
        while done_dirs.len() > keep_max {
            let oldest = done_dirs.remove(0);
            let _ = fs::remove_dir_all(oldest);
        }
        Ok(())
    }

    pub fn latest_transaction_dir(&self) -> Option<PathBuf> {
        if !self.history_root.is_dir() {
            return None;
        }
        let mut dirs: Vec<PathBuf> = fs::read_dir(&self.history_root)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir() && p.join("journal.json").is_file())
            .collect();
        dirs.sort();
        dirs.pop()
    }

    /// Undoes the latest transaction with SHA-256 tamper checking (unless `force_best_effort` is true).
    pub fn undo_latest(&self, force_best_effort: bool) -> Result<usize> {
        let h_dir = self.latest_transaction_dir().ok_or_else(|| {
            GardenError::History(
                tr("No install history to undo.", "Không có lịch sử cài đặt để hoàn tác.")
                    .to_string(),
            )
        })?;
        self.restore_transaction(&h_dir, force_best_effort)
    }

    pub fn restore_transaction(&self, h_dir: &Path, force_best_effort: bool) -> Result<usize> {
        let rows = read_journal(h_dir)?;
        let was_completed = h_dir.join("done").is_file();
        let lenient = force_best_effort || !was_completed;

        if !lenient {
            for row in &rows {
                let target = self.game_root.join(&row.rel_path);
                let cur_hash = if target.is_file() {
                    sha256_file_hex(&target).unwrap_or_default()
                } else {
                    String::new()
                };
                let already_deleted_new = row.before_hash.is_empty() && cur_hash.is_empty();
                if !already_deleted_new
                    && cur_hash != row.before_hash
                    && cur_hash != row.after_hash
                {
                    return Err(GardenError::History(format!(
                        "{}{}",
                        tr(
                            "File was modified after install. Undo aborted: ",
                            "Tệp đã được sửa sau khi cài. Đã dừng hoàn tác: "
                        ),
                        row.rel_path
                    )));
                }
                if !row.before_hash.is_empty() {
                    let bk = h_dir.join(&row.backup_file);
                    let bk_hash = sha256_file_hex(&bk).unwrap_or_default();
                    if bk_hash != row.before_hash {
                        return Err(GardenError::History(
                            tr("Backup archive is corrupted.", "Bản sao lưu bị hỏng.").to_string(),
                        ));
                    }
                }
            }
        }

        let _ = fs::remove_file(h_dir.join("done"));
        let mut restored = 0usize;
        for row in rows.iter().rev() {
            let target = self.game_root.join(&row.rel_path);
            if !row.before_hash.is_empty() {
                let bk = h_dir.join(&row.backup_file);
                if let Ok(bk_data) = fs::read(&bk) {
                    if !lenient || sha256_hex(&bk_data) == row.before_hash {
                        if let Some(parent) = target.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        fs::write(&target, bk_data)?;
                        restored += 1;
                    }
                }
            } else if target.is_file() {
                let cur_hash = sha256_file_hex(&target).unwrap_or_default();
                if !lenient || cur_hash == row.after_hash {
                    let _ = fs::remove_file(&target);
                    restored += 1;
                }
            }
        }

        let _ = fs::remove_dir_all(h_dir);
        Ok(restored)
    }
}

fn write_journal(tx: &HistoryTransaction) -> Result<()> {
    let rows_json: Vec<JsonValue> = tx
        .rows
        .iter()
        .map(|r| {
            let mut m = BTreeMap::new();
            m.insert("path".into(), JsonValue::String(r.rel_path.clone()));
            m.insert("before".into(), JsonValue::String(r.before_hash.clone()));
            m.insert("after".into(), JsonValue::String(r.after_hash.clone()));
            m.insert("backup".into(), JsonValue::String(r.backup_file.clone()));
            JsonValue::Object(m)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("id".into(), JsonValue::String(tx.id.clone()));
    root.insert("rows".into(), JsonValue::Array(rows_json));
    fs::write(
        tx.dir.join("journal.json"),
        JsonValue::Object(root).to_json_pretty(),
    )?;
    Ok(())
}

fn read_journal(h_dir: &Path) -> Result<Vec<JournalRow>> {
    let raw = fs::read(h_dir.join("journal.json")).map_err(|_| {
        GardenError::History(
            tr(
                "Backup could not be read.",
                "Bản sao lưu không đọc được.",
            )
            .to_string(),
        )
    })?;
    let val = parse_json_bytes(&raw)?;
    let arr = val
        .get_ci("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| GardenError::History("Corrupt journal rows".into()))?;
    let mut rows = Vec::with_capacity(arr.len());
    for item in arr {
        let rel_path = item
            .get_ci("path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if rel_path.is_empty() {
            continue;
        }
        rows.push(JournalRow {
            rel_path,
            before_hash: item
                .get_ci("before")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            after_hash: item
                .get_ci("after")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            backup_file: item
                .get_ci("backup")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(rows)
}
