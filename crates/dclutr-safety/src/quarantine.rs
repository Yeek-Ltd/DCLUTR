//! Timed Quarantine Vault (`7`/`14`/`30` days), transactional One-Click Restore,
//! TOCTOU/symlink-escape defense, and append-only JSONL audit logging.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{QuarantinePolicy, SafetyError, is_protected_path};

/// Metadata for a single quarantined file or directory (stored in `<vault>/<id>/manifest.tsv`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub rule_id: String,
    pub provenance_reason: String,
    pub allocated_bytes: u64,
    pub created_epoch_s: u64,
    pub expires_epoch_s: u64,
    pub has_reg_backup: bool,
}

/// Manages `%LOCALAPPDATA%\DCLUTR\quarantine\` (or an isolated root for tests / portable mode).
#[derive(Clone, Debug)]
pub struct QuarantineVault {
    root_dir: PathBuf,
    audit_log_path: PathBuf,
    policy: QuarantinePolicy,
}

impl QuarantineVault {
    pub fn new(root_dir: PathBuf, audit_log_path: PathBuf, policy: QuarantinePolicy) -> Self {
        Self {
            root_dir,
            audit_log_path,
            policy,
        }
    }

    /// Resolves the default per-user Quarantine Vault & audit log under `%LOCALAPPDATA%\DCLUTR\`.
    pub fn default_user_vault() -> Self {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("DCLUTR");
        Self::new(
            base.join("quarantine"),
            base.join("logs").join("cleanup-audit.jsonl"),
            QuarantinePolicy::default(),
        )
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn audit_log_path(&self) -> &Path {
        &self.audit_log_path
    }

    /// Total bytes currently held inside the Quarantine Vault.
    pub fn current_used_bytes(&self) -> u64 {
        self.list_entries()
            .into_iter()
            .map(|e| e.allocated_bytes)
            .sum()
    }

    /// Moves `source` into the Quarantine Vault after verifying denylist, symlink/TOCTOU safety,
    /// and vault disk-space cap. Writes a manifest and appends a JSONL audit entry.
    pub fn quarantine_item(
        &self,
        source: &Path,
        rule_id: &str,
        provenance_reason: &str,
        retention_days: Option<u16>,
        drive_free_bytes: u64,
        reg_backup_content: Option<&str>,
    ) -> Result<QuarantineEntry, SafetyError> {
        let raw_str = source.to_string_lossy();
        if is_protected_path(&raw_str) {
            return Err(SafetyError::ProtectedPath(raw_str.into_owned()));
        }

        // TOCTOU / symlink-escape check: never follow symlinks or directory junctions.
        let sym_meta = fs::symlink_metadata(source)
            .map_err(|e| SafetyError::Io(format!("stat {}: {e}", source.display())))?;
        if sym_meta.file_type().is_symlink() {
            return Err(SafetyError::SymlinkEscape(raw_str.into_owned()));
        }

        // Re-check canonicalized path against hardcoded OS denylist.
        if let Ok(canon) = fs::canonicalize(source) {
            let canon_str = canon.to_string_lossy();
            if is_protected_path(&canon_str) {
                return Err(SafetyError::ProtectedPath(canon_str.into_owned()));
            }
        }

        let item_bytes = compute_path_bytes(source);
        let cap = self.policy.effective_cap_bytes(drive_free_bytes);
        let used = self.current_used_bytes();
        if used.saturating_add(item_bytes) > cap {
            return Err(SafetyError::VaultQuotaExceeded {
                requested_bytes: item_bytes,
                remaining_bytes: cap.saturating_sub(used),
            });
        }

        fs::create_dir_all(&self.root_dir)
            .map_err(|e| SafetyError::Io(format!("create vault dir: {e}")))?;

        let now = now_epoch_s();
        let days = retention_days
            .unwrap_or(self.policy.default_retention_days)
            .max(1);
        let expires = now.saturating_add(u64::from(days) * 86_400);
        let id = format!("q-{now}-{}", unique_nonce());
        let entry_dir = self.root_dir.join(&id);
        fs::create_dir_all(&entry_dir)
            .map_err(|e| SafetyError::Io(format!("create entry dir: {e}")))?;

        let payload_path = entry_dir.join("payload");
        if let Err(err) = move_path_safe(source, &payload_path) {
            let _ = fs::remove_dir_all(&entry_dir);
            return Err(err);
        }

        let has_reg_backup = if let Some(reg_text) = reg_backup_content {
            fs::write(entry_dir.join("backup.reg"), reg_text)
                .map_err(|e| SafetyError::Io(format!("write backup.reg: {e}")))?;
            true
        } else {
            false
        };

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source.to_path_buf(),
            rule_id: rule_id.to_string(),
            provenance_reason: provenance_reason.to_string(),
            allocated_bytes: item_bytes,
            created_epoch_s: now,
            expires_epoch_s: expires,
            has_reg_backup,
        };

        write_manifest(&entry_dir.join("manifest.tsv"), &entry)?;
        self.append_audit("quarantine", &entry, "ok")?;
        Ok(entry)
    }

    /// Lists all active entries currently in the Quarantine Vault (newest first).
    pub fn list_entries(&self) -> Vec<QuarantineEntry> {
        let Ok(rd) = fs::read_dir(&self.root_dir) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for item in rd.flatten() {
            let manifest = item.path().join("manifest.tsv");
            if let Ok(entry) = read_manifest(&manifest) {
                entries.push(entry);
            }
        }
        entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.created_epoch_s));
        entries
    }

    /// One-Click Restore: moves a quarantined item back to its exact `original_path`
    /// (refuses to silently clobber an existing file at the destination).
    pub fn restore_entry(&self, id: &str) -> Result<QuarantineEntry, SafetyError> {
        if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
            return Err(SafetyError::NotFound(id.to_string()));
        }
        let entry_dir = self.root_dir.join(id);
        let manifest_path = entry_dir.join("manifest.tsv");
        let entry = read_manifest(&manifest_path)?;
        let payload_path = entry_dir.join("payload");

        if !payload_path.exists() {
            return Err(SafetyError::NotFound(id.to_string()));
        }
        if entry.original_path.exists() {
            return Err(SafetyError::DestinationExists(
                entry.original_path.to_string_lossy().into_owned(),
            ));
        }
        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| SafetyError::Io(format!("create restore parent: {e}")))?;
        }

        move_path_safe(&payload_path, &entry.original_path)?;
        let _ = fs::remove_dir_all(&entry_dir);
        self.append_audit("restore", &entry, "ok")?;
        Ok(entry)
    }

    /// Permanently deletes a single Quarantine Vault entry by `id`, freeing disk space immediately.
    pub fn purge_entry(&self, id: &str) -> Result<u64, SafetyError> {
        if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
            return Err(SafetyError::NotFound(id.to_string()));
        }
        let entry_dir = self.root_dir.join(id);
        let manifest_path = entry_dir.join("manifest.tsv");
        let entry = read_manifest(&manifest_path)?;
        fs::remove_dir_all(&entry_dir)
            .map_err(|e| SafetyError::Io(format!("purge quarantine {id}: {e}")))?;
        let _ = self.append_audit("purge", &entry, "ok");
        Ok(entry.allocated_bytes)
    }

    /// Permanently deletes all entries currently in the Quarantine Vault, returning how many were purged.
    pub fn empty_vault(&self) -> usize {
        let mut removed = 0usize;
        for entry in self.list_entries() {
            let dir = self.root_dir.join(&entry.id);
            if fs::remove_dir_all(&dir).is_ok() {
                let _ = self.append_audit("purge_all", &entry, "ok");
                removed += 1;
            }
        }
        removed
    }

    /// Deletes all Quarantine Vault entries whose `expires_epoch_s <= now_epoch_s`.
    pub fn sweep_expired(&self, now_s: u64) -> usize {
        let mut removed = 0usize;
        for entry in self.list_entries() {
            if entry.expires_epoch_s <= now_s {
                let dir = self.root_dir.join(&entry.id);
                if fs::remove_dir_all(&dir).is_ok() {
                    let _ = self.append_audit("expire_sweep", &entry, "ok");
                    removed += 1;
                }
            }
        }
        removed
    }

    fn append_audit(
        &self,
        action: &str,
        entry: &QuarantineEntry,
        result: &str,
    ) -> Result<(), SafetyError> {
        if let Some(parent) = self.audit_log_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| SafetyError::Io(format!("create audit log dir: {e}")))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_log_path)
            .map_err(|e| SafetyError::Io(format!("open audit log: {e}")))?;

        let line = format!(
            "{{\"ts\":{},\"action\":\"{}\",\"rule_id\":\"{}\",\"provenance_reason\":\"{}\",\"path\":\"{}\",\"allocated_bytes\":{},\"quarantine_id\":\"{}\",\"expires_at\":{},\"has_reg_backup\":{},\"result\":\"{}\"}}\n",
            now_epoch_s(),
            escape_json(action),
            escape_json(&entry.rule_id),
            escape_json(&entry.provenance_reason),
            escape_json(&entry.original_path.to_string_lossy()),
            entry.allocated_bytes,
            escape_json(&entry.id),
            entry.expires_epoch_s,
            entry.has_reg_backup,
            escape_json(result)
        );
        file.write_all(line.as_bytes())
            .map_err(|e| SafetyError::Io(format!("write audit log: {e}")))?;
        Ok(())
    }
}

fn move_path_safe(src: &Path, dst: &Path) -> Result<(), SafetyError> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: copy then remove source.
    let meta = fs::symlink_metadata(src)
        .map_err(|e| SafetyError::Io(format!("stat {}: {e}", src.display())))?;
    if meta.is_dir() {
        copy_dir_recursive(src, dst)?;
        fs::remove_dir_all(src)
            .map_err(|e| SafetyError::Io(format!("remove moved dir {}: {e}", src.display())))?;
    } else {
        fs::copy(src, dst).map_err(|e| {
            SafetyError::Io(format!("copy {} -> {}: {e}", src.display(), dst.display()))
        })?;
        fs::remove_file(src)
            .map_err(|e| SafetyError::Io(format!("remove moved file {}: {e}", src.display())))?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), SafetyError> {
    fs::create_dir_all(dst)
        .map_err(|e| SafetyError::Io(format!("mkdir {}: {e}", dst.display())))?;
    for entry in fs::read_dir(src)
        .map_err(|e| SafetyError::Io(format!("readdir {}: {e}", src.display())))?
        .flatten()
    {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| SafetyError::Io(format!("stat {}: {e}", p.display())))?;
        if meta.file_type().is_symlink() {
            continue; // Never follow nested symlinks
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else {
            fs::copy(&p, &target)
                .map_err(|e| SafetyError::Io(format!("copy {}: {e}", p.display())))?;
        }
    }
    Ok(())
}

fn compute_path_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            sum = sum.saturating_add(compute_path_bytes(&entry.path()));
        }
    }
    sum
}

fn write_manifest(path: &Path, e: &QuarantineEntry) -> Result<(), SafetyError> {
    let text = format!(
        "id\t{}\noriginal_path\t{}\nrule_id\t{}\nprovenance_reason\t{}\nallocated_bytes\t{}\ncreated_epoch_s\t{}\nexpires_epoch_s\t{}\nhas_reg_backup\t{}\n",
        e.id,
        e.original_path.to_string_lossy(),
        e.rule_id,
        e.provenance_reason.replace(['\n', '\r', '\t'], " "),
        e.allocated_bytes,
        e.created_epoch_s,
        e.expires_epoch_s,
        e.has_reg_backup
    );
    fs::write(path, text).map_err(|err| SafetyError::Io(format!("write manifest: {err}")))
}

fn read_manifest(path: &Path) -> Result<QuarantineEntry, SafetyError> {
    let text = fs::read_to_string(path)
        .map_err(|_| SafetyError::NotFound(path.to_string_lossy().into_owned()))?;
    let mut id = String::new();
    let mut original_path = PathBuf::new();
    let mut rule_id = String::new();
    let mut provenance_reason = String::new();
    let mut allocated_bytes = 0u64;
    let mut created_epoch_s = 0u64;
    let mut expires_epoch_s = 0u64;
    let mut has_reg_backup = false;

    for line in text.lines() {
        if let Some((k, v)) = line.split_once('\t') {
            match k {
                "id" => id = v.to_string(),
                "original_path" => original_path = PathBuf::from(v),
                "rule_id" => rule_id = v.to_string(),
                "provenance_reason" => provenance_reason = v.to_string(),
                "allocated_bytes" => allocated_bytes = v.parse().unwrap_or(0),
                "created_epoch_s" => created_epoch_s = v.parse().unwrap_or(0),
                "expires_epoch_s" => expires_epoch_s = v.parse().unwrap_or(0),
                "has_reg_backup" => has_reg_backup = v == "true",
                _ => {}
            }
        }
    }
    if id.is_empty() {
        return Err(SafetyError::NotFound(path.to_string_lossy().into_owned()));
    }
    Ok(QuarantineEntry {
        id,
        original_path,
        rule_id,
        provenance_reason,
        allocated_bytes,
        created_epoch_s,
        expires_epoch_s,
        has_reg_backup,
    })
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unique_nonce() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    (u64::from(std::process::id()) << 16) ^ c
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
