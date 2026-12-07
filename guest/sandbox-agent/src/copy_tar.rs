//! Safe tar-based `CopyInStart` and `CopyOutStart` handlers.
//!
//! Enforces strict path traversal & entry-type invariants:
//! - Rejects `..`, non-UTF-8/NUL/backslash tar paths, absolute tar entries, symlinks,
//!   hardlinks, FIFOs, sockets, device nodes, and Windows reparse points.
//! - Walks destination and source path components individually through [`SafeDir`], which on
//!   Linux holds each directory open so a component swapped for a symlink mid-copy is never
//!   followed (`O_NOFOLLOW` on every final component).
//! - Enforces `max_bytes` on both wire tar stream length and extracted/emitted content.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::UNIX_EPOCH;

use sandbox_protocol::{Message, StreamChannel, StreamId};

use crate::OutboundQueue;

const COPY_CHUNK_BYTES: usize = 64 * 1024;
const TAR_BLOCK_BYTES: u64 = 512;
const TAR_TRAILER_BYTES: u64 = 1024;
const MAX_COPY_IO_BUF: usize = 64 * 1024;
const MAX_GUEST_COPY_DEPTH: usize = 128;
const MAX_GUEST_COPY_ENTRIES: usize = 65_536;

static NEXT_GUEST_STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) enum CopyInItem {
    Chunk { data: Vec<u8>, eof: bool },
    Abort,
}

pub(crate) struct ActiveCopyIn {
    tx: Mutex<Option<mpsc::Sender<CopyInItem>>>,
}

impl ActiveCopyIn {
    pub(crate) fn new() -> (Arc<Self>, mpsc::Receiver<CopyInItem>) {
        let (tx, rx) = mpsc::channel();
        (
            Arc::new(Self {
                tx: Mutex::new(Some(tx)),
            }),
            rx,
        )
    }

    pub(crate) fn push_chunk(&self, data: Vec<u8>, eof: bool) {
        let mut guard = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = guard.as_ref() else {
            return;
        };
        if tx.send(CopyInItem::Chunk { data, eof }).is_err() || eof {
            *guard = None;
        }
    }

    pub(crate) fn abort(&self) {
        let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tx) = tx {
            let _ = tx.send(CopyInItem::Abort);
        }
    }
}

pub(crate) fn run_copy_in(
    stream_id: StreamId,
    dst_guest: String,
    max_bytes: u64,
    rx: mpsc::Receiver<CopyInItem>,
    outbound: Arc<OutboundQueue>,
    active_copy_ins: Arc<Mutex<HashMap<StreamId, Arc<ActiveCopyIn>>>>,
) {
    let result = execute_copy_in(stream_id, &dst_guest, max_bytes, rx, &outbound);
    active_copy_ins
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&stream_id);
    let was_aborted = outbound.is_stream_aborted(stream_id);
    outbound.clear_stream(stream_id);
    if was_aborted {
        return;
    }

    let reply = match result {
        Ok(bytes_transferred) => Message::CopyDone { bytes_transferred },
        Err(message) => Message::CopyError { message },
    };
    if let Err(err) = outbound.push_message(stream_id, &reply) {
        eprintln!("[sandbox-agent] copy_in stream {stream_id} failed to enqueue reply: {err}");
    }
}

pub(crate) fn run_copy_out(
    stream_id: StreamId,
    src_guest: String,
    max_bytes: u64,
    outbound: Arc<OutboundQueue>,
    active_copy_outs: Arc<Mutex<HashSet<StreamId>>>,
) {
    let result = execute_copy_out(stream_id, &src_guest, max_bytes, &outbound);
    active_copy_outs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&stream_id);
    let was_aborted = outbound.is_stream_aborted(stream_id);
    outbound.clear_stream(stream_id);
    if was_aborted {
        return;
    }

    let reply = match result {
        Ok(bytes_transferred) => Message::CopyDone { bytes_transferred },
        Err(message) => Message::CopyError { message },
    };
    if let Err(err) = outbound.push_message(stream_id, &reply) {
        eprintln!("[sandbox-agent] copy_out stream {stream_id} failed to enqueue reply: {err}");
    }
}

fn execute_copy_in(
    stream_id: StreamId,
    dst_guest: &str,
    max_bytes: u64,
    rx: mpsc::Receiver<CopyInItem>,
    outbound: &Arc<OutboundQueue>,
) -> Result<u64, String> {
    execute_copy_in_with_limits(
        stream_id,
        dst_guest,
        max_bytes,
        MAX_GUEST_COPY_ENTRIES,
        MAX_GUEST_COPY_DEPTH,
        rx,
        outbound,
    )
}

fn execute_copy_in_with_limits(
    stream_id: StreamId,
    dst_guest: &str,
    max_bytes: u64,
    max_entries: usize,
    max_depth: usize,
    rx: mpsc::Receiver<CopyInItem>,
    outbound: &Arc<OutboundQueue>,
) -> Result<u64, String> {
    let dst_root_path = validate_absolute_guest_path(dst_guest)?;
    let dst_root = SafeDir::open_absolute(&dst_root_path, true)?;

    let mut reader = CopyInReader::new(stream_id, max_bytes, rx, outbound);
    let mut extracted_bytes: u64 = 0;

    {
        let mut archive = tar::Archive::new(&mut reader);
        let entries = archive
            .entries()
            .map_err(|err| format!("invalid tar stream header: {err}"))?;
        let mut copy_buf = vec![0u8; MAX_COPY_IO_BUF];

        for (entry_count, entry_res) in entries.enumerate() {
            if outbound.is_stream_aborted(stream_id) {
                return Err("copy_in stream closed by host".to_owned());
            }
            if entry_count >= max_entries {
                return Err(format!(
                    "copy_in tar entry count exceeds maximum ({max_entries})"
                ));
            }
            let mut entry = entry_res.map_err(|err| format!("invalid tar entry: {err}"))?;
            let entry_type = entry.header().entry_type();
            let raw_path_bytes = entry.path_bytes();
            let entry_path = entry
                .path()
                .map_err(|err| format!("invalid tar entry path: {err}"))?;
            if !matches!(entry_type, tar::EntryType::Directory) && raw_path_bytes.ends_with(b"/") {
                return Err(format!(
                    "tar non-directory entry '{}' must not end with '/'",
                    entry_path.display()
                ));
            }
            let rel_path = validate_tar_entry_path(&raw_path_bytes, &entry_path, max_depth)?;

            match entry_type {
                tar::EntryType::Directory => {
                    if let Some(rel) = rel_path {
                        dst_root.descend(&rel, true)?;
                    }
                }
                tar::EntryType::Regular => {
                    let rel = rel_path.ok_or_else(|| {
                        "tar regular file entry cannot target destination root '.'".to_owned()
                    })?;
                    let header_size = entry
                        .header()
                        .size()
                        .map_err(|err| format!("invalid tar entry size: {err}"))?;
                    let entry_size = entry.size().max(header_size);
                    let next_extracted = extracted_bytes
                        .checked_add(entry_size)
                        .ok_or_else(|| "copy_in extracted byte count overflow".to_owned())?;
                    if next_extracted > max_bytes {
                        return Err(format!(
                            "copy_in extracted payload exceeds max_bytes ({next_extracted} > {max_bytes})"
                        ));
                    }

                    let file_name = rel
                        .file_name()
                        .ok_or_else(|| format!("tar entry '{}' has no filename", rel.display()))?;
                    let file_path = dst_root_path.join(&rel);
                    let parent_dir = dst_root.descend(rel.parent().unwrap_or(Path::new("")), true)?;
                    let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
                    validate_extract_destination_no_symlink(&parent_dir.join(file_name), &file_path)?;
                    let mut staged = StagedGuestExtractFile::create(parent_dir)?;

                    let mut copied: u64 = 0;
                    loop {
                        let n = entry
                            .read(&mut copy_buf)
                            .map_err(|err| format!("failed reading tar entry payload: {err}"))?;
                        if n == 0 {
                            break;
                        }
                        copied = copied
                            .checked_add(n as u64)
                            .ok_or_else(|| "copy_in byte count overflow".to_owned())?;
                        let running = extracted_bytes
                            .checked_add(copied)
                            .ok_or_else(|| "copy_in extracted byte count overflow".to_owned())?;
                        if running > max_bytes {
                            return Err(format!(
                                "copy_in extracted payload exceeds max_bytes ({running} > {max_bytes})"
                            ));
                        }
                        staged
                            .write_all(&copy_buf[..n])
                            .map_err(|err| format!("failed writing '{}': {err}", file_path.display()))?;
                    }
                    if copied != entry_size {
                        return Err(format!(
                            "truncated tar entry '{}': expected {entry_size} bytes, got {copied}",
                            rel.display()
                        ));
                    }
                    extracted_bytes = extracted_bytes
                        .checked_add(copied)
                        .ok_or_else(|| "copy_in extracted byte count overflow".to_owned())?;
                    staged.commit(file_name, mode)?;
                }
                tar::EntryType::Symlink => {
                    return Err(format!(
                        "tar entry '{}' uses forbidden symlink type",
                        entry_path.display()
                    ));
                }
                tar::EntryType::Link => {
                    return Err(format!(
                        "tar entry '{}' uses forbidden hardlink type",
                        entry_path.display()
                    ));
                }
                tar::EntryType::Fifo | tar::EntryType::Char | tar::EntryType::Block => {
                    return Err(format!(
                        "tar entry '{}' uses forbidden special device/FIFO type {:?}",
                        entry_path.display(),
                        entry_type
                    ));
                }
                other => {
                    return Err(format!(
                        "tar entry '{}' uses unsupported/forbidden entry type {:?}",
                        entry_path.display(),
                        other
                    ));
                }
            }
        }
    }

    reader.drain_to_eof()?;
    Ok(reader.wire_bytes)
}

struct CopyInReader<'a> {
    stream_id: StreamId,
    max_bytes: u64,
    wire_bytes: u64,
    rx: mpsc::Receiver<CopyInItem>,
    outbound: &'a OutboundQueue,
    buf: Vec<u8>,
    pos: usize,
    eof_seen: bool,
    sticky_err: Option<String>,
}

impl<'a> CopyInReader<'a> {
    fn new(
        stream_id: StreamId,
        max_bytes: u64,
        rx: mpsc::Receiver<CopyInItem>,
        outbound: &'a OutboundQueue,
    ) -> Self {
        Self {
            stream_id,
            max_bytes,
            wire_bytes: 0,
            rx,
            outbound,
            buf: Vec::new(),
            pos: 0,
            eof_seen: false,
            sticky_err: None,
        }
    }

    fn pull_next_chunk(&mut self) -> io::Result<bool> {
        if let Some(ref msg) = self.sticky_err {
            return Err(io::Error::new(io::ErrorKind::InvalidData, msg.clone()));
        }
        if self.eof_seen {
            return Ok(false);
        }
        loop {
            match self.rx.recv() {
                Ok(CopyInItem::Abort) | Err(_) => {
                    let msg = "copy_in stream aborted before EOF".to_owned();
                    self.sticky_err = Some(msg.clone());
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg));
                }
                Ok(CopyInItem::Chunk { data, eof }) => {
                    let next = self
                        .wire_bytes
                        .checked_add(data.len() as u64)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "copy_in byte count overflow")
                        })?;
                    if next > self.max_bytes {
                        let msg = format!(
                            "copy_in tar stream exceeds max_bytes ({next} > {})",
                            self.max_bytes
                        );
                        self.sticky_err = Some(msg.clone());
                        return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                    }
                    self.wire_bytes = next;
                    if !eof && !data.is_empty() {
                        let _ = self.outbound.send_stdin_credit(self.stream_id, data.len());
                    }
                    self.eof_seen = eof;
                    if data.is_empty() {
                        if eof {
                            return Ok(false);
                        }
                        continue;
                    }
                    self.buf = data;
                    self.pos = 0;
                    return Ok(true);
                }
            }
        }
    }

    fn drain_to_eof(&mut self) -> Result<(), String> {
        if let Some(ref msg) = self.sticky_err {
            return Err(msg.clone());
        }
        while !self.eof_seen {
            if !self.pull_next_chunk().map_err(|e| e.to_string())? {
                break;
            }
            self.pos = self.buf.len();
        }
        Ok(())
    }
}

impl Read for CopyInReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            if !self.pull_next_chunk()? {
                return Ok(0);
            }
        }
        let avail = self.buf.len() - self.pos;
        let n = out.len().min(avail);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[derive(Clone, Copy)]
struct GuestWalkLimits {
    max_bytes: u64,
    max_entries: usize,
    max_depth: usize,
}

enum PlannedEntry {
    Dir {
        rel: PathBuf,
        meta: fs::Metadata,
    },
    /// `rel` is relative to the directory the archive is built from.
    File {
        rel: PathBuf,
        lstat_meta: fs::Metadata,
    },
}

fn execute_copy_out(
    stream_id: StreamId,
    src_guest: &str,
    max_bytes: u64,
    outbound: &Arc<OutboundQueue>,
) -> Result<u64, String> {
    execute_copy_out_with_limits(
        stream_id,
        src_guest,
        max_bytes,
        MAX_GUEST_COPY_ENTRIES,
        MAX_GUEST_COPY_DEPTH,
        outbound,
    )
}

fn execute_copy_out_with_limits(
    stream_id: StreamId,
    src_guest: &str,
    max_bytes: u64,
    max_entries: usize,
    max_depth: usize,
    outbound: &Arc<OutboundQueue>,
) -> Result<u64, String> {
    let src_path = validate_absolute_guest_path(src_guest)?;
    let src_name = src_path.file_name();
    let src_parent = match src_name {
        Some(_) => SafeDir::open_absolute(src_path.parent().unwrap_or(Path::new("/")), false)?,
        None => SafeDir::open_absolute(&src_path, false)?,
    };
    let root_meta = match src_name {
        Some(name) => fs::symlink_metadata(src_parent.join(name)),
        // The source is the filesystem root, already opened as a directory.
        None => fs::metadata(&src_parent.access),
    }
    .map_err(|err| format!("failed to inspect '{}': {err}", src_path.display()))?;
    if is_symlink_or_reparse(&root_meta) {
        return Err(format!(
            "copy_out source '{}' is a symlink or reparse point",
            src_path.display()
        ));
    }

    let mut plan = Vec::new();
    let mut min_tar_bytes = TAR_TRAILER_BYTES;

    // Directory the archive is built from: planned `rel` paths are relative to it.
    let base = if root_meta.is_file() {
        if max_entries == 0 || max_depth == 0 {
            return Err("copy_out source exceeds entry or depth budget".to_owned());
        }
        let name = src_name
            .ok_or_else(|| format!("copy_out source '{}' has no filename", src_path.display()))?;
        let file_bytes = padded_tar_blocks(root_meta.len())?;
        min_tar_bytes = min_tar_bytes
            .checked_add(TAR_BLOCK_BYTES)
            .and_then(|v| v.checked_add(file_bytes))
            .ok_or_else(|| "copy_out archive size overflow".to_owned())?;
        plan.push(PlannedEntry::File {
            rel: PathBuf::from(name),
            lstat_meta: root_meta,
        });
        src_parent
    } else if root_meta.is_dir() {
        let src_dir = match src_name {
            Some(name) => src_parent.step(name, false)?,
            None => src_parent,
        };
        let limits = GuestWalkLimits {
            max_bytes,
            max_entries,
            max_depth,
        };
        collect_dir_plan_with_limits(
            &src_dir,
            Path::new(""),
            1,
            &mut plan,
            &mut min_tar_bytes,
            limits,
        )?;
        src_dir
    } else {
        return Err(format!(
            "copy_out source '{}' is not a regular file or directory",
            src_path.display()
        ));
    };

    if min_tar_bytes > max_bytes {
        return Err(format!(
            "copy_out archive size ({min_tar_bytes} bytes minimum) exceeds max_bytes ({max_bytes})"
        ));
    }

    let mut writer = TarChunkWriter::new(stream_id, max_bytes, outbound);
    {
        let mut builder = tar::Builder::new(&mut writer);
        for item in plan {
            if outbound.is_stream_aborted(stream_id) {
                return Err("copy_out stream closed by host".to_owned());
            }
            match item {
                PlannedEntry::Dir { rel, meta } => {
                    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                        return Err(format!(
                            "copy_out entry '{}' changed into unsafe file type",
                            rel.display()
                        ));
                    }
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(safe_archive_mode(&meta, true));
                    header.set_mtime(mtime_secs(&meta));
                    header.set_uid(0);
                    header.set_gid(0);
                    header.set_cksum();
                    builder
                        .append_data(&mut header, &rel, io::empty())
                        .map_err(|err| format!("failed packing dir '{}': {err}", rel.display()))?;
                }
                PlannedEntry::File { rel, lstat_meta } => {
                    let disk_path = base.shown.join(&rel);
                    let file_name = rel
                        .file_name()
                        .ok_or_else(|| format!("copy_out entry '{}' has no filename", rel.display()))?;
                    let dir = base.descend(rel.parent().unwrap_or(Path::new("")), false)?;
                    let mut file = open_source_file_no_symlink(&dir.join(file_name), &disk_path)?;
                    let meta = file.metadata().map_err(|err| {
                        format!("failed to stat '{}': {err}", disk_path.display())
                    })?;
                    verify_guest_opened_regular_matches(&disk_path, &lstat_meta, &meta)?;
                    let size = meta.len();
                    let mut header = tar::Header::new_gnu();
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(size);
                    header.set_mode(safe_archive_mode(&meta, false));
                    header.set_mtime(mtime_secs(&meta));
                    header.set_uid(0);
                    header.set_gid(0);
                    header.set_cksum();
                    let mut reader = CountingReader {
                        inner: (&mut file).take(size),
                        bytes_read: 0,
                    };
                    builder
                        .append_data(&mut header, &rel, &mut reader)
                        .map_err(|err| format!("failed packing file '{}': {err}", rel.display()))?;
                    if reader.bytes_read != size {
                        return Err(format!(
                            "source file '{}' shrank while packing copy_out archive (expected {size} bytes, read {})",
                            disk_path.display(),
                            reader.bytes_read
                        ));
                    }
                }
            }
        }
        builder
            .finish()
            .map_err(|err| format!("failed finalizing tar archive: {err}"))?;
    }

    writer.finish()
}

fn collect_dir_plan_with_limits(
    dir: &SafeDir,
    rel_prefix: &Path,
    segment_depth: usize,
    plan: &mut Vec<PlannedEntry>,
    min_tar_bytes: &mut u64,
    limits: GuestWalkLimits,
) -> Result<(), String> {
    let disk_dir = &dir.shown;
    let mut children = Vec::new();
    for entry_res in fs::read_dir(&dir.access)
        .map_err(|err| format!("failed reading directory '{}': {err}", disk_dir.display()))?
    {
        let entry = entry_res
            .map_err(|err| format!("failed iterating directory '{}': {err}", disk_dir.display()))?;
        if segment_depth > limits.max_depth {
            return Err(format!(
                "copy_out directory nesting inside '{}' exceeds maximum depth ({})",
                disk_dir.display(),
                limits.max_depth
            ));
        }
        children.push(entry);
        if plan.len().saturating_add(children.len()) > limits.max_entries {
            return Err(format!(
                "copy_out entry count exceeds maximum ({})",
                limits.max_entries
            ));
        }
    }
    children.sort_by_key(|entry| entry.file_name());

    for child in children {
        if plan.len() >= limits.max_entries {
            return Err(format!(
                "copy_out entry count exceeds maximum ({})",
                limits.max_entries
            ));
        }
        let name = child.file_name();
        let disk_path = dir.shown_join(&name);
        let rel_path = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let meta = fs::symlink_metadata(dir.join(&name))
            .map_err(|err| format!("failed to inspect '{}': {err}", disk_path.display()))?;

        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "copy_out refuses symlink or reparse point '{}'",
                disk_path.display()
            ));
        }

        if meta.is_dir() {
            *min_tar_bytes = min_tar_bytes
                .checked_add(TAR_BLOCK_BYTES)
                .ok_or_else(|| "copy_out archive size overflow".to_owned())?;
            if *min_tar_bytes > limits.max_bytes {
                return Err(format!(
                    "copy_out archive size ({min_tar_bytes} bytes minimum) exceeds max_bytes ({})",
                    limits.max_bytes
                ));
            }
            plan.push(PlannedEntry::Dir {
                rel: rel_path.clone(),
                meta,
            });
            collect_dir_plan_with_limits(
                &dir.step(&name, false)?,
                &rel_path,
                segment_depth + 1,
                plan,
                min_tar_bytes,
                limits,
            )?;
        } else if meta.is_file() {
            let file_blocks = padded_tar_blocks(meta.len())?;
            *min_tar_bytes = min_tar_bytes
                .checked_add(TAR_BLOCK_BYTES)
                .and_then(|v| v.checked_add(file_blocks))
                .ok_or_else(|| "copy_out archive size overflow".to_owned())?;
            if *min_tar_bytes > limits.max_bytes {
                return Err(format!(
                    "copy_out archive size ({min_tar_bytes} bytes minimum) exceeds max_bytes ({})",
                    limits.max_bytes
                ));
            }
            plan.push(PlannedEntry::File {
                rel: rel_path,
                lstat_meta: meta,
            });
        } else {
            return Err(format!(
                "copy_out refuses non-regular filesystem entry '{}'",
                disk_path.display()
            ));
        }
    }
    Ok(())
}

struct TarChunkWriter<'a> {
    stream_id: StreamId,
    max_bytes: u64,
    total_bytes: u64,
    buf: Vec<u8>,
    outbound: &'a OutboundQueue,
}

impl<'a> TarChunkWriter<'a> {
    fn new(stream_id: StreamId, max_bytes: u64, outbound: &'a OutboundQueue) -> Self {
        Self {
            stream_id,
            max_bytes,
            total_bytes: 0,
            buf: Vec::with_capacity(COPY_CHUNK_BYTES),
            outbound,
        }
    }

    fn finish(self) -> Result<u64, String> {
        if self.outbound.is_stream_aborted(self.stream_id) {
            return Err("copy_out stream closed by host".to_owned());
        }
        self.outbound
            .send_stream_data_final(self.stream_id, StreamChannel::Stdout, &self.buf)
            .map_err(|err| format!("failed streaming final copy_out chunk: {err}"))?;
        if self.outbound.is_stream_aborted(self.stream_id) {
            return Err("copy_out stream closed by host".to_owned());
        }
        Ok(self.total_bytes)
    }
}

impl Write for TarChunkWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.outbound.is_stream_aborted(self.stream_id) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "copy_out stream closed by host",
            ));
        }
        let next = self
            .total_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "copy_out size overflow"))?;
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("copy_out archive exceeds max_bytes ({next} > {})", self.max_bytes),
            ));
        }
        self.total_bytes = next;
        self.buf.extend_from_slice(data);

        while self.buf.len() >= COPY_CHUNK_BYTES {
            let tail = self.buf.split_off(COPY_CHUNK_BYTES);
            let chunk = std::mem::replace(&mut self.buf, tail);
            self.outbound
                .send_stream_data(self.stream_id, StreamChannel::Stdout, &chunk)
                .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
            if self.outbound.is_stream_aborted(self.stream_id) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "copy_out stream closed by host",
                ));
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        Ok(n)
    }
}

fn padded_tar_blocks(size: u64) -> Result<u64, String> {
    let rem = size % TAR_BLOCK_BYTES;
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add(TAR_BLOCK_BYTES - rem)
            .ok_or_else(|| "tar entry block padding overflow".to_owned())
    }
}

fn validate_absolute_guest_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("copy path must be non-empty and must not contain NUL".to_owned());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(format!("copy path '{raw}' must be absolute"));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("copy path '{raw}' must not contain '..'"));
        }
    }
    Ok(path.to_path_buf())
}

/// A directory reached one component at a time without following symlinks.
///
/// On Linux it keeps the directory open and names children through `/proc/self/fd/<fd>/`, so a
/// parent that a workload swaps for a symlink after it was checked cannot redirect later opens,
/// creates, renames or listings: only the final component is resolved again, and every caller
/// either `lstat`s it or opens it with `O_NOFOLLOW`. Other targets build this module only for
/// host-side tests and keep using the plain path.
struct SafeDir {
    #[cfg(target_os = "linux")]
    _handle: File,
    /// Path through which children are reached.
    access: PathBuf,
    /// The directory's real path, for error messages.
    shown: PathBuf,
}

impl SafeDir {
    /// Opens an absolute directory path, refusing symlinked components and creating missing
    /// ones when `create_missing` is set.
    fn open_absolute(path: &Path, create_missing: bool) -> Result<Self, String> {
        let mut dir: Option<Self> = None;
        let mut start = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::Prefix(_) | Component::RootDir => start.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(format!("copy path '{}' must not contain '..'", path.display()));
                }
                Component::Normal(part) => {
                    let parent = match dir.take() {
                        Some(parent) => parent,
                        None => Self::pin(start.clone(), start.clone())?,
                    };
                    dir = Some(parent.step(part, create_missing)?);
                }
            }
        }
        match dir {
            Some(dir) => Ok(dir),
            None => Self::pin(start.clone(), start),
        }
    }

    /// Path of child `name`, safe to use only with operations that do not follow it.
    fn join(&self, name: &OsStr) -> PathBuf {
        self.access.join(name)
    }

    fn shown_join(&self, name: &OsStr) -> PathBuf {
        self.shown.join(name)
    }

    /// Enters subdirectory `part`, refusing a symlink and creating it when `create_missing` is set.
    fn step(&self, part: &OsStr, create_missing: bool) -> Result<Self, String> {
        let access = self.join(part);
        let shown = self.shown_join(part);
        match fs::symlink_metadata(&access) {
            Ok(meta) => {
                if !is_allowed_macos_root_symlink(&shown, &meta) {
                    if is_symlink_or_reparse(&meta) {
                        return Err(format!(
                            "path component '{}' is a symlink or reparse point",
                            shown.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "path component '{}' exists and is not a directory",
                            shown.display()
                        ));
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !create_missing {
                    return Err(format!("directory '{}' does not exist", shown.display()));
                }
                match fs::create_dir(&access) {
                    Ok(()) => {}
                    // Created concurrently: `pin` still refuses anything but a real directory.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(format!(
                            "failed to create directory '{}': {e}",
                            shown.display()
                        ))
                    }
                }
            }
            Err(err) => return Err(format!("failed to inspect '{}': {err}", shown.display())),
        }
        Self::pin(access, shown)
    }

    /// Enters the relative directory `rel` (empty for this directory itself).
    fn descend(&self, rel: &Path, create_missing: bool) -> Result<Self, String> {
        let mut dir = self.try_clone()?;
        for comp in rel.components() {
            match comp {
                Component::Normal(part) => dir = dir.step(part, create_missing)?,
                Component::CurDir => {}
                _ => return Err(format!("invalid relative directory path '{}'", rel.display())),
            }
        }
        Ok(dir)
    }

    #[cfg(target_os = "linux")]
    fn pin(access: PathBuf, shown: PathBuf) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NOFOLLOW` refuses a final component swapped for a symlink after the caller checked it.
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&access)
            .map_err(|err| format!("failed to open directory '{}': {err}", shown.display()))?;
        Ok(Self::from_handle(handle, shown))
    }

    #[cfg(not(target_os = "linux"))]
    fn pin(access: PathBuf, shown: PathBuf) -> Result<Self, String> {
        let meta = fs::metadata(&access)
            .map_err(|err| format!("failed to inspect '{}': {err}", shown.display()))?;
        if !meta.is_dir() {
            return Err(format!("path '{}' is not a safe directory", shown.display()));
        }
        Ok(Self { access, shown })
    }

    #[cfg(target_os = "linux")]
    fn from_handle(handle: File, shown: PathBuf) -> Self {
        use std::os::fd::AsRawFd;
        let access = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        Self {
            _handle: handle,
            access,
            shown,
        }
    }

    #[cfg(target_os = "linux")]
    fn try_clone(&self) -> Result<Self, String> {
        let handle = self._handle.try_clone().map_err(|err| {
            format!("failed to duplicate directory handle '{}': {err}", self.shown.display())
        })?;
        Ok(Self::from_handle(handle, self.shown.clone()))
    }

    #[cfg(not(target_os = "linux"))]
    fn try_clone(&self) -> Result<Self, String> {
        Ok(Self {
            access: self.access.clone(),
            shown: self.shown.clone(),
        })
    }
}

/// Defense in depth only: every copy-in archive was already accepted by the host's stricter
/// `validate_tar_bytes` (or built by `pack_host_path_to_tar`), and copy-out archives are
/// re-validated on the host. Guest crates may depend only on `sandbox-protocol`, so this keeps a
/// Linux-only subset of the host rules instead of sharing them.
fn validate_tar_entry_path(
    raw_bytes: &[u8],
    entry_path: &Path,
    max_depth: usize,
) -> Result<Option<PathBuf>, String> {
    if raw_bytes.is_empty() {
        return Err("tar entry path must not be empty".to_owned());
    }
    if raw_bytes.contains(&0) || raw_bytes.contains(&b'\\') {
        return Err("tar entry path contains forbidden NUL or backslash character".to_owned());
    }
    let raw_str = std::str::from_utf8(raw_bytes)
        .map_err(|_| "tar entry path is not valid UTF-8".to_owned())?;
    if raw_str.starts_with('/') {
        return Err(format!("tar entry path '{raw_str}' must not be absolute"));
    }

    let mut rel = PathBuf::new();
    let mut depth = 0usize;
    for comp in entry_path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!("tar entry path '{raw_str}' must not be absolute"));
            }
            Component::ParentDir => {
                return Err(format!("tar entry path '{raw_str}' must not contain '..'"));
            }
            Component::CurDir => {}
            Component::Normal(part) => {
                let Some(part_str) = part.to_str() else {
                    return Err("tar entry path component is not valid UTF-8".to_owned());
                };
                if part_str == ".." || part_str.contains('\\') || part_str.contains('\0') {
                    return Err(format!("tar entry path '{raw_str}' contains forbidden component"));
                }
                depth += 1;
                if depth > max_depth {
                    return Err(format!(
                        "tar entry path '{raw_str}' exceeds maximum depth ({max_depth})"
                    ));
                }
                rel.push(part);
            }
        }
    }

    if rel.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(rel))
    }
}

/// A temporary file created next to its destination and renamed over it on commit. It owns the
/// destination's [`SafeDir`], so the create and the rename both stay inside that directory.
struct StagedGuestExtractFile {
    dir: SafeDir,
    tmp_name: OsString,
    file: Option<File>,
    armed: bool,
}

impl StagedGuestExtractFile {
    fn create(dir: SafeDir) -> Result<Self, String> {
        for _ in 0..16 {
            let seq = NEXT_GUEST_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = OsString::from(format!(
                ".minipod-extract-{}-{seq}.tmp",
                std::process::id()
            ));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            match opts.open(dir.join(&tmp_name)) {
                Ok(file) => {
                    return Ok(Self {
                        dir,
                        tmp_name,
                        file: Some(file),
                        armed: true,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create staged extraction file '{}': {err}",
                        dir.shown_join(&tmp_name).display()
                    ));
                }
            }
        }
        Err(format!(
            "exhausted temporary extraction filenames in '{}'",
            dir.shown.display()
        ))
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.write_all(bytes),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "staged extraction file already closed",
            )),
        }
    }

    fn commit(mut self, name: &OsStr, mode: u32) -> Result<(), String> {
        if let Some(file) = self.file.take() {
            apply_safe_file_mode(&file, mode)?;
            file.sync_data().map_err(|err| {
                format!(
                    "failed to sync staged extraction file '{}': {err}",
                    self.dir.shown_join(&self.tmp_name).display()
                )
            })?;
        }
        let dst_shown = self.dir.shown_join(name);
        validate_extract_destination_no_symlink(&self.dir.join(name), &dst_shown)?;
        fs::rename(self.dir.join(&self.tmp_name), self.dir.join(name)).map_err(|err| {
            format!(
                "failed to commit extracted file '{}': {err}",
                dst_shown.display()
            )
        })?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for StagedGuestExtractFile {
    fn drop(&mut self) {
        self.file.take();
        if self.armed {
            let _ = fs::remove_file(self.dir.join(&self.tmp_name));
        }
    }
}

/// Checks the existing destination entry at `path` (displayed as `shown`) before replacing it.
fn validate_extract_destination_no_symlink(path: &Path, shown: &Path) -> Result<(), String> {
    let path_display = shown;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "destination target '{}' is a symlink or reparse point",
                    path_display.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "destination target '{}' is an existing directory",
                    path_display.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "destination target '{}' is a non-regular filesystem node",
                    path_display.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return Err(format!(
                        "refusing to overwrite hardlinked file (nlink={}) at '{}'",
                        meta.nlink(),
                        path_display.display()
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to inspect '{}': {err}", path_display.display())),
    }
}

fn open_source_file_no_symlink(path: &Path, shown: &Path) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NONBLOCK` prevents `open()` from blocking indefinitely if a regular file was
        // swapped with a FIFO (`mkfifo`) between `symlink_metadata` and `open` before `fstat`.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
        .map_err(|err| format!("failed to open '{}' for read: {err}", shown.display()))
}

fn verify_guest_opened_regular_matches(
    path: &Path,
    lstat_meta: &fs::Metadata,
    open_meta: &fs::Metadata,
) -> Result<(), String> {
    if is_symlink_or_reparse(open_meta) || !open_meta.is_file() {
        return Err(format!(
            "copy_out file '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (lstat_meta.dev(), lstat_meta.ino()) != (open_meta.dev(), open_meta.ino()) {
            return Err(format!(
                "copy_out file '{}' changed inode identity between lstat and open",
                path.display()
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (lstat_meta.creation_time(), lstat_meta.file_attributes())
            != (open_meta.creation_time(), open_meta.file_attributes())
        {
            return Err(format!(
                "copy_out file '{}' changed metadata identity between lstat and open",
                path.display()
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = lstat_meta;
    Ok(())
}

fn apply_safe_file_mode(file: &File, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(mode & 0o777);
        file.set_permissions(perms)
            .map_err(|err| format!("failed to set file permissions: {err}"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
    }
    Ok(())
}

fn safe_archive_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = is_dir;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if is_dir {
            0o755
        } else {
            0o644
        }
    }
}

fn mtime_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

fn is_allowed_macos_root_symlink(path: &Path, meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        if meta.file_type().is_symlink() {
            let expected = if path == Path::new("/var") {
                Some("private/var")
            } else if path == Path::new("/tmp") {
                Some("private/tmp")
            } else if path == Path::new("/etc") {
                Some("private/etc")
            } else {
                None
            };
            if let Some(target) = expected {
                return fs::read_link(path).is_ok_and(|link| link == Path::new(target));
            }
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, meta);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static COPY_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct LocalTempDir(PathBuf);

    impl LocalTempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "minipod-agent-copy-{label}-{}-{}",
                std::process::id(),
                COPY_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for LocalTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn build_tar_entries(paths: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut out);
            for (path, data) in paths {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_uid(0);
                hdr.set_gid(0);
                hdr.set_cksum();
                builder.append_data(&mut hdr, path, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        out
    }

    #[test]
    fn guest_copy_in_and_out_enforce_depth_and_entry_ceilings() {
        let tmp = LocalTempDir::new("limits");
        let src = tmp.0.join("src");
        let deep = src.join("d1").join("d2").join("d3");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("leaf.txt"), b"payload").unwrap();

        let outbound = Arc::new(OutboundQueue::new());
        outbound.seed_default_credit(StreamId(1), StreamChannel::Stdout, 1_048_576);
        assert!(execute_copy_out_with_limits(
            StreamId(1),
            &src.to_string_lossy(),
            1_048_576,
            16,
            4,
            &outbound,
        )
        .is_ok());

        // Depth ceiling exceeded (`d1/d2/d3/leaf.txt` has 4 segments > max_depth=3).
        let err_depth = execute_copy_out_with_limits(
            StreamId(2),
            &src.to_string_lossy(),
            1_048_576,
            16,
            3,
            &outbound,
        )
        .unwrap_err();
        assert!(err_depth.contains("exceeds maximum depth"), "got {err_depth}");

        // Entry ceiling exceeded (4 entries > max_entries=3).
        let err_entries = execute_copy_out_with_limits(
            StreamId(3),
            &src.to_string_lossy(),
            1_048_576,
            3,
            16,
            &outbound,
        )
        .unwrap_err();
        assert!(err_entries.contains("entry count exceeds maximum"), "got {err_entries}");

        // CopyIn entry ceiling and depth ceiling.
        let tar_bytes = build_tar_entries(&[("a/b/c.txt", b"1"), ("a/b/d.txt", b"2")]);
        let dst = tmp.0.join("dst");

        let (handle1, rx1) = ActiveCopyIn::new();
        handle1.push_chunk(tar_bytes.clone(), true);
        let err_in_entries = execute_copy_in_with_limits(
            StreamId(4),
            &dst.to_string_lossy(),
            65_536,
            1,
            16,
            rx1,
            &outbound,
        )
        .unwrap_err();
        assert!(
            err_in_entries.contains("entry count exceeds maximum"),
            "got {err_in_entries}"
        );

        let (handle2, rx2) = ActiveCopyIn::new();
        handle2.push_chunk(tar_bytes, true);
        let err_in_depth = execute_copy_in_with_limits(
            StreamId(5),
            &dst.to_string_lossy(),
            65_536,
            16,
            2,
            rx2,
            &outbound,
        )
        .unwrap_err();
        assert!(
            err_in_depth.contains("exceeds maximum depth"),
            "got {err_in_depth}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_open_source_file_no_symlink_does_not_block_on_fifo() {
        let tmp = LocalTempDir::new("fifo-nonblock");
        let regular_path = tmp.0.join("orig.txt");
        fs::write(&regular_path, b"regular").unwrap();
        let regular_meta = fs::symlink_metadata(&regular_path).unwrap();

        let fifo_path = tmp.0.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let opened = open_source_file_no_symlink(&fifo_path, &fifo_path).expect("O_NONBLOCK open returns immediately");
        let fifo_meta = opened.metadata().unwrap();
        let err = verify_guest_opened_regular_matches(&fifo_path, &regular_meta, &fifo_meta)
            .unwrap_err();
        assert!(err.contains("not a regular file"), "got {err}");
    }

    #[test]
    fn guest_copy_in_uses_pax_extended_size_and_rejects_trailing_slash_on_regular() {
        let tmp = LocalTempDir::new("pax-and-slash");
        let dst = tmp.0.join("dst");
        let outbound = Arc::new(OutboundQueue::new());

        // Construct an entry where the 12-byte ustar octal size is 0, while the PAX
        // extended header declares size=8192 so `entry.size()` (PAX) catches `8192 > max_bytes=4096`.
        let mut pax_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut pax_tar);
            builder
                .append_pax_extensions([("size", b"8192".as_slice())])
                .unwrap();
            builder.finish().unwrap();
        }
        // Strip finish's 1024-byte zero trailer, append raw ustar header with octal size=0, then trailer.
        pax_tar.truncate(pax_tar.len().saturating_sub(1024));
        let mut hdr = tar::Header::new_ustar();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_path("pax.txt").unwrap();
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        pax_tar.extend_from_slice(hdr.as_bytes());
        pax_tar.extend_from_slice(&[0u8; 1024]);

        let (handle, rx) = ActiveCopyIn::new();
        handle.push_chunk(pax_tar, true);
        let err_pax = execute_copy_in_with_limits(
            StreamId(20),
            &dst.to_string_lossy(),
            4096,
            16,
            8,
            rx,
            &outbound,
        )
        .unwrap_err();
        assert!(err_pax.contains("extracted payload exceeds max_bytes"), "got {err_pax}");

        // Reject Regular entry whose raw path ends with '/'.
        let mut slash_tar = Vec::new();
        {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            let name_bytes = hdr.as_gnu_mut().unwrap().name.len();
            let path = b"file/";
            hdr.as_gnu_mut().unwrap().name[..path.len()].copy_from_slice(&path[..name_bytes.min(path.len())]);
            hdr.set_cksum();
            slash_tar.extend_from_slice(hdr.as_bytes());
            slash_tar.extend_from_slice(&[0u8; 1024]);
        }
        let (handle2, rx2) = ActiveCopyIn::new();
        handle2.push_chunk(slash_tar, true);
        let err_slash = execute_copy_in_with_limits(
            StreamId(21),
            &dst.to_string_lossy(),
            65_536,
            16,
            8,
            rx2,
            &outbound,
        )
        .unwrap_err();
        assert!(err_slash.contains("must not end with '/'"), "got {err_slash}");
    }

    /// A parent directory swapped for a symlink after `SafeDir` opened it must not redirect
    /// later creates, renames or listings (the copy-in / copy-out race).
    #[cfg(target_os = "linux")]
    #[test]
    fn safe_dir_keeps_using_the_opened_directory_after_a_symlink_swap() {
        let tmp = LocalTempDir::new("safedir-swap");
        let work = tmp.0.join("work");
        let outside = tmp.0.join("outside");
        fs::create_dir_all(work.join("d")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"root-only").unwrap();

        let root = SafeDir::open_absolute(&work, false).unwrap();
        let d = root.step(OsStr::new("d"), false).unwrap();

        // The workload moves `d` away and points `d` at a directory outside the copy root.
        fs::rename(work.join("d"), work.join("d.moved")).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("d")).unwrap();

        // Copy-in: the staged create and the rename land in the opened directory.
        let mut staged = StagedGuestExtractFile::create(d).unwrap();
        staged.write_all(b"payload").unwrap();
        staged.commit(OsStr::new("passwd"), 0o644).unwrap();
        assert_eq!(fs::read(work.join("d.moved/passwd")).unwrap(), b"payload");
        assert!(!outside.join("passwd").exists());

        // Copy-out: listing the opened directory never shows the symlink target's files.
        let d = root.step(OsStr::new("d.moved"), false).unwrap();
        fs::rename(work.join("d.moved"), work.join("d.gone")).unwrap();
        let _ = fs::remove_file(work.join("d.moved"));
        std::os::unix::fs::symlink(&outside, work.join("d.moved")).unwrap();
        let mut plan = Vec::new();
        let mut min_tar_bytes = TAR_TRAILER_BYTES;
        let limits = GuestWalkLimits {
            max_bytes: u64::MAX,
            max_entries: 100,
            max_depth: 8,
        };
        collect_dir_plan_with_limits(&d, Path::new(""), 1, &mut plan, &mut min_tar_bytes, limits)
            .unwrap();
        let rels: Vec<_> = plan
            .iter()
            .map(|entry| match entry {
                PlannedEntry::Dir { rel, .. } | PlannedEntry::File { rel, .. } => rel.clone(),
            })
            .collect();
        assert_eq!(rels, vec![PathBuf::from("passwd")]);

        // Re-entering a component that is now a symlink is refused.
        assert!(root.step(OsStr::new("d"), false).is_err());
    }
}
