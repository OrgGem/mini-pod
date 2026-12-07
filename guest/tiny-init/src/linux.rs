#![allow(unsafe_code)]
//! Linux PID 1 setup, read-only rootfs + overlay switch, signal forwarding, and zombie reaper.

use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::plan::{
    BootConfig, ETC_OVERLAY_OPTIONS, NOSUID_NODEV_BIND_TARGETS, REQUIRED_MODULES,
    WRITABLE_BIND_MOUNTS,
};

const DEVICE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const DEVICE_POLL_INTERVAL: Duration = Duration::from_millis(50);
const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(3);
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// Upper bound on one idle wait for a signal; `SIGCHLD` normally ends it much sooner.
const IDLE_SIGNAL_WAIT: Duration = Duration::from_secs(1);
/// How long to wait for processes to be reaped after `SIGKILL` before powering off anyway
/// (a process stuck in uninterruptible sleep never dies).
const SIGKILL_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const EXT4_SUPERBLOCK_OFFSET: u64 = 1024;
const EXT4_SUPERBLOCK_LEN: usize = 1024;
/// Device slack below this is not worth a full `e2fsck -f` + `resize2fs` pass at boot.
const ROOT_GROW_THRESHOLD_BYTES: u64 = 1024 * 1024;

const RW_SUBDIRS: &[(&str, u32)] = &[
    ("/mnt/disk/rw/etc-upper", 0o755),
    ("/mnt/disk/rw/etc-work", 0o755),
    ("/mnt/disk/rw/containers", 0o755),
    ("/mnt/disk/rw/cni", 0o755),
    ("/mnt/disk/rw/workspace", 0o755),
    ("/mnt/disk/rw/tmp", 0o1777),
    ("/mnt/disk/rw/var-tmp", 0o1777),
    ("/mnt/disk/rw/root", 0o700),
];

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

/// Runs guest initialization, supervises the agent until exit, and powers off when PID 1.
pub(crate) fn run() -> ExitCode {
    // SAFETY: `getpid` is always safe to call and requires no pointers or shared state.
    let is_pid1 = unsafe { libc::getpid() } == 1;
    if is_pid1 {
        if let Err(err) = set_process_name(b"tiny-init\0") {
            eprintln!("[tiny-init] warning: prctl(PR_SET_NAME) failed: {err}");
        }
    }

    let code = match run_init() {
        Ok(status) => status,
        Err(err) => {
            eprintln!("[tiny-init] fatal error: {err}");
            1
        }
    };

    if is_pid1 {
        eprintln!("[tiny-init] shutting down guest (exit code {code})");
        terminate_remaining_processes();
        remount_root_read_only();
        power_off();
    }

    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn run_init() -> io::Result<i32> {
    early_initramfs_setup()?;

    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let config = BootConfig::from_cmdline(&cmdline);

    if let Some(root_dev) = config.root_device.as_deref() {
        switch_to_ro_root_with_overlay(root_dev)?;
    } else {
        bring_up_loopback();
    }

    install_signal_handlers()?;

    let child = Command::new(&config.agent_path)
        .env("PATH", "/bin:/sbin:/usr/bin:/usr/sbin")
        .process_group(0)
        .spawn()
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("failed to spawn agent '{}': {err}", config.agent_path),
            )
        })?;

    let agent_pid = libc::pid_t::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "agent pid overflows pid_t"))?;
    // Dropping `Child` on Unix does not kill or wait on the process; `reap_until_agent_exits` owns reaping.
    drop(child);

    Ok(reap_until_agent_exits(agent_pid))
}

fn early_initramfs_setup() -> io::Result<()> {
    for dir in ["/proc", "/sys", "/dev", "/run"] {
        fs::create_dir_all(dir)?;
    }

    const EARLY_MOUNTS: &[(&str, &str, &str, libc::c_ulong, Option<&str>)] = &[
        (
            "proc",
            "/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        ),
        (
            "sysfs",
            "/sys",
            "sysfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        ),
        (
            "devtmpfs",
            "/dev",
            "devtmpfs",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            None,
        ),
        (
            "tmpfs",
            "/run",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        ),
    ];
    for &(src, target, fstype, flags, data) in EARLY_MOUNTS {
        mount_raw(Some(src), target, Some(fstype), flags, data, true)?;
    }
    ensure_standard_fds_open();

    if Path::new("/sbin/modprobe").exists() {
        if let Err(err) = Command::new("/sbin/modprobe")
            .args(["-a", "-q"])
            .args(REQUIRED_MODULES)
            .status()
        {
            eprintln!("[tiny-init] warning: modprobe failed to spawn: {err}");
        }
    }

    populate_virtio_ports(Path::new("/sys"), Path::new("/dev"))?;
    Ok(())
}

fn ensure_standard_fds_open() {
    // SAFETY: Probes fd table via fcntl(F_GETFD) and binds any missing 0..=2 to /dev/null via dup2.
    unsafe {
        if !(0..=2).any(|fd| libc::fcntl(fd, libc::F_GETFD) < 0) {
            return;
        }
        let null_fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null_fd < 0 {
            return;
        }
        for fd in 0..=2 {
            if libc::fcntl(fd, libc::F_GETFD) < 0 {
                let _ = libc::dup2(null_fd, fd);
            }
        }
        if null_fd > 2 {
            let _ = libc::close(null_fd);
        }
    }
}

fn switch_to_ro_root_with_overlay(root_dev: &str) -> io::Result<()> {
    wait_for_device(Path::new(root_dev), DEVICE_WAIT_TIMEOUT, DEVICE_POLL_INTERVAL)?;
    maybe_grow_root_ext4(root_dev);

    fs::create_dir_all("/mnt/disk")?;
    mount_raw(
        Some(root_dev),
        "/mnt/disk",
        Some("ext4"),
        libc::MS_NOATIME,
        None,
        false,
    )?;

    fs::create_dir_all("/mnt/disk/rw")?;
    fs::set_permissions("/mnt/disk/rw", Permissions::from_mode(0o755))?;
    for &(dir, mode) in RW_SUBDIRS {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, Permissions::from_mode(mode))?;
    }

    fs::create_dir_all("/newroot")?;
    mount_raw(
        Some("/mnt/disk/rootfs"),
        "/newroot",
        None,
        libc::MS_BIND,
        None,
        false,
    )?;
    mount_raw(
        None,
        "/newroot",
        None,
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
        None,
        false,
    )?;

    mount_raw(
        Some("overlay"),
        "/newroot/etc",
        Some("overlay"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some(ETC_OVERLAY_OPTIONS),
        false,
    )?;

    for &(src, target) in WRITABLE_BIND_MOUNTS {
        mount_raw(Some(src), target, None, libc::MS_BIND, None, false)?;
        if NOSUID_NODEV_BIND_TARGETS.contains(&target) {
            mount_raw(
                None,
                target,
                None,
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV,
                None,
                false,
            )?;
        }
    }

    const NEWROOT_VIRTUAL_MOUNTS: &[(&str, &str, &str, libc::c_ulong, Option<&str>)] = &[
        (
            "tmpfs",
            "/newroot/run",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        ),
        (
            "proc",
            "/newroot/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        ),
        (
            "sysfs",
            "/newroot/sys",
            "sysfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        ),
        (
            "devtmpfs",
            "/newroot/dev",
            "devtmpfs",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            None,
        ),
    ];
    for &(src, target, fstype, flags, data) in NEWROOT_VIRTUAL_MOUNTS {
        mount_raw(Some(src), target, Some(fstype), flags, data, false)?;
    }

    mount_raw(
        Some("cgroup2"),
        "/newroot/sys/fs/cgroup",
        Some("cgroup2"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
        true,
    )?;

    fs::create_dir_all("/newroot/dev/shm")?;
    mount_raw(
        Some("tmpfs"),
        "/newroot/dev/shm",
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some("mode=1777,size=64m"),
        false,
    )?;

    fs::create_dir_all("/newroot/dev/pts")?;
    mount_raw(
        Some("devpts"),
        "/newroot/dev/pts",
        Some("devpts"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
        false,
    )?;
    match fs::remove_file("/newroot/dev/ptmx") {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    std::os::unix::fs::symlink("pts/ptmx", "/newroot/dev/ptmx")?;

    populate_virtio_ports(Path::new("/newroot/sys"), Path::new("/newroot/dev"))?;

    for old_mount in ["/mnt/disk", "/run", "/proc", "/sys", "/dev"] {
        umount_detach(old_mount)?;
    }

    std::env::set_current_dir("/newroot")?;
    mount_raw(Some("."), "/", None, libc::MS_MOVE, None, false)?;
    chroot_dot()?;
    std::env::set_current_dir("/")?;
    mount_raw(
        None,
        "/",
        None,
        libc::MS_REC | libc::MS_SHARED,
        None,
        false,
    )?;
    bring_up_loopback();
    Ok(())
}

fn maybe_grow_root_ext4(root_dev: &str) {
    if !Path::new("/sbin/resize2fs").exists() || !root_ext4_needs_grow(root_dev) {
        return;
    }

    if Path::new("/sbin/e2fsck").exists() {
        match Command::new("/sbin/e2fsck").args(["-fy", root_dev]).output() {
            Ok(out) if matches!(out.status.code(), Some(0 | 1)) => {}
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!(
                    "[tiny-init] warning: e2fsck -fy {root_dev} exited {:?}: {} {}",
                    out.status.code(),
                    stdout.trim(),
                    stderr.trim()
                );
            }
            Err(err) => {
                eprintln!("[tiny-init] warning: failed to run e2fsck on {root_dev}: {err}");
            }
        }
    }

    match Command::new("/sbin/resize2fs").args(["-f", root_dev]).output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            eprintln!(
                "[tiny-init] warning: resize2fs -f {root_dev} exited {:?}: {} {}",
                out.status.code(),
                stdout.trim(),
                stderr.trim()
            );
        }
        Err(err) => {
            eprintln!("[tiny-init] warning: failed to run resize2fs on {root_dev}: {err}");
        }
    }
}

/// False only when the ext4 filesystem on `root_dev` provably already fills the device, so the
/// common boot (overlay as large as the base image) skips the full-filesystem check.
fn root_ext4_needs_grow(root_dev: &str) -> bool {
    let probe = || -> io::Result<Option<bool>> {
        let mut dev = fs::File::open(root_dev)?;
        let dev_bytes = dev.seek(SeekFrom::End(0))?;
        let mut superblock = [0u8; EXT4_SUPERBLOCK_LEN];
        dev.seek(SeekFrom::Start(EXT4_SUPERBLOCK_OFFSET))?;
        dev.read_exact(&mut superblock)?;
        Ok(ext4_fs_bytes(&superblock)
            .map(|fs_bytes| dev_bytes.saturating_sub(fs_bytes) >= ROOT_GROW_THRESHOLD_BYTES))
    };
    // Unreadable device or unknown layout: fall back to always checking and growing.
    probe().ok().flatten().unwrap_or(true)
}

/// Filesystem size in bytes from a raw ext4 superblock, or `None` if it is not a valid one.
fn ext4_fs_bytes(superblock: &[u8]) -> Option<u64> {
    const EXT4_MAGIC: u16 = 0xEF53;
    const INCOMPAT_64BIT: u32 = 0x80;
    let le32 = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            superblock.get(off..off + 4)?.try_into().ok()?,
        ))
    };
    let magic = u16::from_le_bytes(superblock.get(0x38..0x3A)?.try_into().ok()?);
    let log_block_size = le32(0x18)?;
    if magic != EXT4_MAGIC || log_block_size > 6 {
        return None;
    }
    let mut blocks = u64::from(le32(0x04)?);
    if le32(0x60)? & INCOMPAT_64BIT != 0 {
        blocks |= u64::from(le32(0x150)?) << 32;
    }
    blocks.checked_mul(1024u64 << log_block_size)
}

fn bring_up_loopback() {
    if Path::new("/bin/busybox").exists() {
        match Command::new("/bin/busybox")
            .args(["ip", "link", "set", "lo", "up"])
            .output()
        {
            Ok(out) if out.status.success() => {
                match Command::new("/bin/busybox")
                    .args(["ip", "addr", "add", "127.0.0.1/8", "dev", "lo"])
                    .output()
                {
                    Ok(addr_out) if addr_out.status.success() => return,
                    Ok(addr_out) => {
                        let stderr = String::from_utf8_lossy(&addr_out.stderr);
                        if stderr.contains("File exists") || stderr.contains("EEXIST") {
                            return;
                        }
                        eprintln!(
                            "[tiny-init] warning: ip addr add 127.0.0.1/8 dev lo failed ({:?}): {}",
                            addr_out.status.code(),
                            stderr.trim()
                        );
                    }
                    Err(err) => {
                        eprintln!("[tiny-init] warning: failed to run busybox ip addr: {err}");
                    }
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                eprintln!(
                    "[tiny-init] warning: ip link set lo up failed ({:?}): {}",
                    out.status.code(),
                    stderr.trim()
                );
            }
            Err(err) => {
                eprintln!("[tiny-init] warning: failed to run busybox ip link: {err}");
            }
        }
    }

    let ifconfig_cmd: Option<(&str, &[&str])> = if Path::new("/sbin/ifconfig").exists() {
        Some(("/sbin/ifconfig", &["lo", "127.0.0.1", "up"]))
    } else if Path::new("/bin/busybox").exists() {
        Some(("/bin/busybox", &["ifconfig", "lo", "127.0.0.1", "up"]))
    } else {
        None
    };

    if let Some((bin, args)) = ifconfig_cmd {
        match Command::new(bin).args(args).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stderr.contains("File exists") && !stderr.contains("EEXIST") {
                    eprintln!(
                        "[tiny-init] warning: ifconfig lo 127.0.0.1 up failed ({:?}): {}",
                        out.status.code(),
                        stderr.trim()
                    );
                }
            }
            Err(err) => {
                eprintln!("[tiny-init] warning: failed to run ifconfig: {err}");
            }
        }
    }
}

fn wait_for_device(dev_path: &Path, timeout: Duration, interval: Duration) -> io::Result<()> {
    if dev_path.exists() {
        return Ok(());
    }

    let deadline = Instant::now() + timeout;
    let mut ran_mdev = false;
    loop {
        if !ran_mdev {
            ran_mdev = true;
            if Path::new("/sbin/mdev").exists() {
                let _ = Command::new("/sbin/mdev").arg("-s").status();
                if dev_path.exists() {
                    return Ok(());
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "root device '{}' did not appear within {:?}",
                    dev_path.display(),
                    timeout
                ),
            ));
        }
        thread::sleep(interval);
        if dev_path.exists() {
            return Ok(());
        }
    }
}

fn populate_virtio_ports(sys_root: &Path, dev_root: &Path) -> io::Result<()> {
    let class_dir = sys_root.join("class/virtio-ports");
    let entries = match fs::read_dir(&class_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    let ports_dir = dev_root.join("virtio-ports");
    fs::create_dir_all(&ports_dir)?;

    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(vport_name) = file_name.to_str() else {
            continue;
        };
        if !vport_name.starts_with("vport") {
            continue;
        }

        let port_name = match fs::read_to_string(entry.path().join("name")) {
            Ok(raw) => raw.trim().to_owned(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if port_name.is_empty()
            || port_name.contains('/')
            || port_name.contains('\0')
            || port_name == "."
            || port_name == ".."
        {
            continue;
        }
        if !dev_root.join(vport_name).exists() {
            continue;
        }

        let link_path = ports_dir.join(&port_name);
        if fs::symlink_metadata(&link_path).is_ok() {
            fs::remove_file(&link_path)?;
        }
        std::os::unix::fs::symlink(format!("../{vport_name}"), &link_path)?;
    }

    Ok(())
}

fn install_signal_handlers() -> io::Result<()> {
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);

    // SAFETY: Zero-initializes all fields (including architecture-specific `sa_restorer`/padding),
    // sets `sa_sigaction` to an async-signal-safe `extern "C"` handler with `sa_flags = 0` (no
    // `SA_RESTART`) so blocking `waitpid` returns `EINTR`, and clears `sa_mask` via `sigemptyset`.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction =
            (handle_shutdown_signal as extern "C" fn(libc::c_int)) as *const () as libc::sighandler_t;
        sa.sa_flags = 0;
        if libc::sigemptyset(&mut sa.sa_mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

/// Reaps all exited children and reparented orphans with near 0% idle CPU until `agent_pid` exits.
///
/// Forwards `SIGTERM` (then `SIGKILL` after [`SHUTDOWN_GRACE_PERIOD`]) to the agent's process
/// group when a shutdown signal arrives, and drains any remaining zombies before returning.
///
/// `SIGTERM`, `SIGINT` and `SIGCHLD` stay blocked while reaping and are taken with
/// `sigtimedwait`, so a shutdown signal that arrives between the shutdown check and the wait
/// stays pending instead of being lost while the wait blocks.
pub(crate) fn reap_until_agent_exits(agent_pid: libc::pid_t) -> i32 {
    let (wait_set, saved_mask) = match block_reaper_signals() {
        Ok(masks) => masks,
        Err(err) => {
            eprintln!("[tiny-init] failed to block reaper signals: {err}");
            return 1;
        }
    };
    let code = reap_with_signals_blocked(agent_pid, &wait_set);
    // SAFETY: restores the signal mask saved by `block_reaper_signals` on this thread.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &saved_mask, std::ptr::null_mut()) };
    code
}

/// Blocks the signals the reaper waits for; returns that set and the previous mask.
fn block_reaper_signals() -> io::Result<(libc::sigset_t, libc::sigset_t)> {
    // SAFETY: both sets are zero-initialized and then set up by `sigemptyset`/`sigaddset` before
    // `pthread_sigmask` reads `wait_set` and writes the previous mask into `saved_mask`.
    unsafe {
        let mut wait_set: libc::sigset_t = std::mem::zeroed();
        let mut saved_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut wait_set);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGCHLD] {
            libc::sigaddset(&mut wait_set, sig);
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &wait_set, &mut saved_mask);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok((wait_set, saved_mask))
    }
}

/// Waits until `SIGCHLD`, `SIGTERM` or `SIGINT` is pending (or [`IDLE_SIGNAL_WAIT`] passes) and
/// records a shutdown request. The signals in `wait_set` must be blocked.
fn wait_for_reaper_signal(wait_set: &libc::sigset_t) {
    // SAFETY: `timespec` is zero-initialized before its fields are set; `sigtimedwait` reads the
    // blocked `wait_set` and accepts a null `siginfo_t` pointer.
    let sig = unsafe {
        let mut timeout: libc::timespec = std::mem::zeroed();
        timeout.tv_sec = IDLE_SIGNAL_WAIT.as_secs() as _;
        libc::sigtimedwait(wait_set, std::ptr::null_mut(), &timeout)
    };
    if sig == libc::SIGTERM || sig == libc::SIGINT {
        SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    }
}

fn reap_with_signals_blocked(agent_pid: libc::pid_t, wait_set: &libc::sigset_t) -> i32 {
    let mut shutdown_deadline: Option<Instant> = None;
    let mut sigkill_sent_at: Option<Instant> = None;
    let mut agent_exit_code: Option<i32> = None;

    while agent_exit_code.is_none() {
        if SHUTDOWN_REQUESTED.load(Ordering::Acquire) && shutdown_deadline.is_none() {
            send_signal_to_group(agent_pid, libc::SIGTERM);
            shutdown_deadline = Some(Instant::now() + SHUTDOWN_GRACE_PERIOD);
        }

        if let Some(deadline) = shutdown_deadline {
            let mut status: libc::c_int = 0;
            // SAFETY: `waitpid(-1, &mut status, WNOHANG)` is valid to reap any exited child.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid > 0 {
                if pid == agent_pid {
                    agent_exit_code = Some(wait_status_to_exit_code(status));
                }
                continue;
            }
            if pid == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                eprintln!("[tiny-init] waitpid(WNOHANG) failed during shutdown: {err}");
                break;
            }
            match sigkill_sent_at {
                None if Instant::now() >= deadline => {
                    send_signal_to_group(agent_pid, libc::SIGKILL);
                    sigkill_sent_at = Some(Instant::now());
                    continue;
                }
                Some(sent) if sent.elapsed() >= SIGKILL_REAP_TIMEOUT => {
                    eprintln!(
                        "[tiny-init] agent {agent_pid} not reaped {SIGKILL_REAP_TIMEOUT:?} after SIGKILL; giving up"
                    );
                    break;
                }
                _ => {}
            }
            thread::sleep(SHUTDOWN_POLL_INTERVAL);
        } else {
            let mut status: libc::c_int = 0;
            // SAFETY: `waitpid(-1, &mut status, WNOHANG)` reaps any exited child without blocking.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid > 0 {
                if pid == agent_pid {
                    agent_exit_code = Some(wait_status_to_exit_code(status));
                }
                continue;
            }
            if pid == 0 {
                // Children are running: sleep until one exits or a shutdown signal is pending.
                wait_for_reaper_signal(wait_set);
                continue;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                break;
            }
            eprintln!("[tiny-init] waitpid failed: {err}");
            break;
        }
    }

    drain_zombies();
    agent_exit_code.unwrap_or(1)
}

fn send_signal_to_group(agent_pid: libc::pid_t, sig: libc::c_int) {
    // SAFETY: `kill(-agent_pid, sig)` targets the agent process group (`pgid == agent_pid`),
    // falling back to `agent_pid` directly if the process group does not exist (`ESRCH`).
    unsafe {
        if libc::kill(-agent_pid, sig) != 0 {
            let _ = libc::kill(agent_pid, sig);
        }
    }
}

fn drain_zombies() {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, &mut status, WNOHANG)` reaps exited zombies without blocking.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            continue;
        }
        if pid == 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
}

fn wait_status_to_exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn mount_raw(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
    tolerate_ebusy: bool,
) -> io::Result<()> {
    let source_c = source.map(to_cstring).transpose()?;
    let target_c = to_cstring(target)?;
    let fstype_c = fstype.map(to_cstring).transpose()?;
    let data_c = data.map(to_cstring).transpose()?;

    let src_ptr = source_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    let fstype_ptr = fstype_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    let data_ptr = data_c
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());

    // SAFETY: All non-null pointers point to live NUL-terminated `CString` buffers owned by this
    // stack frame for the entire `libc::mount` call.
    let rc = unsafe { libc::mount(src_ptr, target_c.as_ptr(), fstype_ptr, flags, data_ptr) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if tolerate_ebusy && err.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(io::Error::new(
        err.kind(),
        format!(
            "mount(source={source:?}, target='{target}', fstype={fstype:?}, flags={flags:#x}) failed: {err}"
        ),
    ))
}

fn umount_detach(target: &str) -> io::Result<()> {
    let target_c = to_cstring(target)?;
    // SAFETY: `target_c` is a live NUL-terminated `CString` passed to `umount2`.
    let rc = unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EINVAL | libc::ENOENT) => Ok(()),
        _ => Err(io::Error::new(
            err.kind(),
            format!("umount2('{target}', MNT_DETACH) failed: {err}"),
        )),
    }
}

fn chroot_dot() -> io::Result<()> {
    let dot = to_cstring(".")?;
    // SAFETY: `dot` is a live NUL-terminated `CString` passed to `chroot`.
    if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("chroot(\".\") failed: {err}"),
        ));
    }
    Ok(())
}

/// Sends `SIGTERM`, then `SIGKILL`, to every process left after the agent exited (Podman's
/// `conmon`, containers, detached daemons) and reaps them, so nothing still writes to the disk
/// at power-off. Only PID 1 may call this: `kill(-1, ..)` reaches every process it can signal.
fn terminate_remaining_processes() {
    // SAFETY: `getpid` takes no arguments.
    if unsafe { libc::getpid() } != 1 {
        return;
    }
    for (sig, wait) in [
        (libc::SIGTERM, SHUTDOWN_GRACE_PERIOD),
        (libc::SIGKILL, SIGKILL_REAP_TIMEOUT),
    ] {
        // SAFETY: as PID 1, `kill(-1, sig)` signals every other process; PID 1 itself is spared.
        if unsafe { libc::kill(-1, sig) } != 0 {
            // `ESRCH`: no process is left.
            break;
        }
        if reap_all_until(Instant::now() + wait) {
            break;
        }
    }
    drain_zombies();
}

/// Reaps children until none is left (`true`) or `deadline` passes (`false`).
fn reap_all_until(deadline: Instant) -> bool {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, &mut status, WNOHANG)` reaps any exited child without blocking.
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            continue;
        }
        if pid == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return err.raw_os_error() == Some(libc::ECHILD);
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(SHUTDOWN_POLL_INTERVAL);
    }
}

/// Remounts the root filesystem's superblock read-only so the ext4 disk behind `/` and the
/// writable bind mounts is clean at power-off instead of needing journal replay.
fn remount_root_read_only() {
    // SAFETY: `sync` takes no arguments.
    unsafe { libc::sync() };
    // Without `MS_BIND`, a remount changes the superblock that every bind mount of the disk shares.
    if let Err(err) = mount_raw(None, "/", None, libc::MS_REMOUNT | libc::MS_RDONLY, None, false) {
        eprintln!("[tiny-init] warning: read-only remount of / before power-off failed: {err}");
    }
}

fn power_off() {
    // SAFETY: `sync` and `reboot(LINUX_REBOOT_CMD_POWER_OFF)` cleanly flush disk buffers and halt
    // the guest kernel without panicking PID 1.
    unsafe {
        libc::sync();
        if libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) != 0 {
            let err = io::Error::last_os_error();
            eprintln!("[tiny-init] reboot(POWER_OFF) failed: {err}");
        }
    }
}

fn to_cstring(value: &str) -> io::Result<CString> {
    CString::new(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path or mount option contains interior NUL byte: {value:?}"),
        )
    })
}

fn set_process_name(name_with_nul: &[u8]) -> io::Result<()> {
    if name_with_nul.last() != Some(&0) || name_with_nul.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "process name must be NUL-terminated and at most 16 bytes",
        ));
    }

    // SAFETY: `name_with_nul` is verified to end with NUL and fit within Linux's 16-byte `TASK_COMM_LEN`.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_NAME,
            name_with_nul.as_ptr() as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sleep_ms_async_signal_safe(ms: u32) {
        // SAFETY: Zero-initialized `timespec` handles optional time64 padding fields across musl/glibc.
        unsafe {
            let mut req: libc::timespec = std::mem::zeroed();
            req.tv_sec = (ms / 1000) as _;
            req.tv_nsec = ((ms % 1000) as libc::c_long) * 1_000_000;
            let mut rem: libc::timespec = std::mem::zeroed();
            while libc::nanosleep(&req, &mut rem) == -1 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    req = rem;
                } else {
                    break;
                }
            }
        }
    }

    fn ext4_superblock(blocks_lo: u32, log_block_size: u32, blocks_hi: Option<u32>) -> Vec<u8> {
        let mut sb = vec![0u8; EXT4_SUPERBLOCK_LEN];
        sb[0x04..0x08].copy_from_slice(&blocks_lo.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&log_block_size.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
        if let Some(hi) = blocks_hi {
            sb[0x60..0x64].copy_from_slice(&0x80u32.to_le_bytes());
            sb[0x150..0x154].copy_from_slice(&hi.to_le_bytes());
        }
        sb
    }

    #[test]
    fn ext4_superblock_size_parsing() {
        // 4 KiB blocks (log 2): 1000 blocks.
        assert_eq!(
            ext4_fs_bytes(&ext4_superblock(1000, 2, None)),
            Some(4_096_000)
        );
        // 64-bit feature adds the high word.
        assert_eq!(
            ext4_fs_bytes(&ext4_superblock(0, 2, Some(1))),
            Some((1u64 << 32) * 4096)
        );
        let mut bad_magic = ext4_superblock(1000, 2, None);
        bad_magic[0x38] = 0;
        assert_eq!(ext4_fs_bytes(&bad_magic), None);
        assert_eq!(ext4_fs_bytes(&ext4_superblock(1000, 40, None)), None);
        assert_eq!(ext4_fs_bytes(&[0u8; 16]), None);
    }

    #[test]
    fn root_grow_is_skipped_only_when_the_filesystem_fills_the_device() {
        let dir = std::env::temp_dir().join(format!("tiny-init-grow-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let image = |name: &str, fs_blocks: u32, dev_bytes: u64| {
            let path = dir.join(name);
            let mut data = vec![0u8; EXT4_SUPERBLOCK_OFFSET as usize];
            data.extend(ext4_superblock(fs_blocks, 2, None));
            fs::write(&path, data).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(dev_bytes)
                .unwrap();
            path.to_string_lossy().into_owned()
        };
        // 8 MiB filesystem on an 8 MiB device: nothing to grow.
        assert!(!root_ext4_needs_grow(&image("full", 2048, 8 << 20)));
        // Same filesystem on a 16 MiB device: grow.
        assert!(root_ext4_needs_grow(&image("bigger", 2048, 16 << 20)));
        // Not ext4 or unreadable: keep the old always-grow behaviour.
        let garbage = dir.join("garbage");
        fs::write(&garbage, vec![0u8; 8 << 20]).unwrap();
        assert!(root_ext4_needs_grow(garbage.to_str().unwrap()));
        assert!(root_ext4_needs_grow(dir.join("missing").to_str().unwrap()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn subreaper_reaps_reparented_grandchild_with_zero_trailing_zombies() {
        // Isolate `PR_SET_CHILD_SUBREAPER` in a dedicated forked subprocess so test runner threads never interfere.
        // SAFETY: `fork`, `prctl`, `waitpid`, `nanosleep`, and `_exit` are invoked with valid
        // arguments; forked children use only raw libc syscalls and `_exit`.
        let subreaper_pid = unsafe { libc::fork() };
        assert!(subreaper_pid >= 0, "fork subreaper failed");

        if subreaper_pid == 0 {
            let prctl_rc = unsafe {
                libc::prctl(
                    libc::PR_SET_CHILD_SUBREAPER,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            if prctl_rc != 0 {
                unsafe { libc::_exit(10) };
            }

            let intermediate = unsafe { libc::fork() };
            if intermediate < 0 {
                unsafe { libc::_exit(11) };
            }
            if intermediate == 0 {
                let grandchild = unsafe { libc::fork() };
                if grandchild < 0 {
                    unsafe { libc::_exit(20) };
                }
                if grandchild == 0 {
                    sleep_ms_async_signal_safe(100);
                    unsafe { libc::_exit(0) };
                }
                // Intermediate exits immediately so grandchild reparents to `subreaper_pid`.
                unsafe { libc::_exit(0) };
            }

            let agent_child = unsafe { libc::fork() };
            if agent_child < 0 {
                unsafe { libc::_exit(12) };
            }
            if agent_child == 0 {
                sleep_ms_async_signal_safe(250);
                unsafe { libc::_exit(0) };
            }

            SHUTDOWN_REQUESTED.store(false, Ordering::Release);
            let exit_code = reap_until_agent_exits(agent_child);
            if exit_code != 0 {
                unsafe { libc::_exit(13) };
            }

            let mut trailing_status: libc::c_int = 0;
            let rem = unsafe { libc::waitpid(-1, &mut trailing_status, libc::WNOHANG) };
            if rem != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::ECHILD) {
                unsafe { libc::_exit(14) };
            }
            unsafe { libc::_exit(0) };
        }

        assert_forked_child_exits_zero(subreaper_pid, "subreaper test");
    }

    fn assert_forked_child_exits_zero(pid: libc::pid_t, label: &str) {
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: Reaps the dedicated test subprocess created by the caller.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            assert_eq!(waited, pid, "waitpid on {label} child failed");
            break;
        }

        assert!(
            libc::WIFEXITED(status),
            "{label} subprocess did not exit cleanly (raw status={status})"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "{label} failed with step code {}",
            libc::WEXITSTATUS(status)
        );
    }

    #[test]
    fn populate_virtio_ports_creates_relative_symlinks_and_skips_unsafe_names() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "tiny-init-vport-{}-{}",
            std::process::id(),
            nanos
        ));
        let sys_root = root.join("sys");
        let dev_root = root.join("dev");

        fs::create_dir_all(sys_root.join("class/virtio-ports/vport0p1")).unwrap();
        fs::create_dir_all(sys_root.join("class/virtio-ports/vport1p1")).unwrap();
        fs::create_dir_all(&dev_root).unwrap();
        fs::write(dev_root.join("vport0p1"), b"").unwrap();
        fs::write(dev_root.join("vport1p1"), b"").unwrap();
        fs::write(
            sys_root.join("class/virtio-ports/vport0p1/name"),
            b"org.minipod.agent.0\n",
        )
        .unwrap();
        fs::write(
            sys_root.join("class/virtio-ports/vport1p1/name"),
            b"../escape\n",
        )
        .unwrap();

        populate_virtio_ports(&sys_root, &dev_root).unwrap();

        let link = fs::read_link(dev_root.join("virtio-ports/org.minipod.agent.0")).unwrap();
        assert_eq!(link, Path::new("../vport0p1"));
        assert!(!root.join("escape").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn set_process_name_updates_proc_comm_and_validates_input() {
        assert!(set_process_name(b"tiny-init").is_err());
        assert!(set_process_name(b"0123456789abcdef\0").is_err());

        // Isolate `PR_SET_NAME` in a forked child so the test runner thread name stays untouched.
        // SAFETY: Child uses only `prctl`, `open`, `read`, `close`, and `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork for set_process_name test failed");
        if pid == 0 {
            if set_process_name(b"tiny-init\0").is_err() {
                unsafe { libc::_exit(2) };
            }
            let fd = unsafe { libc::open(c"/proc/self/comm".as_ptr(), libc::O_RDONLY) };
            if fd < 0 {
                unsafe { libc::_exit(3) };
            }
            let mut buf = [0u8; 32];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            unsafe { libc::close(fd) };
            if n > 0 && &buf[..n as usize] == b"tiny-init\n" {
                unsafe { libc::_exit(0) };
            }
            unsafe { libc::_exit(4) };
        }

        assert_forked_child_exits_zero(pid, "set_process_name test");
    }

    #[test]
    fn ensure_standard_fds_open_rebinds_closed_stdio_in_forked_child() {
        if !Path::new("/dev/null").exists() {
            return;
        }
        // SAFETY: Forks an isolated child process to test stdio fd recovery without mutating parent fds.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork for ensure_standard_fds_open test failed");
        if pid == 0 {
            // SAFETY: Standard close/fcntl/open/dup2 sequence inside forked child.
            unsafe {
                let _ = libc::close(1);
                let _ = libc::close(2);
            }
            ensure_standard_fds_open();
            for fd in 0..=2 {
                // SAFETY: Valid descriptor probe in forked child.
                if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                    unsafe { libc::_exit(2) };
                }
            }
            // SAFETY: Opening /dev/null must yield fd >= 3 if 0..=2 are all occupied.
            let probe = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            if probe < 3 {
                unsafe { libc::_exit(3) };
            }
            // SAFETY: Close probe descriptor and exit cleanly.
            unsafe {
                let _ = libc::close(probe);
                libc::_exit(0);
            }
        }

        assert_forked_child_exits_zero(pid, "ensure_standard_fds_open test");
    }

    #[test]
    fn reaper_honors_a_shutdown_signal_already_pending_when_it_waits() {
        // Run in a forked subprocess so the blocked mask and raised signal stay out of the runner.
        // SAFETY: the children use only raw libc calls, the reaper and `_exit`.
        let tester = unsafe { libc::fork() };
        assert!(tester >= 0, "fork tester failed");
        if tester == 0 {
            let agent = unsafe { libc::fork() };
            if agent < 0 {
                unsafe { libc::_exit(10) };
            }
            if agent == 0 {
                unsafe { libc::setpgid(0, 0) };
                sleep_ms_async_signal_safe(20_000);
                unsafe { libc::_exit(0) };
            }

            if install_signal_handlers().is_err() {
                unsafe { libc::_exit(11) };
            }
            // A SIGTERM that is pending (not yet handled) when the reaper starts waiting: the old
            // blocking `waitpid` slept through it until the agent exited on its own.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGTERM);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                libc::raise(libc::SIGTERM);
            }
            if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                unsafe { libc::_exit(12) };
            }

            let started = Instant::now();
            let code = reap_until_agent_exits(agent);
            if started.elapsed() > Duration::from_secs(10) {
                unsafe { libc::_exit(13) };
            }
            if code != 128 + libc::SIGTERM {
                unsafe { libc::_exit(14) };
            }
            unsafe { libc::_exit(0) };
        }

        assert_forked_child_exits_zero(tester, "pending shutdown signal test");
    }

    #[test]
    fn reaper_gives_up_when_the_agent_is_never_reaped_after_sigkill() {
        // SAFETY: the children use only raw libc calls, the reaper and `_exit`.
        let tester = unsafe { libc::fork() };
        assert!(tester >= 0, "fork tester failed");
        if tester == 0 {
            // A child in its own group keeps `waitpid(WNOHANG)` returning 0 and is never
            // signalled; the "agent" pid is not a child at all, so it can never be reaped,
            // standing in for an agent stuck in uninterruptible sleep.
            let bystander = unsafe { libc::fork() };
            if bystander < 0 {
                unsafe { libc::_exit(10) };
            }
            if bystander == 0 {
                unsafe { libc::setpgid(0, 0) };
                sleep_ms_async_signal_safe(30_000);
                unsafe { libc::_exit(0) };
            }
            let never_reaped: libc::pid_t = 0x3FFF_FFF0;

            SHUTDOWN_REQUESTED.store(true, Ordering::Release);
            let started = Instant::now();
            let code = reap_until_agent_exits(never_reaped);
            let elapsed = started.elapsed();
            unsafe {
                libc::kill(bystander, libc::SIGKILL);
                libc::waitpid(bystander, std::ptr::null_mut(), 0);
            }
            if elapsed > SHUTDOWN_GRACE_PERIOD + SIGKILL_REAP_TIMEOUT + Duration::from_secs(3) {
                unsafe { libc::_exit(11) };
            }
            if code != 1 {
                unsafe { libc::_exit(12) };
            }
            unsafe { libc::_exit(0) };
        }

        assert_forked_child_exits_zero(tester, "SIGKILL reap timeout test");
    }

    #[test]
    fn reap_all_until_reports_whether_every_child_was_reaped() {
        // SAFETY: the children use only raw libc calls and `_exit`.
        let tester = unsafe { libc::fork() };
        assert!(tester >= 0, "fork tester failed");
        if tester == 0 {
            let quick = unsafe { libc::fork() };
            if quick == 0 {
                unsafe { libc::_exit(0) };
            }
            if !reap_all_until(Instant::now() + Duration::from_secs(5)) {
                unsafe { libc::_exit(10) };
            }
            let slow = unsafe { libc::fork() };
            if slow == 0 {
                sleep_ms_async_signal_safe(30_000);
                unsafe { libc::_exit(0) };
            }
            if reap_all_until(Instant::now() + Duration::from_millis(100)) {
                unsafe { libc::_exit(11) };
            }
            unsafe {
                libc::kill(slow, libc::SIGKILL);
            }
            if !reap_all_until(Instant::now() + Duration::from_secs(5)) {
                unsafe { libc::_exit(12) };
            }
            unsafe { libc::_exit(0) };
        }

        assert_forked_child_exits_zero(tester, "reap_all_until test");
    }
}
