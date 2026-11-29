//! Verifies that the process answering on a local control endpoint runs as the current OS user.
//!
//! The default endpoint names are predictable, so another local user could create the endpoint
//! first and receive workspace tars and exec environments. The daemon side already refuses
//! foreign clients; this is the matching check on the client side, run before any request is sent.

use sandbox_core::SandboxError;

/// Rejects a Unix socket peer whose effective UID differs from this process's effective UID.
#[cfg(unix)]
pub(crate) fn ensure_unix_peer_is_current_user(
    stream: &tokio::net::UnixStream,
) -> Result<(), SandboxError> {
    let cred = stream.peer_cred().map_err(|err| {
        SandboxError::PolicyViolation(format!(
            "cannot read control socket peer credentials: {err}"
        ))
    })?;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if cred.uid() != euid {
        return Err(SandboxError::PolicyViolation(format!(
            "control socket is served by uid {}, not the current user (uid {euid})",
            cred.uid()
        )));
    }
    Ok(())
}

/// Rejects a Named Pipe whose server process does not run as the current user's SID.
#[cfg(windows)]
pub(crate) fn ensure_pipe_server_is_current_user(
    pipe: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<(), SandboxError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    let mut server_pid = 0u32;
    // SAFETY: the handle is a live Named Pipe client handle owned by `pipe`; `server_pid` is writable.
    let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server_pid) };
    if ok == 0 {
        return Err(win32::policy_error("GetNamedPipeServerProcessId"));
    }
    win32::ensure_process_runs_as_current_user(server_pid)
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::ptr;

    use sandbox_core::SandboxError;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid handle returned by a successful Win32 open call.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub(super) fn policy_error(context: &str) -> SandboxError {
        SandboxError::PolicyViolation(format!(
            "{context} failed while verifying the control pipe server: {}",
            io::Error::last_os_error()
        ))
    }

    pub(super) fn ensure_process_runs_as_current_user(pid: u32) -> Result<(), SandboxError> {
        let server = process_token_user(pid)?;
        let current = process_token_user(std::process::id())?;
        // SAFETY: both buffers hold a `TOKEN_USER` whose `User.Sid` points inside the same buffer.
        let same = unsafe { EqualSid(token_user_sid(&server), token_user_sid(&current)) };
        if same == 0 {
            return Err(SandboxError::PolicyViolation(format!(
                "control pipe server process {pid} does not run as the current user"
            )));
        }
        Ok(())
    }

    fn token_user_sid(buf: &[usize]) -> *mut c_void {
        // SAFETY: `process_token_user` returns a `usize`-aligned buffer of at least
        // `size_of::<TOKEN_USER>()` bytes filled by `GetTokenInformation(TokenUser)`.
        unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// Returns a `usize`-aligned buffer holding the process token's `TOKEN_USER`.
    fn process_token_user(pid: u32) -> Result<Vec<usize>, SandboxError> {
        // SAFETY: plain Win32 call; a null return is handled below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(policy_error("OpenProcess"));
        }
        let process = OwnedHandle(process);

        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is a live process handle; `token` receives an owned token handle.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
            return Err(policy_error("OpenProcessToken"));
        }
        let token = OwnedHandle(token);

        let mut needed = 0u32;
        // SAFETY: size probe with a null buffer; the expected failure is ERROR_INSUFFICIENT_BUFFER.
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
        if (needed as usize) < size_of::<TOKEN_USER>() {
            return Err(policy_error("GetTokenInformation(TokenUser) size probe"));
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        // SAFETY: `buf` provides at least `needed` writable, pointer-aligned bytes.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(policy_error("GetTokenInformation(TokenUser)"));
        }
        Ok(buf)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn accepts_own_process_and_rejects_system_process() {
            ensure_process_runs_as_current_user(std::process::id())
                .expect("this process runs as the current user");
            // PID 4 is the Windows kernel "System" process (LocalSystem), never the test user.
            assert!(matches!(
                ensure_process_runs_as_current_user(4),
                Err(SandboxError::PolicyViolation(_))
            ));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepts_socket_peer_running_as_current_user() {
        let (left, _right) = tokio::net::UnixStream::pair().unwrap();
        ensure_unix_peer_is_current_user(&left).expect("socketpair peer is this process");
    }
}
