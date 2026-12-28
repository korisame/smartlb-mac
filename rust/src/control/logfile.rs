//! Size bounded log, one retained backup, append on restart.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        io::{AsRawFd, FromRawFd},
    },
    path::{Path, PathBuf},
    sync::mpsc,
    time::Duration,
};
pub const DEFAULT_MAX_BYTES: u64 = 8 << 20;
const STDERR_ROTATE_ENV: &str = "SMARTLB_ROTATE_STDERR";
const STDOUT_ROTATE_ENV: &str = "SMARTLB_ROTATE_STDOUT";
const STDERR_ROTATE_MAX_ENV: &str = "SMARTLB_ROTATE_MAX_BYTES";
const STDERR_DROP_WAIT: Duration = Duration::from_millis(250);
pub fn dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|p| p.join("Library/Logs/smartlb"))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}
pub struct Writer {
    path: PathBuf,
    max: u64,
    size: u64,
    file: File,
}
impl Writer {
    pub fn open(path: impl AsRef<Path>, max: u64) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(p)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path,
            max: if max == 0 { DEFAULT_MAX_BYTES } else { max },
            size,
            file,
        })
    }
    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let Some(name) = self.path.file_name() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log path has no file name",
            ));
        };
        let backup = self
            .path
            .with_file_name(format!("{}.1", name.to_string_lossy()));
        fs::rename(&self.path, &backup)?;
        match OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(&self.path)
        {
            Ok(file) => {
                self.file = file;
                self.size = 0;
                Ok(())
            }
            Err(open_err) => {
                let _ = fs::rename(&backup, &self.path);
                Err(open_err)
            }
        }
    }
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.size + bytes.len() as u64 > self.max {
            self.rotate()?;
        }
        let amount = bytes.len().min(self.max as usize);
        let n = self.file.write(&bytes[..amount])?;
        self.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub struct StderrGuard {
    done: Option<mpsc::Receiver<()>>,
    include_stdout: bool,
}

impl Drop for StderrGuard {
    fn drop(&mut self) {
        if self.include_stdout {
            let _ = io::stdout().flush();
        }
        let _ = io::stderr().flush();
        if let Ok(devnull) = OpenOptions::new().write(true).open("/dev/null") {
            let devnull_fd = devnull.as_raw_fd();
            if self.include_stdout && devnull_fd != libc::STDOUT_FILENO {
                // SAFETY: `devnull` remains open across `dup2`; redirects FD 1 off the pipe.
                unsafe {
                    libc::dup2(devnull_fd, libc::STDOUT_FILENO);
                }
            }
            if devnull_fd != libc::STDERR_FILENO {
                // SAFETY: `devnull` remains open across `dup2`; atomically redirecting FD 2 to
                // `/dev/null` drops this process's reference to the rotation pipe write end so the
                // reader thread observes EOF when no child still holds FD 2.
                unsafe {
                    libc::dup2(devnull_fd, libc::STDERR_FILENO);
                }
            }
        }
        if let Some(rx) = self.done.take() {
            let _ = rx.recv_timeout(STDERR_DROP_WAIT);
        }
    }
}

fn pump_reader_to_writer<R: Read>(mut reader: R, mut writer: Writer) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = writer.flush();
}

pub fn install_stderr_rotation(path: impl AsRef<Path>, max: u64) -> io::Result<StderrGuard> {
    install_stdio_rotation(path, max, false)
}

pub fn install_stdio_rotation(
    path: impl AsRef<Path>,
    max: u64,
    include_stdout: bool,
) -> io::Result<StderrGuard> {
    let writer = Writer::open(path, max)?;
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` points to writable `[i32; 2]` storage owned by this stack frame.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = fds[0];
    let write_fd = fds[1];
    // Mark only the pipe read end close-on-exec so child processes inherit FD 2 (write end)
    // without inheriting the reader fd.
    // SAFETY: `read_fd` is a valid open descriptor returned by `libc::pipe`.
    let flags = unsafe { libc::fcntl(read_fd, libc::F_GETFD) };
    if flags < 0
        // SAFETY: `read_fd` is valid and `flags` came directly from `F_GETFD`.
        || unsafe { libc::fcntl(read_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        let err = io::Error::last_os_error();
        // SAFETY: Both descriptors are uniquely owned here and not yet wrapped in `File`.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return Err(err);
    }
    // SAFETY: `read_fd` is a newly created open pipe descriptor transferred exclusively to `reader`.
    let reader = unsafe { File::from_raw_fd(read_fd) };
    let (tx, rx) = mpsc::sync_channel(1);
    if let Err(err) = std::thread::Builder::new()
        .name("smartlb-log-rotator".into())
        .spawn(move || {
            pump_reader_to_writer(reader, writer);
            let _ = tx.send(());
        })
    {
        // SAFETY: `write_fd` is still uniquely owned here; `reader` is dropped by `spawn` failure.
        unsafe {
            libc::close(write_fd);
        }
        return Err(err);
    }
    if include_stdout && write_fd != libc::STDOUT_FILENO {
        // SAFETY: `write_fd` is open and valid; `dup2` atomically redirects FD 1 onto it.
        if unsafe { libc::dup2(write_fd, libc::STDOUT_FILENO) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(write_fd);
            }
            return Err(err);
        }
    }
    if write_fd != libc::STDERR_FILENO {
        // SAFETY: `write_fd` is open and valid; `dup2` atomically redirects FD 2 onto it.
        if unsafe { libc::dup2(write_fd, libc::STDERR_FILENO) } < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `write_fd` has not been closed yet; closing it sends EOF to the rotator thread.
            unsafe {
                libc::close(write_fd);
            }
            return Err(err);
        }
        // SAFETY: FD 2 (and FD 1 when enabled) now references the pipe write end.
        if write_fd != libc::STDOUT_FILENO || !include_stdout {
            unsafe {
                libc::close(write_fd);
            }
        }
    }
    Ok(StderrGuard {
        done: Some(rx),
        include_stdout,
    })
}

pub fn install_stderr_rotation_from_env() -> Option<StderrGuard> {
    let raw = std::env::var_os(STDERR_ROTATE_ENV)?;
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return None;
    }
    let max = std::env::var(STDERR_ROTATE_MAX_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_MAX_BYTES);
    let include_stdout = std::env::var(STDOUT_ROTATE_ENV)
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    install_stdio_rotation(path, max, include_stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rotates_appends_and_bounds_oversized_writes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("guard.log");
        {
            let mut w = Writer::open(&p, 64).unwrap();
            w.write_all(b"before\n").unwrap();
        }
        {
            let mut w = Writer::open(&p, 64).unwrap();
            w.write_all(b"after\n").unwrap();
        }
        assert_eq!(fs::read_to_string(&p).unwrap(), "before\nafter\n");
        let mut w = Writer::open(&p, 64).unwrap();
        w.write_all(&[b'x'; 1000]).unwrap();
        assert!(fs::metadata(&p).unwrap().len() <= 64);
        assert!(fs::metadata(p.with_file_name("guard.log.1")).unwrap().len() <= 64);
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }

    #[test]
    fn pump_reader_rotates_stderr_stream_with_single_backup() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("smartlbd.err.log");
        let writer = Writer::open(&p, 64).unwrap();
        let payload = vec![b'E'; 300];
        pump_reader_to_writer(Cursor::new(payload), writer);

        let primary = fs::metadata(&p).unwrap().len();
        let backup = fs::metadata(p.with_file_name("smartlbd.err.log.1"))
            .unwrap()
            .len();
        assert!(primary > 0 && primary <= 64, "primary={primary}");
        assert!(backup > 0 && backup <= 64, "backup={backup}");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }

    #[test]
    fn stdio_rotation_child_bounds_both_stdout_and_stderr() {
        const CHILD_ENV: &str = "SMARTLB_TEST_STDIO_ROTATE_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let _guard = install_stderr_rotation_from_env().expect("stdio rotator");
            for _ in 0..20 {
                println!("OUT-{}", "A".repeat(40));
                eprintln!("ERR-{}", "B".repeat(40));
            }
            drop(_guard);
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("menubar.log");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control::logfile::tests::stdio_rotation_child_bounds_both_stdout_and_stderr",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env(STDERR_ROTATE_ENV, &p)
            .env(STDOUT_ROTATE_ENV, "1")
            .env(STDERR_ROTATE_MAX_ENV, "256")
            .status()
            .unwrap();
        assert!(status.success());
        let primary = fs::metadata(&p).unwrap().len();
        let backup = fs::metadata(p.with_file_name("menubar.log.1"))
            .unwrap()
            .len();
        assert!(primary > 0 && primary <= 256, "primary={primary}");
        assert!(backup > 0 && backup <= 256, "backup={backup}");
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }
}
