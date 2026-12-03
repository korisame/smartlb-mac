//! Size bounded log, one retained backup, append on restart.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub const DEFAULT_MAX_BYTES: u64 = 8 << 20;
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
#[cfg(test)]
mod tests {
    use super::*;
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
}
