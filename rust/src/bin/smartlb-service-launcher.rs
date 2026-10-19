//! Small Rust exec adapter used by the named launchd application bundles.
use std::{os::unix::process::CommandExt, path::Path, process::Command};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(executable) = args.next() else {
        eprintln!("SmartLB service launcher: missing absolute executable path");
        std::process::exit(64);
    };
    if !Path::new(&executable).is_absolute() {
        eprintln!("SmartLB service launcher: executable path must be absolute");
        std::process::exit(64);
    }
    // exec preserves launchd supervision and signal ownership: no detached child
    // or extra persistent supervisor survives this named bundle adapter.
    let error = Command::new(executable).args(args).exec();
    eprintln!("SmartLB service launcher: {error}");
    std::process::exit(70);
}
