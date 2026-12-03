//! Native macOS user interface, written in Rust and using system AppKit/WebKit.
#[cfg(target_os = "macos")]
mod appkit;
pub mod contracts;
pub mod l10n;
#[cfg(target_os = "macos")]
mod portal;
#[cfg(target_os = "macos")]
mod portal_script;
#[cfg(target_os = "macos")]
mod selftest;
mod worker;

pub fn run() -> i32 {
    #[cfg(target_os = "macos")]
    {
        appkit::run()
    }
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("SmartLB UI requires macOS 14 or later");
        1
    }
}
