//! Shared proxy authority, CLI and one-way safety guard.
pub mod cli;
pub mod connectivity;
pub mod guard;
pub mod logfile;
pub mod obs;
pub mod proxyctl;
mod sysproxy;
pub mod update;

/// Read-only check whether any physical macOS network service has SOCKS5 enabled.
#[cfg(feature = "native-ui")]
pub(crate) async fn any_socks_enabled() -> std::io::Result<bool> {
    sysproxy::any_socks_enabled().await
}
