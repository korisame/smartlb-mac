//! Read-only Darwin routing notifications with bounded burst coalescing.
//! No route message is ever written and ordinary RTM_GET/MISS traffic is ignored.
use std::{io, sync::Arc, time::Duration};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

pub(super) async fn run(cancel: CancellationToken, changed: Arc<Notify>) {
    let (tx, rx) = mpsc::channel(1);
    tokio::join!(
        source_loop(cancel.clone(), tx),
        coalesce(cancel, rx, changed, Duration::from_millis(250))
    );
}

#[cfg(target_os = "macos")]
async fn source_loop(cancel: CancellationToken, tx: mpsc::Sender<()>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        if cancel.is_cancelled() {
            return;
        }
        match read_routes(cancel.clone(), tx.clone()).await {
            Ok(()) => return,
            Err(error) => {
                eprintln!("smartlbd-rust ev=route_watch_retry kind={:?}", error.kind());
            }
        }
        tokio::select! { biased; _ = cancel.cancelled() => return, _ = tokio::time::sleep(backoff) => {} }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
#[cfg(not(target_os = "macos"))]
async fn source_loop(cancel: CancellationToken, _tx: mpsc::Sender<()>) {
    cancel.cancelled().await;
}

#[cfg(target_os = "macos")]
async fn read_routes(cancel: CancellationToken, tx: mpsc::Sender<()>) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: socket receives only integer constants and returns a new descriptor.
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // Own immediately so every fcntl/registration/error/cancel path closes it.
    // SAFETY: raw is a newly created valid descriptor with no other owner.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: both fcntl operations borrow this live descriptor, accept integer
    // flags and neither transfers ownership nor retains pointers.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OwnedFd retains the same live descriptor until AsyncFd drops it;
    // this module never closes or replaces the borrowed descriptor.
    let fd = unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE)
    }?;
    let mut packet = vec![0u8; 64 * 1024];
    loop {
        let mut ready = tokio::select! { biased; _ = cancel.cancelled() => return Ok(()), ready = fd.readable() => ready? };
        match ready.try_io(|fd| {
            // SAFETY: AsyncFd owns the descriptor, and packet is writable for
            // packet.len() bytes throughout this synchronous read call.
            let n = unsafe {
                libc::read(
                    fd.get_ref().as_raw_fd(),
                    packet.as_mut_ptr().cast(),
                    packet.len(),
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "routing socket closed",
                ));
            }
            Ok(Ok(n)) => {
                if interesting_packet(&packet[..n]) {
                    let _ = tx.try_send(());
                }
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => {}
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn interesting_packet(mut packet: &[u8]) -> bool {
    let mut changed = false;
    while packet.len() >= 4 {
        // Every Darwin routing header shares msglen:u16/version:u8/type:u8.
        let size = u16::from_ne_bytes([packet[0], packet[1]]) as usize;
        if size < 4 || size > packet.len() {
            break;
        }
        if packet[2] == 5 && matches!(packet[3], 0x1 | 0x2 | 0x3 | 0x5 | 0xc | 0xd | 0xe | 0x12) {
            changed = true;
        }
        packet = &packet[size..];
    }
    changed
}

async fn coalesce(
    cancel: CancellationToken,
    mut events: mpsc::Receiver<()>,
    changed: Arc<Notify>,
    window: Duration,
) {
    loop {
        tokio::select! { biased; _ = cancel.cancelled() => return, event = events.recv() => { if event.is_none() { return; } } }
        let deadline = tokio::time::sleep(window);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = &mut deadline => { while events.try_recv().is_ok() {} changed.notify_one(); break; }
                event = events.recv() => { if event.is_none() { return; } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn message(version: u8, kind: u8) -> Vec<u8> {
        let mut p = 12u16.to_ne_bytes().to_vec();
        p.extend([version, kind]);
        p.resize(12, 0);
        p
    }
    #[test]
    fn route_parser_selects_changes_and_ignores_queries_malformed_and_wrong_version() {
        for kind in [1, 2, 3, 5, 12, 13, 14, 18] {
            assert!(interesting_packet(&message(5, kind)), "{kind}");
        }
        for kind in [0, 4, 6, 7, 8, 20, 255] {
            assert!(!interesting_packet(&message(5, kind)), "{kind}");
        }
        assert!(!interesting_packet(&message(4, 1)));
        assert!(!interesting_packet(&[0, 0, 5, 1]));
        assert!(!interesting_packet(&[100, 0, 5, 1]));
        let mut batch = message(5, 4);
        batch.extend(message(5, 14));
        assert!(interesting_packet(&batch));
    }
    #[tokio::test]
    async fn bursts_coalesce_once_and_cancel_closes_without_delayed_refresh() {
        let cancel = CancellationToken::new();
        let changed = Arc::new(Notify::new());
        let (tx, rx) = mpsc::channel(64);
        let task = tokio::spawn(coalesce(
            cancel.clone(),
            rx,
            changed.clone(),
            Duration::from_millis(40),
        ));
        for _ in 0..30 {
            tx.send(()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_millis(200), changed.notified())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(70), changed.notified())
                .await
                .is_err()
        );
        tx.send(()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(100), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(60), changed.notified())
                .await
                .is_err()
        );
    }
}
