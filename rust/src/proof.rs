//! Exact HTTPS content shared by interface admission and end-to-end checks.
//! The HTTP captive portal detector is deliberately separate.
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::time::Duration;

pub(crate) struct ProofTarget {
    pub name: &'static str,
    pub host: &'static str,
    pub path: &'static str,
    pub body: &'static str,
}

const GOOGLE_BODY: &str = "Google is built by a large team of engineers, designers, researchers, robots, and others in many different sites across the globe. It is updated continuously, and built with more tools and technologies than we can shake a stick at. If you'd like to help us out, see careers.google.com.\n";

pub(crate) const GOOGLE: ProofTarget = ProofTarget {
    name: "google-data",
    host: "www.google.com",
    path: "/humans.txt",
    body: GOOGLE_BODY,
};
// Apple's small network quality object, independent of the captive login page.
pub(crate) const APPLE: ProofTarget = ProofTarget {
    name: "apple-data",
    host: "mensura.cdn-apple.com",
    path: "/api/v1/gm/small",
    body: "x",
};

pub(crate) const STAGGER: Duration = Duration::from_millis(500);

/// Avoid fan-out on a working connection. A stalled primary stays in the race
/// while an immediate error starts the alternatives without waiting.
pub(crate) async fn first_success<'a, T: 'a, V, E, F, Fut>(
    targets: &'a [T],
    delay: Duration,
    mut attempt: F,
    errors: &mut Vec<E>,
) -> Option<V>
where
    F: FnMut(&'a T) -> Fut,
    Fut: std::future::Future<Output = Result<V, E>>,
{
    let (first, rest) = targets.split_first()?;
    let mut pending = FuturesUnordered::new();
    pending.push(attempt(first));
    if !rest.is_empty() {
        match tokio::time::timeout(delay, pending.next()).await {
            Ok(Some(Ok(value))) => return Some(value),
            Ok(Some(Err(error))) => errors.push(error),
            _ => {}
        }
        for target in rest {
            pending.push(attempt(target));
        }
    }
    while let Some(result) = pending.next().await {
        match result {
            Ok(value) => return Some(value),
            Err(error) => errors.push(error),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn healthy_primary_never_starts_alternates() {
        let mut attempted = Vec::new();
        let mut errors = Vec::new();
        let winner = first_success(
            &[1, 2, 3],
            STAGGER,
            |&id| {
                attempted.push(id);
                std::future::ready(Ok::<_, ()>(id))
            },
            &mut errors,
        )
        .await;
        assert_eq!(winner, Some(1));
        assert_eq!(attempted, [1]);
    }
}
