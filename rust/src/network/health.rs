use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub(super) const FRESHNESS: Duration = crate::model::HEALTH_PROOF_FRESHNESS;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Probing,
    Active,
    Suspect,
    Quarantined,
    Recovering,
    Unavailable,
}
impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Probing => "probing",
            Self::Active => "active",
            Self::Suspect => "suspect",
            Self::Quarantined => "quarantined",
            Self::Recovering => "recovering",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone)]
pub(super) struct FamilyHealth {
    pub phase: Phase,
    pub reason: String,
    pub last_round: u64,
    invalidated_round: u64,
    pub last_probe_error: String,
    pub last_checked: Option<Instant>,
    pub last_proof: Option<Instant>,
    pub next_probe: Instant,
    event_wake_after: Instant,
    change_during_probe: bool,
    event_cancel_pending_result: bool,
    pub until: Option<Instant>,
    pub inflight: bool,
    inflight_round: Option<u64>,
    probe_cancel: Option<CancellationToken>,
    pub good: u32,
    pub bad: u32,
    pub streak: usize,
    pub recovery_since: Option<Instant>,
    pub canary: Option<Instant>,
    pub admitted: bool,
    pub samples: VecDeque<(bool, f64)>,
}

impl FamilyHealth {
    pub fn new(present: bool, fixture: bool, now: Instant) -> Self {
        Self {
            phase: if fixture && present {
                Phase::Active
            } else if present {
                Phase::Probing
            } else {
                Phase::Unavailable
            },
            reason: if fixture && present {
                "controlled loopback fixture; not Internet proof"
            } else if present {
                "awaiting independent authenticated payload proofs"
            } else {
                "address family absent"
            }
            .into(),
            last_round: 0,
            invalidated_round: 0,
            last_probe_error: String::new(),
            last_checked: fixture.then_some(now),
            last_proof: fixture.then_some(now),
            next_probe: now,
            event_wake_after: now,
            change_during_probe: false,
            event_cancel_pending_result: false,
            until: None,
            inflight: false,
            inflight_round: None,
            probe_cancel: None,
            good: if fixture { 3 } else { 0 },
            bad: 0,
            streak: 0,
            recovery_since: None,
            canary: None,
            admitted: fixture && present,
            samples: VecDeque::new(),
        }
    }
    pub fn usable(&self, now: Instant, fixture: bool) -> bool {
        self.admitted
            && matches!(
                self.phase,
                Phase::Active | Phase::Suspect | Phase::Recovering
            )
            && (fixture
                || self
                    .last_proof
                    .is_some_and(|p| now.saturating_duration_since(p) <= FRESHNESS))
    }
    pub fn quarantine(&mut self, now: Instant, reason: &str) {
        if self.probe_cancel.is_some() {
            // Keep the slot occupied until the cancelled request has actually
            // stopped; the replacement must not overlap its TLS/DNS work.
            if let Some(round) = self.inflight_round {
                self.invalidated_round = self.invalidated_round.max(round);
            }
            self.cancel_probe();
        } else {
            self.inflight = false;
            self.inflight_round = None;
        }
        self.change_during_probe = false;
        self.event_cancel_pending_result = false;
        self.streak = (self.streak + 1).min(5);
        // Keep recovery evidence strict, but do not wait through exponential
        // quarantine timers before testing whether the connection has returned.
        self.until = Some(now);
        self.next_probe = now;
        self.phase = Phase::Quarantined;
        self.reason = reason.into();
        self.admitted = false;
        self.good = 0;
        self.bad = 0;
        self.recovery_since = None;
    }
    pub fn begin_probe(&mut self, round: u64, cancel: CancellationToken) {
        self.inflight = true;
        self.inflight_round = Some(round);
        self.probe_cancel = Some(cancel);
        self.change_during_probe = false;
    }
    pub fn finish_probe(&mut self, round: u64) {
        if self.inflight_round == Some(round) {
            self.inflight = false;
            self.inflight_round = None;
            self.probe_cancel = None;
        }
    }
    pub fn cancel_probe(&self) {
        if let Some(cancel) = &self.probe_cancel {
            cancel.cancel();
        }
    }
    /// No proven Internet alternative exists: keep monitoring without
    /// quarantine. An unproven path is still not admitted to SOCKS.
    pub fn protect_last_path(&mut self, now: Instant) {
        if self.phase == Phase::Quarantined {
            self.phase = Phase::Suspect;
            self.reason = "no proven Internet alternative; monitoring without quarantine".into();
            self.until = None;
            self.next_probe = now;
            self.bad = 0;
        }
    }
    /// A newly observed network change can advance a pending recovery check;
    /// it is never positive health evidence by itself. Coalesce noisy events
    /// per family and never overlap an already running authenticated round.
    pub fn wake_on_network_change(&mut self, now: Instant) -> bool {
        if self.admitted || self.phase == Phase::Unavailable {
            return false;
        }
        if self.inflight {
            // The request may be stuck on the pre-change route. Cancel it
            // once and wait for its task to release the slot before retrying.
            // Further events cannot cancel the replacement until it produces
            // an outcome, so a route-notification storm cannot starve proofs.
            if self.event_cancel_pending_result && now < self.event_wake_after {
                return false;
            }
            self.change_during_probe = true;
            if !self.event_cancel_pending_result && self.probe_cancel.is_some() {
                self.event_cancel_pending_result = true;
                self.next_probe = now;
                if let Some(round) = self.inflight_round {
                    self.invalidated_round = self.invalidated_round.max(round);
                }
                self.cancel_probe();
            }
            self.event_wake_after = now + Duration::from_secs(1);
            return false;
        }
        if now < self.event_wake_after {
            return false;
        }
        if self.next_probe <= now {
            return false;
        }
        self.next_probe = now;
        self.event_wake_after = now + Duration::from_secs(1);
        true
    }
    /// The caller assigns one ID at actual dispatch. Cached, duplicate and old
    /// results can never affect evidence, including failures.
    pub fn accepts_round(&self, id: u64, total: usize) -> bool {
        total > 0
            && id > self.last_round
            && id > self.invalidated_round
            && !(self.inflight_round == Some(id)
                && self
                    .probe_cancel
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled))
    }
    pub fn observe(
        &mut self,
        id: u64,
        successes: usize,
        total: usize,
        latency_ms: f64,
        now: Instant,
    ) {
        if !self.accepts_round(id, total) {
            return;
        }
        self.event_cancel_pending_result = false;
        self.inflight = false;
        if self.inflight_round == Some(id) {
            self.inflight_round = None;
            self.probe_cancel = None;
        }
        let changed_while_probing = std::mem::take(&mut self.change_during_probe);
        self.last_round = id;
        self.last_checked = Some(now);
        self.samples.push_back((successes > 0, latency_ms));
        if self.samples.len() > 20 {
            self.samples.pop_front();
        }
        if successes == 0 {
            self.good = 0;
            self.recovery_since = None;
            self.bad += 1;
            let delay = if changed_while_probing {
                Duration::ZERO
            } else if !self.admitted {
                match self.streak {
                    1 => Duration::from_millis(250),
                    2 => Duration::from_millis(500),
                    3 => Duration::from_secs(1),
                    _ => Duration::from_secs(2),
                }
            } else {
                Duration::from_secs(2)
            };
            self.next_probe = now + delay;
            if self.bad >= 2 && self.until.is_none_or(|until| now >= until) {
                self.quarantine(now, "two independent authenticated payload rounds failed");
            } else if self.phase != Phase::Quarantined {
                self.phase = Phase::Suspect;
                self.reason = "one fresh payload round failed; confirming independently".into();
            }
            return;
        }
        self.last_proof = Some(now);
        self.bad = 0;
        self.good += 1;
        if self.phase == Phase::Active {
            self.next_probe = now + Duration::from_secs(5);
            self.reason = "fresh authenticated payload proofs".into();
            return;
        }
        if self.good < 3 {
            // Continue immediately with a fresh, independent request. The
            // engine dispatches at most one round per family, on its next tick.
            self.next_probe = now;
            self.reason = format!("independent authenticated proofs {}/3", self.good);
            return;
        }
        // Once admitted, keep checking recovery at a bounded rate; do not spin
        // while the six-second stability window is being observed.
        self.next_probe = now + Duration::from_secs(1);
        if self.streak == 0 && self.recovery_since.is_none() {
            self.phase = Phase::Active;
            self.admitted = true;
            self.reason = "three independent authenticated payload rounds".into();
            self.samples.retain(|(ok, _)| *ok);
            return;
        }
        // A TCP canary cannot clear quarantine, its backoff or failure streak.
        if self.until.is_some_and(|until| now < until) {
            return;
        }
        match self.recovery_since {
            None => {
                self.recovery_since = Some(now);
                self.phase = Phase::Recovering;
                self.admitted = true;
                self.reason = "three independent proofs; usable while recovery is monitored".into();
            }
            Some(since) if now.saturating_duration_since(since) >= Duration::from_secs(6) => {
                self.phase = Phase::Active;
                self.admitted = true;
                self.until = None;
                self.streak = 0;
                self.recovery_since = None;
                self.reason = "authenticated recovery stable for six seconds".into();
                self.samples.retain(|(ok, _)| *ok);
            }
            Some(_) => {}
        }
    }
    fn recent_ok_rtts(&self) -> Vec<f64> {
        let mut values: Vec<f64> = self
            .samples
            .iter()
            .rev()
            .filter(|(ok, _)| *ok)
            .take(7)
            .map(|(_, rtt)| *rtt)
            .collect();
        values.reverse();
        values
    }
    pub fn rtt(&self) -> f64 {
        let mut values = self.recent_ok_rtts();
        if values.is_empty() {
            return 0.0;
        }
        if values.len() == 1 {
            return values[0];
        }
        values.sort_by(f64::total_cmp);
        if values.len() == 2 {
            // Avoid a single startup spike doubling the initial RTT estimate.
            return if values[1] > values[0] * 2.5 {
                values[0]
            } else {
                (values[0] + values[1]) * 0.5
            };
        }
        let mid = values.len() / 2;
        if values.len() % 2 == 1 {
            values[mid]
        } else {
            (values[mid - 1] + values[mid]) * 0.5
        }
    }
    pub fn jitter(&self) -> f64 {
        let values = self.recent_ok_rtts();
        if values.len() < 2 {
            return 0.0;
        }
        let med = self.rtt();
        let mut deviations: Vec<f64> = values.iter().map(|v| (v - med).abs()).collect();
        deviations.sort_by(f64::total_cmp);
        let mid = deviations.len() / 2;
        let mad = if deviations.len() % 2 == 1 {
            deviations[mid]
        } else {
            (deviations[mid - 1] + deviations[mid]) * 0.5
        };
        // Scale MAD to match standard jitter magnitude while keeping a 50%
        // outlier breakdown point against back-to-back Wi-Fi spikes.
        mad * 1.4826
    }
    pub fn loss(&self) -> f64 {
        if self.samples.is_empty() {
            0.0
        } else {
            self.samples.iter().filter(|(ok, _)| !ok).count() as f64 / self.samples.len() as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negative_replay_never_counts_twice_and_canary_does_not_recover() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.observe(1, 0, 2, 0.0, t);
        h.observe(1, 0, 2, 0.0, t + Duration::from_secs(1));
        assert_eq!(h.bad, 1);
        assert_eq!(h.phase, Phase::Suspect);
        h.observe(2, 0, 2, 0.0, t + Duration::from_secs(2));
        let until = h.until;
        h.canary = Some(t + Duration::from_secs(3));
        h.observe(2, 0, 2, 0.0, t + Duration::from_secs(4));
        assert_eq!(h.phase, Phase::Quarantined);
        assert_eq!(h.until, until);
        assert_eq!(h.streak, 1);
    }
    #[test]
    fn quarantined_path_is_retested_without_long_backoff() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        for cycle in 0..5 {
            let now = t + Duration::from_secs(cycle * 10);
            h.quarantine(now, "hard local");
            assert!(h.next_probe <= now + Duration::from_secs(1));
            assert!(h.until.is_none_or(|until| until <= now));
        }
    }
    #[test]
    fn recovery_starts_immediately_and_keeps_independent_rounds() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        assert_eq!(h.next_probe, t);
        for id in 1..=2 {
            let now = t + Duration::from_millis(id * 100);
            h.observe(id, 1, 1, 20.0, now);
            assert_eq!(h.good, id as u32);
            assert_eq!(h.next_probe, now);
            assert!(!h.usable(now, false));
            h.observe(id, 1, 1, 20.0, now);
            assert_eq!(h.good, id as u32, "duplicate round cannot speed recovery");
        }
        let now = t + Duration::from_millis(300);
        h.observe(3, 1, 1, 20.0, now);
        assert_eq!(h.phase, Phase::Recovering);
        assert!(h.usable(now, false));
        assert_eq!(h.next_probe, now + Duration::from_secs(1));
    }
    #[test]
    fn network_change_advances_only_bounded_unadmitted_rechecks() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        h.streak = 5;
        h.observe(1, 0, 1, 0.0, t);
        assert_eq!(h.next_probe, t + Duration::from_secs(2));
        let event = t + Duration::from_millis(100);
        assert!(h.wake_on_network_change(event));
        assert_eq!(h.next_probe, event);
        assert!(!h.admitted, "a network event is not an authenticated proof");

        h.observe(2, 0, 1, 0.0, event);
        h.observe(3, 0, 1, 0.0, event);
        assert_eq!(h.next_probe, event + Duration::from_secs(2));
        assert!(!h.wake_on_network_change(t + Duration::from_millis(200)));
        assert!(h.wake_on_network_change(t + Duration::from_millis(1200)));

        h.admitted = true;
        h.next_probe = t + Duration::from_secs(10);
        assert!(!h.wake_on_network_change(t + Duration::from_secs(3)));
        h.admitted = false;
        h.phase = Phase::Unavailable;
        assert!(!h.wake_on_network_change(t + Duration::from_secs(4)));
    }
    #[test]
    fn network_change_during_probe_rechecks_after_failure_without_overlap() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        h.inflight = true;
        assert!(!h.wake_on_network_change(t + Duration::from_millis(100)));
        assert!(h.inflight, "notification must not start a parallel round");
        assert!(!h.wake_on_network_change(t + Duration::from_millis(150)));
        let completed = t + Duration::from_millis(200);
        h.observe(1, 0, 1, 0.0, completed);
        assert!(!h.inflight);
        assert!(!h.admitted);
        assert_eq!(
            h.next_probe, completed,
            "retry immediately after the stale failure"
        );
        h.observe(1, 1, 1, 0.0, completed);
        assert_eq!(h.good, 0, "duplicate results cannot become proof");
    }
    #[test]
    fn a_changed_route_invalidates_one_old_proof_without_starving_the_replacement() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        let old = CancellationToken::new();
        h.begin_probe(1, old.clone());
        h.wake_on_network_change(t + Duration::from_millis(10));
        assert!(old.is_cancelled());
        assert!(
            h.inflight,
            "the cancelled round retains its slot until it exits"
        );
        h.observe(1, 1, 1, 5.0, t + Duration::from_millis(11));
        assert_eq!(
            h.good, 0,
            "a racing success from the cancelled round is stale"
        );
        assert_eq!(h.last_round, 0);
        assert!(!h.usable(t + Duration::from_millis(11), false));
        h.finish_probe(1);
        let replacement = CancellationToken::new();
        h.begin_probe(2, replacement.clone());
        h.observe(1, 1, 1, 5.0, t + Duration::from_millis(20));
        assert!(
            h.inflight,
            "late cancelled results cannot stop the replacement"
        );
        assert_eq!(h.good, 0);
        for millis in [100, 1200, 2400, 3600] {
            h.wake_on_network_change(t + Duration::from_millis(millis));
            assert!(
                !replacement.is_cancelled(),
                "events must not starve the replacement"
            );
        }
        h.observe(2, 1, 1, 10.0, t + Duration::from_secs(4));
        assert_eq!(h.good, 1);
        let next = CancellationToken::new();
        h.begin_probe(3, next.clone());
        h.wake_on_network_change(t + Duration::from_millis(4010));
        assert!(
            next.is_cancelled(),
            "a later independent round can be refreshed"
        );
    }
    #[test]
    fn route_changes_do_not_cancel_proofs_on_an_admitted_path() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, true, t);
        let proof = CancellationToken::new();
        h.begin_probe(1, proof.clone());
        assert!(!h.wake_on_network_change(t + Duration::from_millis(10)));
        assert!(!proof.is_cancelled());
        assert!(h.usable(t + Duration::from_millis(10), true));
    }
    #[test]
    fn repeated_failed_recovery_checks_back_off_but_first_check_is_fast() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        let mut now = t;
        for (index, delay) in [250, 500, 1000, 2000, 2000].into_iter().enumerate() {
            h.observe((index * 2 + 1) as u64, 0, 1, 0.0, now);
            assert_eq!(h.next_probe, now + Duration::from_millis(delay));
            now += Duration::from_millis(delay);
            h.observe((index * 2 + 2) as u64, 0, 1, 0.0, now);
            assert_eq!(h.phase, Phase::Quarantined);
            assert_eq!(h.next_probe, now);
            assert!(!h.admitted);
        }
        let mut active = FamilyHealth::new(true, true, t);
        active.observe(1, 0, 1, 0.0, t);
        assert_eq!(active.next_probe, t + Duration::from_secs(2));
        assert!(
            active.admitted,
            "one failure must not revoke an established path"
        );
    }
    #[test]
    fn repeated_quarantine_recovers_after_fresh_stable_proofs() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        for i in 0..5 {
            h.quarantine(t + Duration::from_secs(i), "failure");
        }
        for id in 1..=9 {
            let now = t + Duration::from_secs(4 + id);
            h.observe(id, 1, 1, 20.0, now);
            if id < 3 {
                assert!(!h.usable(now, false));
            } else {
                assert!(h.usable(now, false));
            }
        }
        assert!(h.usable(t + Duration::from_secs(13), false));
        assert_eq!(h.phase, Phase::Active);
    }
    #[test]
    fn recovery_needs_independent_rounds_and_stability() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "hard local");
        for id in 1..=3 {
            h.observe(id, 2, 2, 30.0, t + Duration::from_secs(8 + id));
        }
        assert_eq!(h.phase, Phase::Recovering);
        assert!(h.usable(t + Duration::from_secs(11), false));
        h.observe(4, 2, 2, 30.0, t + Duration::from_secs(17));
        assert!(h.usable(t + Duration::from_secs(17), false));
        assert_eq!(h.loss(), 0.0);
        assert_eq!(h.streak, 0);
        assert!(!h.usable(t + Duration::from_secs(43), false));
    }
    #[test]
    fn recovering_path_carries_work_after_three_proofs_and_is_rejected_after_new_failures() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "failure");
        for id in 1..=2 {
            h.observe(id, 1, 1, 20.0, t + Duration::from_secs(id));
            assert!(!h.usable(t + Duration::from_secs(id), false));
        }
        h.observe(3, 1, 1, 20.0, t + Duration::from_secs(3));
        assert_eq!(h.phase, Phase::Recovering);
        assert!(h.usable(t + Duration::from_secs(3), false));
        h.observe(4, 0, 1, 0.0, t + Duration::from_secs(4));
        h.observe(5, 0, 1, 0.0, t + Duration::from_secs(5));
        assert_eq!(h.phase, Phase::Quarantined);
        assert!(!h.usable(t + Duration::from_secs(5), false));
    }
    #[test]
    fn family_states_are_independent() {
        let t = Instant::now();
        let mut v4 = FamilyHealth::new(true, true, t);
        let v6 = FamilyHealth::new(true, true, t);
        v4.quarantine(t, "v4 local error");
        assert!(!v4.usable(t, false));
        assert!(v6.usable(t, false));
    }
    #[test]
    fn hard_failure_invalidates_inflight_without_replaying_or_stalling_recovery() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.inflight = true;
        h.last_round = 10;
        h.quarantine(t, "hard local");
        assert!(!h.inflight);
        h.observe(10, 1, 1, 20.0, t + Duration::from_secs(1));
        assert_eq!(h.good, 0);
        assert_eq!(h.phase, Phase::Quarantined);
        assert!(h.next_probe <= t + Duration::from_secs(8));
        assert!(!h.inflight);
        h.inflight = true;
        h.observe(11, 1, 1, 20.0, t + Duration::from_secs(9));
        assert!(!h.inflight);
        assert_eq!(h.good, 1);
    }
    #[test]
    fn a_hard_failure_invalidates_a_cancelled_result_even_after_a_new_probe_starts() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        let old = CancellationToken::new();
        h.begin_probe(10, old.clone());
        h.quarantine(t, "hard local");
        assert!(old.is_cancelled());
        h.finish_probe(10);
        h.begin_probe(11, CancellationToken::new());
        h.observe(10, 1, 1, 10.0, t + Duration::from_millis(10));
        assert!(h.inflight);
        assert_eq!(h.good, 0);
        h.observe(11, 1, 1, 10.0, t + Duration::from_millis(20));
        assert_eq!(h.good, 1);
    }
    #[test]
    fn interrupted_recovery_restarts_stability_window() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, false, t);
        h.quarantine(t, "hard local");
        for id in 1..=3 {
            h.observe(id, 1, 1, 20.0, t + Duration::from_secs(8 + id));
        }
        assert_eq!(h.phase, Phase::Recovering);
        h.observe(4, 0, 1, 0.0, t + Duration::from_secs(16));
        assert_eq!(h.recovery_since, None);
        for id in 5..=7 {
            h.observe(id, 1, 1, 20.0, t + Duration::from_secs(16 + id - 4));
        }
        assert_eq!(h.phase, Phase::Recovering);
        assert!(h.usable(t + Duration::from_secs(19), false));
        h.observe(8, 1, 1, 20.0, t + Duration::from_secs(25));
        assert!(h.usable(t + Duration::from_secs(25), false));
    }
    #[test]
    fn robust_rtt_and_jitter_ignore_isolated_latency_spikes() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, true, t);
        for (i, rtt) in [20.0, 22.0, 21.0, 1500.0, 19.0, 20.0, 21.0]
            .into_iter()
            .enumerate()
        {
            h.observe(
                (i + 1) as u64,
                1,
                1,
                rtt,
                t + Duration::from_secs(i as u64 + 1),
            );
        }
        assert!(h.rtt() < 30.0, "spike distorted trimmed rtt: {}", h.rtt());
        assert!(
            h.jitter() < 10.0,
            "spike distorted median jitter: {}",
            h.jitter()
        );
    }
    #[test]
    fn median_rtt_and_mad_jitter_resist_double_wifi_spikes() {
        let t = Instant::now();
        let mut h = FamilyHealth::new(true, true, t);
        for (i, rtt) in [25.0, 220.0, 28.0, 240.0, 30.0].into_iter().enumerate() {
            h.observe(
                (i + 1) as u64,
                1,
                1,
                rtt,
                t + Duration::from_secs(i as u64 + 1),
            );
        }
        assert!(
            h.rtt() <= 35.0,
            "double spike skewed median rtt: {}",
            h.rtt()
        );
        assert!(
            h.jitter() <= 10.0,
            "double spike skewed MAD jitter: {}",
            h.jitter()
        );
    }
}
