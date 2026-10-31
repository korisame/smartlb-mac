use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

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
    pub last_probe_error: String,
    pub last_checked: Option<Instant>,
    pub last_proof: Option<Instant>,
    pub next_probe: Instant,
    pub until: Option<Instant>,
    pub inflight: bool,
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
            last_probe_error: String::new(),
            last_checked: fixture.then_some(now),
            last_proof: fixture.then_some(now),
            next_probe: now,
            until: None,
            inflight: false,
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
        self.inflight = false;
        self.streak = (self.streak + 1).min(5);
        // Keep recovery evidence strict, but do not wait through exponential
        // quarantine timers before testing whether the connection has returned.
        self.until = Some(now);
        self.next_probe = now + Duration::from_secs(1);
        self.phase = Phase::Quarantined;
        self.reason = reason.into();
        self.admitted = false;
        self.good = 0;
        self.bad = 0;
        self.recovery_since = None;
    }
    /// No alternate path exists: keep monitoring, but do not quarantine the
    /// user's last interface. An unproven path is still not admitted to SOCKS.
    pub fn protect_last_path(&mut self, now: Instant) {
        if self.phase == Phase::Quarantined {
            self.phase = Phase::Suspect;
            self.reason = "only connection; monitoring without quarantine".into();
            self.until = None;
            self.next_probe = now + Duration::from_secs(1);
            self.bad = 0;
        }
    }
    /// The caller assigns one ID at actual dispatch. Cached, duplicate and old
    /// results can never affect evidence, including failures.
    pub fn observe(
        &mut self,
        id: u64,
        successes: usize,
        total: usize,
        latency_ms: f64,
        now: Instant,
    ) {
        if total == 0 || id <= self.last_round {
            return;
        }
        self.inflight = false;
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
            self.next_probe = now + Duration::from_secs(2);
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
        self.next_probe =
            now + Duration::from_secs(if self.phase == Phase::Active { 5 } else { 1 });
        if self.phase == Phase::Active {
            self.reason = "fresh authenticated payload proofs".into();
            return;
        }
        if self.good < 3 {
            self.reason = format!("independent authenticated proofs {}/3", self.good);
            return;
        }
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
    pub fn rtt(&self) -> f64 {
        let values: Vec<_> = self
            .samples
            .iter()
            .filter(|(ok, _)| *ok)
            .map(|(_, rtt)| *rtt)
            .collect();
        if values.is_empty() {
            0.0
        } else {
            values.iter().sum::<f64>() / values.len() as f64
        }
    }
    pub fn jitter(&self) -> f64 {
        let mut previous = None;
        let mut sum = 0.0;
        let mut n = 0;
        for (_, rtt) in self.samples.iter().filter(|(ok, _)| *ok) {
            if let Some(prev) = previous {
                sum += f64::abs(*rtt - prev);
                n += 1;
            }
            previous = Some(*rtt);
        }
        if n > 0 { sum / n as f64 } else { 0.0 }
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
}
