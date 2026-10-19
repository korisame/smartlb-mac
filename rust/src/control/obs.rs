//! Stable key=value event logging and bounded-window counters.
use std::{collections::BTreeMap, io::Write, sync::Mutex, time::Instant};
pub struct Logger {
    component: String,
    output: Mutex<Box<dyn Write + Send>>,
}
fn value(s: &str) -> String {
    if s.is_empty() {
        "\"\"".into()
    } else if s
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '"' | '=' | '\n'))
    {
        format!("\"{}\"", s.replace('"', "'").replace('\n', " "))
    } else {
        s.into()
    }
}
impl Logger {
    pub fn new(output: Box<dyn Write + Send>, component: &str) -> Self {
        Self {
            component: component.into(),
            output: Mutex::new(output),
        }
    }
    pub fn event(&self, name: &str, fields: &[(&str, String)]) {
        let mut line = format!(
            "{} {} ev={}",
            chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false),
            self.component,
            name
        );
        for (k, v) in fields {
            line.push_str(&format!(" {k}={}", value(v)));
        }
        line.push('\n');
        let _ = self
            .output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_all(line.as_bytes());
    }
}
struct State {
    since: Instant,
    conns: u64,
    fails: u64,
    blocked: u64,
    failover: u64,
    dns: u64,
    ifaces: BTreeMap<String, u64>,
    classes: BTreeMap<String, u64>,
    blocks: BTreeMap<String, u64>,
}
pub struct Counters(Mutex<State>);
impl Default for Counters {
    fn default() -> Self {
        Self(Mutex::new(State {
            since: Instant::now(),
            conns: 0,
            fails: 0,
            blocked: 0,
            failover: 0,
            dns: 0,
            ifaces: BTreeMap::new(),
            classes: BTreeMap::new(),
            blocks: BTreeMap::new(),
        }))
    }
}
fn pairs(m: &BTreeMap<String, u64>) -> String {
    let mut v: Vec<_> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    v.iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(",")
}
impl Counters {
    pub fn conn(&self, interface: &str) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.conns += 1;
        *s.ifaces.entry(interface.into()).or_default() += 1;
    }
    pub fn fail(&self, class: &str) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.fails += 1;
        *s.classes.entry(class.into()).or_default() += 1;
    }
    pub fn blocked(&self, class: &str) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.blocked += 1;
        *s.blocks.entry(class.into()).or_default() += 1;
    }
    pub fn failover(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).failover += 1;
    }
    pub fn dns_fallback(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).dns += 1;
    }
    pub fn drain(&self) -> (Vec<(&'static str, String)>, bool) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let active = s.conns + s.fails + s.blocked + s.failover + s.dns > 0;
        let mut fields = vec![
            ("window", format!("{:.0}s", s.since.elapsed().as_secs_f64())),
            ("conns", s.conns.to_string()),
            ("fails", s.fails.to_string()),
            ("blocked", s.blocked.to_string()),
            ("failover", s.failover.to_string()),
            ("dns_fallback", s.dns.to_string()),
        ];
        for (key, m) in [
            ("by_iface", &s.ifaces),
            ("by_class", &s.classes),
            ("by_block", &s.blocks),
        ] {
            if !m.is_empty() {
                fields.push((key, pairs(m)));
            }
        }
        *s = State {
            since: Instant::now(),
            conns: 0,
            fails: 0,
            blocked: 0,
            failover: 0,
            dns: 0,
            ifaces: BTreeMap::new(),
            classes: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        (fields, active)
    }
}
pub fn class(err: Option<&std::io::Error>) -> &'static str {
    let Some(e) = err else {
        return "ok";
    };
    let msg = e.to_string();
    if msg.contains("DNS sinkhole") {
        return "dns_sinkhole";
    }
    match e.raw_os_error() {
        Some(libc::ECONNREFUSED) => "tcp_refused",
        Some(libc::ECONNRESET) => "tcp_reset",
        Some(libc::ENETUNREACH | libc::ENETDOWN) => "net_unreach",
        Some(libc::EHOSTUNREACH) => "host_unreach",
        Some(libc::EADDRNOTAVAIL) => "addr_unavail",
        _ => {
            if e.kind() == std::io::ErrorKind::TimedOut || msg.contains("i/o timeout") {
                "tcp_timeout"
            } else if msg.contains("context deadline exceeded") {
                "deadline"
            } else if msg.contains("no such host") {
                "dns_nxdomain"
            } else {
                "other"
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_separate_blocks_drain_and_rank() {
        let c = Counters::default();
        c.conn("wifi");
        c.conn("usb");
        c.conn("usb");
        c.blocked("sinkhole");
        c.fail("tcp");
        let (f, a) = c.drain();
        assert!(a);
        assert_eq!(
            f.iter().find(|f| f.0 == "by_iface").unwrap().1,
            "usb:2,wifi:1"
        );
        assert_eq!(f.iter().find(|f| f.0 == "fails").unwrap().1, "1");
        assert!(!c.drain().1);
    }
    #[test]
    fn quoting_is_one_line() {
        assert_eq!(value("x=\"a\"\nb"), "\"x='a' b\"");
    }
}
