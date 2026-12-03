//! Stable key=value event logging.
use std::{io::Write, sync::Mutex};
pub struct Logger {
    component: String,
    output: Mutex<Box<dyn Write + Send>>,
}
fn value(s: &str) -> String {
    if s.is_empty() {
        "\"\"".into()
    } else if s
        .chars()
        .any(|c| matches!(c, ' ' | '\t' | '"' | '=' | '\n' | '\r'))
    {
        format!("\"{}\"", s.replace('"', "'").replace(['\n', '\r'], " "))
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoting_is_one_line() {
        assert_eq!(value("x=\"a\"\nb\rc"), "\"x='a' b c\"");
    }
}
