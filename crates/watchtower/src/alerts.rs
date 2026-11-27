//! Where alerts go: a line on stdout, a JSON line in the alert file, and, when
//! configured, a webhook POST, at most 20 a minute.

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use watchtower_core::Alert;

const WEBHOOK_PER_MINUTE: usize = 20;

pub struct Alerts {
    file: Option<PathBuf>,
    webhook: Option<String>,
    sent: VecDeque<Instant>,
    /// Don't print to stdout (tests).
    pub quiet: bool,
    /// Every alert emitted, most recent last (tests).
    pub emitted: Vec<Alert>,
}

impl Alerts {
    pub fn new(file: Option<PathBuf>, webhook: &str) -> Alerts {
        let webhook = (!webhook.is_empty()).then(|| webhook.to_string());
        Alerts { file, webhook, sent: VecDeque::new(), quiet: false, emitted: Vec::new() }
    }

    pub fn emit(&mut self, a: &Alert) {
        let time = now_rfc3339();
        let severity = format!("{:?}", a.severity).to_lowercase();
        if !self.quiet {
            println!("{time} [{severity}] {} {}: {}", a.rule, a.watch.as_deref().unwrap_or("-"), a.message);
        }
        let mut line = serde_json::to_value(a).unwrap_or_default();
        line["time"] = time.into();
        if let Some(path) = &self.file {
            let res = std::fs::OpenOptions::new().create(true).append(true).open(path).and_then(|mut f| writeln!(f, "{line}"));
            if let Err(e) = res {
                eprintln!("cannot append to {}: {e}", path.display());
            }
        }
        self.post(&line);
        self.emitted.push(a.clone());
        if self.emitted.len() > 1000 {
            self.emitted.drain(..500);
        }
    }

    fn post(&mut self, line: &serde_json::Value) {
        let Some(url) = &self.webhook else { return };
        let now = Instant::now();
        while self.sent.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
            self.sent.pop_front();
        }
        if self.sent.len() >= WEBHOOK_PER_MINUTE {
            eprintln!("webhook rate limit reached; not posting {}", line["rule"]);
            return;
        }
        self.sent.push_back(now);
        if let Err(e) = ureq::post(url).timeout(Duration::from_secs(5)).send_json(line) {
            eprintln!("webhook POST failed: {e}");
        }
    }
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
