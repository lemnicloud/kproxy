//! Fixed-size series only. No host, path, bucket or service labels.
use arc_swap::ArcSwapOption;
use std::{
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};
const BOUNDS_MS: [u64; 10] = [1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000];
#[derive(Default)]
pub struct Metrics {
    pub active: AtomicUsize,
    pub upstream_connections: AtomicUsize,
    pub quic_connections: AtomicUsize,
    pub failures: AtomicU64,
    pub retries: AtomicU64,
    pub connected: AtomicBool,
    pub last_snapshot: ArcSwapOption<Instant>,
    pub s3_in: AtomicU64,
    pub s3_out: AtomicU64,
    statuses: [AtomicU64; 6],
    latency: [AtomicU64; BOUNDS_MS.len() + 1],
    micros: AtomicU64,
}
impl Metrics {
    pub fn observe(&self, status: u16, elapsed: Duration) {
        let class = usize::from(status / 100);
        self.statuses[if class < 6 { class } else { 0 }].fetch_add(1, Relaxed);
        let index = BOUNDS_MS.partition_point(|ms| Duration::from_millis(*ms) < elapsed);
        self.latency[index].fetch_add(1, Relaxed);
        self.micros.fetch_add(elapsed.as_micros() as u64, Relaxed);
    }
    fn render(&self, out: &mut String) {
        for (name, value) in [
            ("upstream_connect_failures", self.failures.load(Relaxed)),
            ("upstream_retries", self.retries.load(Relaxed)),
            ("s3_request_body_bytes", self.s3_in.load(Relaxed)),
            ("s3_response_body_bytes", self.s3_out.load(Relaxed)),
        ] {
            counter(out, name, value)
        }
        gauge(out, "active_requests", self.active.load(Relaxed));
        gauge(
            out,
            "active_upstream_connections",
            self.upstream_connections.load(Relaxed),
        );
        gauge(
            out,
            "active_http3_connections",
            self.quic_connections.load(Relaxed),
        );
        gauge(out, "control_connected", self.connected.load(Relaxed) as u8);
        if let Some(at) = self.last_snapshot.load().as_ref() {
            gauge(out, "snapshot_age_seconds", at.elapsed().as_secs_f64());
        }
        out.push_str("# TYPE kproxy_responses_total counter\n");
        for (label, count) in ["unknown", "1xx", "2xx", "3xx", "4xx", "5xx"]
            .iter()
            .zip(&self.statuses)
        {
            writeln!(
                out,
                "kproxy_responses_total{{class=\"{label}\"}} {}",
                count.load(Relaxed)
            )
            .unwrap();
        }
        let name = "kproxy_request_duration_seconds";
        writeln!(out, "# TYPE {name} histogram").unwrap();
        let mut count = 0;
        for (i, bucket) in self.latency.iter().enumerate() {
            count += bucket.load(Relaxed);
            let le = BOUNDS_MS
                .get(i)
                .map(|n| (*n as f64 / 1000.).to_string())
                .unwrap_or_else(|| "+Inf".into());
            writeln!(out, "{name}_bucket{{le=\"{le}\"}} {count}").unwrap();
        }
        writeln!(
            out,
            "{name}_count {count}\n{name}_sum {}",
            self.micros.load(Relaxed) as f64 / 1e6
        )
        .unwrap();
    }
}
fn counter(out: &mut String, name: &str, value: u64) {
    writeln!(
        out,
        "# TYPE kproxy_{name}_total counter\nkproxy_{name}_total {value}"
    )
    .unwrap();
}
fn gauge(out: &mut String, name: &str, value: impl std::fmt::Display) {
    writeln!(out, "# TYPE kproxy_{name} gauge\nkproxy_{name} {value}").unwrap();
}
pub fn render(state: &crate::state::State, ready: bool, quic: bool, storage_ready: bool) -> String {
    let mut out = String::new();
    counter(&mut out, "requests", state.requests.load(Relaxed) as u64);
    gauge(&mut out, "ready", ready as u8);
    gauge(&mut out, "http3_ready", quic as u8);
    gauge(&mut out, "storage_ready", storage_ready as u8);
    state.metrics.render(&mut out);
    if let Some(log) = &state.access_log {
        gauge(&mut out, "log_queue_records", log.queued());
        gauge(&mut out, "log_queue_bytes", log.bytes());
        gauge(
            &mut out,
            "log_queue_capacity_records",
            crate::access_log::RECORDS,
        );
        gauge(
            &mut out,
            "log_queue_capacity_bytes",
            crate::access_log::BYTES,
        );
        counter(&mut out, "log_dropped", log.dropped.load(Relaxed));
        counter(&mut out, "log_write_errors", log.write_errors.load(Relaxed));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn histogram_is_cumulative_and_inclusive() {
        let m = Metrics::default();
        m.observe(204, Duration::from_millis(5));
        m.observe(503, Duration::from_secs(9));
        let mut out = String::new();
        m.render(&mut out);
        for sample in [
            "bucket{le=\"0.001\"} 0",
            "bucket{le=\"0.005\"} 1",
            "bucket{le=\"+Inf\"} 2",
            "seconds_count 2",
            "seconds_sum 9.005",
            "class=\"2xx\"} 1",
            "class=\"5xx\"} 1",
        ] {
            assert!(out.contains(sample), "{out}")
        }
    }
}
