//! Scrape only aggregates from the same snapshots used by the management API.
use std::fmt::Write;

use serde_json::Value;

fn head(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

fn escape(label: &str) -> String {
    label
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub(super) fn cache(out: &mut String, snapshot: &Value) {
    // The pipeline already accumulates counts through each upper bound, including infinity.
    let age = "warren_cache_stale_age_seconds";
    head(
        out,
        age,
        "histogram",
        "Seconds past expiry of served stale answers.",
    );
    for bucket in snapshot["stale_age"].as_array().unwrap() {
        let le = bucket["le_secs"]
            .as_u64()
            .map_or_else(|| "+Inf".into(), |n| n.to_string());
        let _ = writeln!(out, "{age}_bucket{{le=\"{le}\"}} {}", bucket["count"]);
    }
    let _ = writeln!(out, "{age}_sum {}", snapshot["stale_age_sum_secs"]);
    let _ = writeln!(out, "{age}_count {}", snapshot["stale"]);

    let refresh = "warren_cache_refresh_total";
    head(
        out,
        refresh,
        "counter",
        "Background cache refreshes by outcome.",
    );
    for (result, key) in [("ok", "refresh_ok"), ("failed", "refresh_failed")] {
        let _ = writeln!(out, "{refresh}{{result=\"{result}\"}} {}", snapshot[key]);
    }
    let unused = "warren_cache_predictive_unused_total";
    head(
        out,
        unused,
        "counter",
        "Predictive fills retired without a hit.",
    );
    let _ = writeln!(out, "{unused} {}", snapshot["predictive_unused"]);
}

pub(super) fn retry(out: &mut String, snapshot: &Value) {
    for (key, help) in [
        (
            "suppressed",
            "Retries suppressed during transient failure backoff.",
        ),
        (
            "refresh_deferred",
            "Background refreshes deferred by retry policy.",
        ),
        (
            "fallback_deferred",
            "Fallback attempts deferred by retry policy.",
        ),
    ] {
        let name = format!("warren_retry_{key}_total");
        head(out, &name, "counter", help);
        let _ = writeln!(out, "{name} {}", snapshot[key]);
    }
    let name = "warren_retry_outage";
    head(
        out,
        name,
        "gauge",
        "Whether any public resolver tier reports an outage.",
    );
    let _ = writeln!(out, "{name} {}", u8::from(snapshot["outage"] == true));
}

pub(super) fn upstream(out: &mut String, snapshot: &Value) {
    // Reasons are fixed counter fields, never error messages. These survive mode changes.
    for (name, key, help) in [
        (
            "warren_recursive_failures_total",
            "recursive",
            "Native lookup failures before fallback.",
        ),
        (
            "warren_servfail_total",
            "failures",
            "Upstream-stage SERVFAIL decisions.",
        ),
    ] {
        head(out, name, "counter", help);
        for (reason, count) in snapshot[key].as_object().unwrap() {
            let _ = writeln!(out, "{name}{{reason=\"{}\"}} {count}", escape(reason));
        }
    }

    // Only use the bounded, redacted public endpoint labels supplied by diagnostics.
    let rows: Vec<_> = snapshot["efficiency"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (escape(row["upstream"].as_str().unwrap()), row))
        .collect();
    for (name, key, help) in [
        (
            "warren_upstream_attempts_total",
            "attempts",
            "Forwarder dispatches including cancelled attempts.",
        ),
        (
            "warren_upstream_wins_total",
            "wins",
            "Selected clean forwarder answers.",
        ),
    ] {
        head(out, name, "counter", help);
        for (label, row) in &rows {
            let _ = writeln!(out, "{name}{{upstream=\"{label}\"}} {}", row[key]);
        }
    }
    let latency = "warren_upstream_win_latency_seconds";
    head(
        out,
        latency,
        "gauge",
        "Mean winning exchange duration in seconds (zero without wins).",
    );
    for (label, row) in rows {
        let seconds = row["win_ms"].as_f64().unwrap() / 1000.0;
        let _ = writeln!(out, "{latency}{{upstream=\"{label}\"}} {seconds}");
    }
}
