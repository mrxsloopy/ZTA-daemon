#![warn(clippy::pedantic)]
use axum::{Router, extract::State, response::Html, routing::get};
use clap::Parser;
use serde_json::Value;
use std::fmt::Write;
use std::{error::Error, net::SocketAddr, path::{Path, PathBuf}};

#[derive(Parser, Debug)]
#[command(name = "ZTA SIEM node")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// The address and port on which the SIEM UI will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8081")]
    bind: SocketAddr,

    /// Path to PDP JSONL events
    #[arg(long, value_name = "events.jsonl", default_value = "lab/siem/events.jsonl")]
    pdp_log: PathBuf,

    /// Path to Honeypot JSONL events
    #[arg(long, value_name = "honeypot.jsonl", default_value = "lab/honeypot/log/honeypot.jsonl")]
    honeypot_log: PathBuf,
}

// --- PDP verdicts and honeypot tripwires ---
#[derive(Clone)]
struct AppState {
    pdp_log: PathBuf,
    honeypot_log: PathBuf,
}

// --- Unified view over PDP + honeypot events ---
struct Row {
    ts: u64,
    source: &'static str,
    summary: String,
    alert: bool,
}

/// XSS protection
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Two different sources -> a single Row model; poor normalization via Value
async fn read_rows(pdp_log: &Path, honeypot_log: &Path) -> Vec<Row> {
    // Reading two files
    let pdp_raw = tokio::fs::read_to_string(pdp_log).await.unwrap_or_default();
    let honeypot_raw = tokio::fs::read_to_string(honeypot_log)
        .await
        .unwrap_or_default();

    // Empty Vec (storage)
    let mut rows: Vec<Row> = Vec::new();

    // Parse PDP rows (pdp_log)
    for line in pdp_raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = v["ts"].as_u64().unwrap_or(0);
        let event = v["event"].as_str().unwrap_or("-");
        let verdict = v["verdict"].as_str().unwrap_or("-");
        let subject = v["subject"].as_str().unwrap_or("-");
        let resource = v["resource"].as_str().unwrap_or("-");

        rows.push(Row {
            ts,
            source: "PDP",
            summary: format!("{event}:{verdict} | subject={subject} | target={resource}"), // what it will look like
            alert: verdict == "redirect",
        });
    }

    // Parse Honeypot rows (honeypot_log)
    for line in honeypot_raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = v["ts"].as_u64().unwrap_or(0);
        let ip = v["ip"].as_str().unwrap_or("-");
        let method = v["method"].as_str().unwrap_or("-");
        let path = v["path"].as_str().unwrap_or("-");
        let note = v["note"].as_str().unwrap_or("-");

        rows.push(Row {
            ts,
            source: "HONEYPOT",
            summary: format!("{ip} | {method} | {path} | {note}"), // what it will look like
            alert: note.starts_with("creds:") || note.starts_with("canary download"),
        });
    }

    // sort in descending order by timestamp
    rows.sort_by_key(|a| std::cmp::Reverse(a.ts));
    rows
}

// --- Handlers ---
/// Reads logs on every request and render a minimal HTML event table
async fn index(State(state): State<AppState>) -> Html<String> {
    let rows = read_rows(&state.pdp_log, &state.honeypot_log).await;
    let count = rows.len();

    let mut tbody = String::new();
    for row in &rows {
        let class = if row.alert { " class=\"alert\"" } else { "" };
        let _ = writeln!(
            tbody,
            "<tr{class}><td>{}</td><td>{}</td><td>{}</td></tr>",
            row.ts,
            row.source,
            esc(&row.summary),
        );
    }

    if rows.is_empty() {
        let _ = writeln!(tbody, "<tr><td colspan=\"3\">No events yet.</td></tr>");
    }

    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="10">
  <title>ZTA-SIEM</title>
  <style>
    body {{ font-family: monospace; margin: 20px; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #888; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #eee; }}
    tr.alert {{ background: #ffd6d6; color: #7a0000; }}
  </style>
</head>
<body>
  <h2>ZTA-SIEM — Unified Event Log ({count} events)</h2>
  <table>
    <thead>
      <tr><th>TS</th><th>SOURCE</th><th>SUMMARY</th></tr>
    </thead>
    <tbody>
      {tbody}
    </tbody>
  </table>
</body>
</html>"#
    ))
}

// --- Router builder ---
fn build_router(state: AppState) -> Router {
    Router::new().route("/", get(index)).with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    println!("SIEM listening on http://{}", args.bind);

    // Enable <SocketAddr> so handlers can log peer ip
    axum::serve(
        listener,
        build_router(AppState {
            pdp_log: args.pdp_log,
            honeypot_log: args.honeypot_log,
        })
    )
    .await?;
    Ok(())
}
