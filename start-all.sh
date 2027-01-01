#!/usr/bin/env bash
# One command demo stand: PDP + PEP + honeypot + SIEM + portal
set -euo pipefail

# --- Data verification ---
FP=$(cat lab/certs/pep.fp) || { echo "create lab/certs/pep.fp with pep fingerprint" >&2; exit 1; }

grep -q "zta.admin-panel" /etc/hosts || \
  echo "WARN: add in /etc/hosts: 127.0.0.1 zta.admin-panel"

mkdir -p logs lab/siem lab/honeypot/log
# truncate
: > lab/siem/events.jsonl
: > lab/honeypot/log/honeypot.jsonl

# --- Build ---
cargo build --release

# --- Launch: one tmux session ---
tmux new-session -d -s zta -n daemon
tmux send-keys -t zta:daemon \
  "./target/release/zta-daemon --config daemon.toml --crl lab/certs/crl.txt \
   --trusted-pep '$FP' --crl-max-stale 5 2>&1 | tee logs/daemon.log" Enter

tmux new-window -t zta -n pep
tmux send-keys -t zta:pep \
  "./target/release/zta-pep 2>&1 | tee logs/pep.log" Enter

tmux new-window -t zta -n honeypot
tmux send-keys -t zta:honeypot \
  "./target/release/zta-honeypot 2>&1 | tee logs/honeypot.log" Enter

tmux new-window -t zta -n siem
tmux send-keys -t zta:siem \
  "./target/release/zta-siem 2>&1 | tee logs/siem.log" Enter

tmux new-window -t zta -n portal
tmux send-keys -t zta:portal \
  "python3 -m http.server 8080 --bind 127.0.0.1 --directory lab/www 2>&1 | tee logs/portal.log" Enter

echo "ZTA stand is up. Attach: tmux attach -t zta | SIEM: http://127.0.0.1:8081"
