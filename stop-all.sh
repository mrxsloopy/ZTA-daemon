#!/usr/bin/env bash
tmux kill-session -t zta 2>/dev/null || true
pkill -f 'target/debug/zta-' 2>/dev/null || true
echo "ZTA stand stopped!"
