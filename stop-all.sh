#!/usr/bin/env bash
tmux kill-session -t zta 2>/dev/null || true
pkill -f 'target/(debug|release)/zta-' 2>/dev/null || true
rm -f logs/*.log
echo "ZTA stand stopped!"
