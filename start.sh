#!/bin/bash
# C.I.R.A - start Velociraptor server + local client + CIRA API.
# Usage: ./start.sh [--stop]

set -u

CIRA_DIR="/home/ubuntu/projects/C.I.R.A"
VELO_BIN="${VELOCIRAPTOR_BINARY:-/home/ubuntu/velociraptor}"
VELO_DIR="$CIRA_DIR/velo"
VELO_SRV_CFG="$VELO_DIR/server.config.yaml"
VELO_CLI_CFG="$VELO_DIR/client.config.yaml"

API_LOG="/tmp/cira_api.log"
VELO_SRV_LOG="$VELO_DIR/server.stderr"
VELO_CLI_LOG="$VELO_DIR/client.stderr"

stop_all() {
  echo "Stopping existing processes..."
  pkill -f "python.*api.py" 2>/dev/null
  pkill -f "velociraptor"   2>/dev/null
  sleep 1
  pkill -9 -f "python.*api.py" 2>/dev/null
  pkill -9 -f "velociraptor"   2>/dev/null
  echo "  done."
}

if [[ "${1:-}" == "--stop" ]]; then
  stop_all; exit 0
fi

stop_all

if [[ ! -x "$VELO_BIN" ]]; then
  echo "ERROR: Velociraptor binary not found at $VELO_BIN"
  echo "  Set VELOCIRAPTOR_BINARY in .env or download from"
  echo "  https://github.com/Velocidex/velociraptor/releases/latest"
  exit 1
fi
if [[ ! -f "$VELO_SRV_CFG" || ! -f "$VELO_CLI_CFG" ]]; then
  echo "ERROR: missing $VELO_SRV_CFG or $VELO_CLI_CFG"
  echo "  See velo/README.md for one-time setup."
  exit 1
fi

echo
echo "Starting Velociraptor server..."
nohup "$VELO_BIN" --config "$VELO_SRV_CFG" frontend > "$VELO_DIR/server.stdout" 2> "$VELO_SRV_LOG" &
echo "  server PID $!  logs: $VELO_SRV_LOG"
sleep 3

echo "Starting Velociraptor client (this host enrolls itself)..."
nohup "$VELO_BIN" --config "$VELO_CLI_CFG" client > "$VELO_DIR/client.stdout" 2> "$VELO_CLI_LOG" &
echo "  client PID $!  logs: $VELO_CLI_LOG"
sleep 2

echo "Starting C.I.R.A API..."
cd "$CIRA_DIR"
source venv/bin/activate
nohup python api.py >> "$API_LOG" 2>&1 &
echo "  api    PID $!  logs: $API_LOG"
sleep 1

echo
echo "  Dashboard       : http://localhost:5000"
echo "  Velociraptor GUI: https://localhost:8889/app/index.html  (cira / dianayakimov)"
echo "  Stop everything : ./start.sh --stop"
echo
