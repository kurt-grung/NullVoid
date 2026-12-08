#!/bin/bash
# Start the API in the background (for Codespaces postStartCommand)
cd "$(dirname "$0")/.." || exit 1
make api > /tmp/nullvoid-api.log 2>&1 &
echo "API (3001) starting in background. Check the Ports panel."
