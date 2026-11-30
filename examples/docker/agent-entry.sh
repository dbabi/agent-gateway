#!/bin/sh
# Inside a --network none container: loopback forwarders to the gateway's sockets, then the agent's command.
set -eu
agent-gateway forward -listen 127.0.0.1:18120 -to unix:/run/agent-gateway/gw.sock 2>/dev/null &
agent-gateway forward -listen 127.0.0.1:18121 -to unix:/run/agent-gateway/proxy.sock 2>/dev/null &
export ANTHROPIC_BASE_URL=http://127.0.0.1:18120/anthropic
export HTTPS_PROXY="http://agent:${ANTHROPIC_API_KEY}@127.0.0.1:18121"
export NO_PROXY=127.0.0.1,localhost CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_UPDATES=1
sleep 0.2
exec "$@"
