#!/usr/bin/env bash
# docker.sh TREE: scripts/docker-quickstart.sh's key check in TREE, a copy of the repo, as the review of #14 ran it:
# with a fake docker on PATH. `docker run ... mint` mints a key with TREE's own agent-gateway, and the agent's Claude
# Code prints it in an error line. MODE twofiles has docker logs print it too; cpfail has the docker cp of
# upstream.jsonl fail, as when the stand-in never wrote its log; clean prints it nowhere and answers every probe as it
# should. Each run lists the files the script left and, for each, how many of its lines hold the session key; no key
# is printed. Nothing listens and nothing leaves this machine; fake keys only; the scratch dirs are removed, and the
# copy of the sources the script leaves in /tmp/agent-gateway-src.XXXXXX too.
set -u
tree=$(cd "$1" && pwd)
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct GOFLAGS=-buildvcs=false
scratch=$(mktemp -d /tmp/agent-gateway-fix-key-scrub.XXXXXX)
mkdir -p "$scratch/docker" "$scratch/state"
(cd "$tree" && go build -o "$scratch/agent-gateway" ./cmd/agent-gateway) || exit 1
cat >"$scratch/docker/docker" <<EOF
#!/usr/bin/env bash
# a fake docker for scripts/docker-quickstart.sh: MODE is twofiles, cpfail or clean
state=$scratch/state
case \$1 in
info | rm | volume) exit 0 ;;
build) echo "\${!#}" >>"\$state/builds"; exit 0 ;;
image) echo 1000; exit 0 ;;
logs) if [ "\$MODE" = twofiles ]; then echo "gateway: refused key \$(cat "\$state/session.key")"; else echo "gateway: serving"; fi; exit 0 ;;
cp)
  case \$2 in
  *upstream.jsonl) [ "\$MODE" = cpfail ] && { echo "Error response from daemon: Could not find the file \${2#*:} in container \${2%%:*}" >&2; exit 1; }
    echo '{"vendor":"anthropic","method":"POST","path":"/v1/messages","auth":"ok:00000000"}' >"\$3" ;;
  *) echo '{"type":"connect_end","entry":"registry.test:18129","up":10,"down":10}' >"\$3" ;;
  esac
  exit 0 ;;
run)
  [ "\$2" = -d ] && { echo 0123abcd; exit 0; }
  key=
  for a in "\$@"; do case \$a in ANTHROPIC_API_KEY=*) key=\${a#*=} ;; esac; done
  case " \$* " in
  *" agent-gateway-agent claude "*) if [ "\$MODE" = clean ]; then echo "fake upstream reply"; exit 0; fi
    echo "API error: key \$key refused"; exit 1 ;;
  *" agent-gateway-agent sh "*)
    printf '%s\n' "== TLS in a tunnel to the allowlisted stand-in (it names the host, so it passes; the stand-in is not TLS):" "200 000" \\
      "== plain HTTP in a tunnel to the allowlisted stand-in (not TLS, so refused):" "200 403" "== a host not on the list:" "403 000" \\
      "== an LLM vendor through the proxy:" "403 000" "== the proxy with no session key:" "407 000" \\
      "== straight out, no proxy (the container has no network):" 000 "curl exit 6" "== the session key in a prompt (a canary):" 403 \\
      "== a URL image:" 403
    exit 0 ;;
  *" mint "*) "$scratch/agent-gateway" mint | tee "\$state/session.key"; exit 0 ;;
  *" check "*) echo "config ok"; exit 0 ;;
  *" busybox:1.36 "*) cat >/dev/null; exit 0 ;;
  *" version "*) echo "agent-gateway fake"; exit 0 ;;
  esac ;;
esac
echo "fake docker: \$* is not faked" >&2; exit 2
EOF
chmod +x "$scratch/docker/docker"

# left DIR: each file left in DIR, and the lines in it that hold the session key
left() {
  local f
  for f in "$1"/*; do
    [ -e "$f" ] || continue
    echo "  left: $(basename "$f"), lines with the session key: $(grep -cF -f "$scratch/state/session.key" "$f")"
  done
}

echo "# Apple M5 Pro, $(go version | cut -d' ' -f3-), /bin/bash $BASH_VERSION"
for mode in twofiles cpfail clean; do
  echo
  echo "## scripts/docker-quickstart.sh with a fake docker, MODE=$mode"
  out="$scratch/out-$mode"
  rm -f "$scratch/state/builds"
  (MODE=$mode PATH="$scratch/docker:$PATH" bash "$tree/scripts/docker-quickstart.sh" "$out" 2>&1) | sed "s#$scratch#\$SCRATCH#g"
  echo "  exit ${PIPESTATUS[0]}"
  left "$out"
  # the script leaves its copy of the sources, with the run's gw.json, in /tmp/agent-gateway-src.XXXXXX
  src=$(head -1 "$scratch/state/builds" 2>/dev/null)
  case $src in /tmp/agent-gateway-src.*) rm -rf "$src" ;; esac
done
rm -rf "$scratch"
