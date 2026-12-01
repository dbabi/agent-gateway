# run.sh: run the sh blocks of README.md's Quickstart, part "A first reply", verbatim and in order, in one shell
# session, and time each one. It writes a transcript: each block's commands, their output, and the time since the first
# command. It works in zsh and bash, so it shows the steps work in both:
#
#   zsh -f run.sh README.md <empty work dir> <transcript> [sed expression for each block]
#   bash run.sh README.md <empty work dir> <transcript> [sed expression for each block]
#
# Run it under env -i with a fresh GOCACHE, GOPROXY=off and GOTOOLCHAIN=local, so the build starts cold and can fetch
# nothing. Every path argument is absolute.
qs_now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
qs_sub() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", a - b }'; }
qs_readme=$1 qs_work=$2 qs_out=$3 qs_edit=${4:-}
if [ ! -f "$qs_readme" ] || [ ! -d "$qs_work" ] || [ -z "$qs_out" ]; then
  echo "usage: run.sh README.md <empty work dir> <transcript> [sed expression]" >&2
  exit 2
fi
qs_blocks=$qs_work/.quickstart-blocks
mkdir -p "$qs_blocks" || exit 1
# only the part "### A first reply"; a block inside a list item is indented, so strip the fence's indent from each line,
# as a Markdown renderer does
awk -v dir="$qs_blocks" '
  /^##+ / { q = ($0 ~ /^### A first reply/); next }
  q && /^ *```sh$/ { n++; match($0, /^ */); ind = RLENGTH; f = sprintf("%s/%02d.sh", dir, n); inb = 1; next }
  inb && /^ *```$/ { inb = 0; close(f); next }
  inb { l = $0; for (i = 0; i < ind && substr(l, 1, 1) == " "; i++) l = substr(l, 2); print l > f }
' "$qs_readme"
set -- "$qs_blocks"/*.sh
[ -f "$1" ] || { echo "no sh blocks under '### A first reply' in $qs_readme" >&2; exit 1; }
if [ -n "$qs_edit" ]; then for qs_f in "$@"; do sed -i '' -e "$qs_edit" "$qs_f"; done; fi

exec >"$qs_out" 2>&1
echo "# Quickstart run $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# The sh blocks of README.md's Quickstart, part \"A first reply\", run verbatim and in order in one shell, from an empty dir."
[ -n "$qs_edit" ] && printf '# Each block was edited first with: sed -e %s\n' "'$qs_edit'"
echo "# machine: $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m), $(sw_vers -productName 2>/dev/null) $(sw_vers -productVersion 2>/dev/null), $(sysctl -n hw.ncpu 2>/dev/null) CPUs"
echo "# load before:$(uptime | sed 's/.*load average[s]*://')"
echo "# shell: ${ZSH_VERSION:+zsh $ZSH_VERSION}${BASH_VERSION:+bash $BASH_VERSION}; $(go version); $(git --version); $(curl --version | head -1 | cut -d' ' -f1-2)"
echo "# env: GOCACHE=${GOCACHE:-unset} (empty at start), GOPROXY=${GOPROXY:-unset}, GOTOOLCHAIN=${GOTOOLCHAIN:-unset}"
cd "$qs_work" || exit 1
qs_t0=$(qs_now) qs_first='' qs_i=0
for qs_f in "$@"; do
  qs_i=$((qs_i + 1))
  printf '\n## step %d\n' "$qs_i"
  sed 's/^/$ /' "$qs_f"
  qs_s=$(qs_now)
  # shellcheck disable=SC1090 # each block of the README, in turn
  . "$qs_f"
  qs_e=$(qs_now)
  if [ -z "$qs_first" ] && grep -q 'agent-gateway fake upstream reply' "$qs_out"; then qs_first=$(qs_sub "$qs_e" "$qs_t0"); fi
  printf -- '-- step %d took %s s; %s s since the first command\n' "$qs_i" "$(qs_sub "$qs_e" "$qs_s")" "$(qs_sub "$qs_e" "$qs_t0")"
done
qs_total=$(qs_sub "$qs_e" "$qs_t0")
# the last step stops both processes, and the gateway drains for up to 10 s; if one still runs after 12 s, say so and
# stop it (these PIDs are this run's own)
for qs_pid in "${GATEWAY:-}" "${UPSTREAM:-}"; do
  [ -n "$qs_pid" ] || continue
  qs_n=0
  while kill -0 "$qs_pid" 2>/dev/null && [ $qs_n -lt 120 ]; do sleep 0.1; qs_n=$((qs_n + 1)); done
  if kill -0 "$qs_pid" 2>/dev/null; then echo "NOTE: process $qs_pid still ran 12 s after the last step; stopped it"; kill "$qs_pid"; fi
done
wait
printf '\n## summary\n'
if [ -n "$qs_first" ]; then echo "first reply through the gateway: $qs_first s after the first command"; else echo "first reply: none"; fi
echo "all steps: $qs_total s"
echo "commit: $(git rev-parse HEAD 2>/dev/null)"
printf "%s\n" "the audit log's last record, after the stop: $(tail -n 1 .run/audit.jsonl 2>/dev/null)"
echo "the stand-in's log: $(grep -c . .run/upstream.jsonl 2>/dev/null) request(s)"
echo "load after:$(uptime | sed 's/.*load average[s]*://')"
# no minted key in the transcript
if [ -n "${SESSION:-}" ] && grep -qF -- "$SESSION" "$qs_out"; then echo "FAIL: the transcript holds the session key"; exit 1; fi
echo "the session key is not in this transcript"
