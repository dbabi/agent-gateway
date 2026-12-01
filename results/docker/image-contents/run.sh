#!/usr/bin/env bash
# run.sh REPO: no Docker here (the build would pull golang:1.26 from Docker Hub), so two things that need none:
#   1. both binaries built as the Dockerfile builds them, for linux/arm64 and linux/amd64: their on-disk bytes
#   2. CI's image-contents check, run on tar listings of two trees that hold the old and new final stages' paths, with
#      the arm64 binaries in them and an empty stand-in for the CA bundle: not the image, only the check's logic
# The image's own files come from CI's docker job (step image contents), and both images' sizes from the next run of
# scripts/docker-quickstart.sh in the Lima VM (build.txt).
#   TMPDIR=/tmp/agent-gateway-fix-69 bash results/docker/image-contents/run.sh "$PWD" > results/docker/image-contents/run.txt
set -u
repo=$1
export PATH="$HOME/sdk/go1.26.11/bin:$PATH" GOPROXY=direct GOFLAGS=-buildvcs=false
scratch=$(mktemp -d "${TMPDIR:-/tmp}/agent-gateway-image-contents.XXXXXX")
echo "# Apple M5 Pro, $(go version | cut -d' ' -f3-); the Dockerfile builds with golang:1.26, the newest 1.26 at build time"
echo
echo "## 1. CGO_ENABLED=0 GOOS=linux GOARCH=<arch> go build -trimpath -ldflags \"-s -w\" -o <bin> ./cmd/<bin>"
for arch in arm64 amd64; do
  for bin in agent-gateway fake-upstream; do
    (cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "$scratch/$arch/$bin" "./cmd/$bin") || exit 1
  done
  a=$(wc -c <"$scratch/$arch/agent-gateway") f=$(wc -c <"$scratch/$arch/fake-upstream")
  printf 'linux/%s: agent-gateway %d bytes, fake-upstream %d bytes, both %d bytes\n' "$arch" "$a" "$f" $((a + f))
done
echo
echo "## 2. the check from .github/workflows/ci.yml (job docker, step image contents), on tar listings"
check() { # the step's last two lines, under bash -e as GitHub runs a step
  bash -e -c "grep -q 'usr/local/bin/agent-gateway\$' files.txt
if grep fake-upstream files.txt; then echo \"the gateway image holds fake-upstream\"; exit 1; fi"
}
for stage in old new; do
  t="$scratch/$stage"
  mkdir -p "$t/etc/ssl/certs" "$t/usr/local/bin" "$t/run/agent-gateway" "$t/var/lib/agent-gateway"
  : >"$t/etc/ssl/certs/ca-certificates.crt"
  cp "$scratch/arm64/agent-gateway" "$t/usr/local/bin/"
  if [ $stage = old ]; then cp "$scratch/arm64/fake-upstream" "$t/usr/local/bin/"; fi
  echo "### the $stage final stage's paths"
  (cd "$t" && tar -cf - etc run usr var | tar -tvf - | awk '{print $1, $5, $NF}' | tee files.txt && check; echo "check exit $?")
done
rm -rf "$scratch"
