#!/bin/sh
# Run h3spec (https://github.com/kazu-yamamoto/h3spec), the QUIC and HTTP/3
# conformance suite, against the engine: 86 cases over RFC 9000, 9001, 9114
# and 9204. One of them needs 0-RTT, which the engine does not offer, and is
# reported as pending; the other 85 must pass.
#
#   test/run-h3spec.sh                          # Linux x64, or anywhere with docker
#   H3SPEC=/path/to/h3spec test/run-h3spec.sh   # a local binary
#
# Upstream publishes one binary, for Linux x64. It is fetched once, checked
# against the hash below and kept in build/h3spec/. On Linux x64 it runs as it
# is (it needs libgmp10); elsewhere the suite runs in a container, and the
# server with it, in the image of SERVER_IMAGE - an image with a Node.js whose
# engine binary is in build/ (so: built for Linux first).
set -e
VERSION=v0.1.15
SHA256=c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830
DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$DIR")"
PORT="${PORT:-18443}"
SERVER_IMAGE="${SERVER_IMAGE:-node:26-trixie-slim}"

fetch() {
  BIN="$ROOT/build/h3spec/h3spec-$VERSION"
  if [ ! -x "$BIN" ]; then
    mkdir -p "$ROOT/build/h3spec"
    curl -fsSL -o "$BIN.part" "https://github.com/kazu-yamamoto/h3spec/releases/download/$VERSION/h3spec-linux-x86_64"
    if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$BIN.part"); else got=$(shasum -a 256 "$BIN.part"); fi
    if [ "${got%% *}" != "$SHA256" ]; then
      echo "h3spec $VERSION: the download is not the pinned one (${got%% *})" >&2
      exit 1
    fi
    chmod +x "$BIN.part"
    mv "$BIN.part" "$BIN"
  fi
}

# (-n: the fixture certificate is not one h3spec can verify. -t: milliseconds
# it waits for each answer.)
if [ -n "$H3SPEC" ] || [ "$(uname -sm)" = "Linux x86_64" ]; then
  [ -n "$H3SPEC" ] || { fetch; H3SPEC="$BIN"; }
  PORT="$PORT" node "$DIR/h3spec/server.mjs" &
  SERVER=$!
  trap 'kill $SERVER 2>/dev/null || true' EXIT
  sleep 1
  "$H3SPEC" -n -t 2000 127.0.0.1 "$PORT"
else
  fetch
  NAME="moro-h3spec-$$"
  docker run -d --rm --name "$NAME" -v "$ROOT:/repo:ro" -e PORT="$PORT" "$SERVER_IMAGE" node /repo/test/h3spec/server.mjs >/dev/null
  trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
  sleep 2
  docker logs "$NAME"
  docker run --rm --platform linux/amd64 --network "container:$NAME" -v "$BIN:/h3spec:ro" debian:bookworm-slim \
    sh -c "apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq libgmp10 >/dev/null 2>&1 && /h3spec -n -t 2000 127.0.0.1 $PORT"
fi
