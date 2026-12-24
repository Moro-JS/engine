# Fuzzing

libFuzzer harnesses for the code that parses untrusted bytes. `run.sh` builds
and runs them; `.github/workflows/fuzz.yml` runs a sustained nightly campaign
and a weekly corpus-minimization pass. See `../../SECURITY.md` and
`../../docs/THREAT_MODEL.md`.

```sh
sh test/fuzz/run.sh            # all targets, $FUZZ_SECONDS each
sh test/fuzz/run.sh pmd        # one target
FUZZ_MODE=merge sh test/fuzz/run.sh pmd   # minimize a target's corpus in place
```

## Targets

| Target | Harness                 | Surface under test              |
| ------ | ----------------------- | ------------------------------- |
| `http` | `fuzz_http_parser.cc`   | HTTP/1.1 request parsing/framing |
| `httpdiff` | `fuzz_http_diff.cc` | The HTTP/1.1 parser's three paths (buffered, in-place with stored headers, in-place storing nothing) against each other, whole and split: any difference in status, request or leftover aborts |
| `ws`   | `fuzz_websocket.cc`     | WebSocket framing/masking/UTF-8, in pieces and whole: any difference in messages, control frames or the failure aborts |
| `http2` | `fuzz_http2.cc`        | HTTP/2 session and HPACK (`src/http2.h`), with a host that answers at once, later, or never, writes its answers whole or in pieces, and stops the session part-way through its input - which must change nothing but when things happen |
| `http3` | `fuzz_http3.cc`        | HTTP/3 session (`src/http3.h`), over the unit tests' transport (`test/http3_wire.h`), whose checks trap: lent memory unchanged until acknowledged, nothing credited that did not arrive, no write after an end, and nothing left waiting or held when all is over |
| `qpack` | `fuzz_qpack.cc`        | QPACK decoder (`src/qpack.h`): the same bytes to two of them, whole and one at a time, which must agree on everything |
| `tls`  | `fuzz_tls_transport.cc` | TLS pump state machine (`src/tls.h`) |
| `pmd`  | `fuzz_ws_deflate.cc`    | permessage-deflate inflate path (`src/ws_deflate.h`) |
| `compress` | `fuzz_compress.cc`  | Response compressor (`src/compress.h`): the input is the body, compressed in both formats; the gzip has to decode to it |

## Seed corpora (`corpus/<target>/`)

libFuzzer replays every file in a target's directory, then mutates and writes
new coverage-expanding inputs back into it. Only **hand-written seeds** are
committed — `.gitignore` tracks `corpus/**/*.raw` and `corpus/**/*.frame` and
ignores the thousands of fuzzer-generated hash-named files that accumulate
locally / in the Actions cache. Name new seeds accordingly (`.raw`, or `.frame`
for `ws`).

### HTTP/2 seeds (`corpus/http2/*.raw`)

Byte 0 is the split size and byte 1 the host's behaviour (the bits are listed at
the top of `fuzz_http2.cc`); the rest is the client's side of a connection,
without the preface when bit 0 of byte 1 asks the harness to supply it. The
seeds cover what a mutation is unlikely to assemble by itself: a header block in
`CONTINUATION` frames at its limits, the reset budget spent, windows used up and
given back under limits small enough to reach (bit 3), an answer written in
pieces behind a window the peer opens later, and a session paused at every
request (bit 4), where the harness runs the input twice and aborts if pausing
changed a request, an abort or a byte on the wire.

### HTTP/3 and QPACK seeds (`corpus/http3/*.raw`, `corpus/qpack/*.raw`)

For `http3`, byte 0 is how the session and its host are set up and the rest a
list of operations - bytes on a stream, a good request head, a frame, the end of
a read, a flush, windows, acknowledgments, resets, answers - as the top of
`fuzz_http3.cc` lists them. For `qpack`, byte 0 picks the table's capacity and
the rest is pieces of the encoder stream and field sections, each behind a byte
with its kind and length. The seeds have a request of every shape, the QPACK
table in use, priorities, an answer in parts behind windows, GOAWAY, a request
that times out, small limits and small windows, and the RFC's own QPACK
examples.

### permessage-deflate seeds (`corpus/pmd/*.raw`)

The harness feeds each byte string to `PmdContext::inflateMessage`
(`src/ws_deflate.h`), which — per RFC 7692 — appends the `00 00 FF FF` tail and
raw-inflates. A valid seed is therefore what a permessage-deflate *sender* puts
on the wire: the raw-DEFLATE of a message, `Z_SYNC_FLUSH`ed, with the trailing
`00 00 FF FF` octets stripped. Generate more with:

```python
import zlib
def pmd_payload(msg: bytes) -> bytes:
    co = zlib.compressobj(6, zlib.DEFLATED, -15)   # raw deflate, 15-bit window
    out = co.compress(msg) + co.flush(zlib.Z_SYNC_FLUSH)
    assert out.endswith(b"\x00\x00\xff\xff")
    return out[:-4]                                # RFC 7692 sender tail-strip
```

The committed seeds cover a short text message (`hello.raw`), the empty message
(`empty.raw`), a highly compressible run that exercises the incremental-output /
output-cap loop the harness targets (`repeat.raw`), and a small JSON control
frame (`json.raw`).
