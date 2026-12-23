#!/usr/bin/env python3
"""Makes qpack-vectors.txt: what a client's QPACK encoder sends, from one that is
not ours (ls-qpack, as the pylsqpack package has it).

    python3 -m venv v && v/bin/pip install pylsqpack && v/bin/python test/fixtures/qpack-vectors.py > test/fixtures/qpack-vectors.txt

Run again only when a case is added. Each connection keeps the engine's terms: no
blocked streams, so an entry is only referred to once the decoder has said that it
has it. The lines, everything in hex but the numbers ("-" is empty):

    N <capacity>             a new connection; the largest table the decoder allows
    I <bytes>                on the encoder stream
    B <stream id> <bytes>    a field section
    H <name> <value>         ...a field of it, in order
    E <inserts> <0|1>        ...its end: entries inserted so far, and whether it used the table
"""
import random

import pylsqpack

rnd = random.Random(9204)


def integer(data, at, bits):
    mask = (1 << bits) - 1
    v = data[at] & mask
    at += 1
    if v < mask:
        return v, at
    shift = 0
    while True:
        b = data[at]
        at += 1
        v += (b & 127) << shift
        shift += 7
        if not b & 128:
            return v, at


def inserts(data):
    """How many entries a piece of the encoder stream adds (it is cut at instructions)."""
    n = at = 0
    while at < len(data):
        b = data[at]
        if b & 0x80:
            _, at = integer(data, at, 6)
            size, at = integer(data, at, 7)
            at += size
            n += 1
        elif b & 0x40:
            size, at = integer(data, at, 5)
            at += size
            size, at = integer(data, at, 7)
            at += size
            n += 1
        elif b & 0x20:
            _, at = integer(data, at, 5)
        else:
            _, at = integer(data, at, 5)
            n += 1
    return n


def number(value, bits, high):
    mask = (1 << bits) - 1
    if value < mask:
        return bytes([high | value])
    out = [high | mask]
    value -= mask
    while value >= 128:
        out.append(value & 127 | 128)
        value >>= 7
    return bytes(out + [value])


def hexed(b):
    return b.hex() or "-"


class Connection:
    def __init__(self, capacity):
        print("N", capacity)
        self.enc = pylsqpack.Encoder()
        first = self.enc.apply_settings(capacity, 0)
        if first:
            print("I", first.hex())
        self.count = inserts(first)
        self.stream = 0

    def request(self, fields):
        fields = [(k.encode("latin1"), v.encode("latin1")) for k, v in fields]
        stream, section = self.enc.encode(self.stream, fields)
        # On the wire before the section, or after it: with no blocked streams
        # a section never refers to what was only just inserted.
        after = rnd.random() < 0.3
        used = section[0] != 0
        new = inserts(stream)
        if stream and not after:
            print("I", stream.hex())
            self.count += new
        print("B", self.stream, section.hex())
        for k, v in fields:
            print("H", hexed(k), hexed(v))
        print("E", self.count, int(used))
        if used:
            self.enc.feed_decoder(number(self.stream, 7, 0x80))
        if stream and after:
            print("I", stream.hex())
            self.count += new
        if new:
            self.enc.feed_decoder(number(new, 6, 0x00))
        self.stream += 4


CHROME = [
    ("sec-ch-ua", '"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"'),
    ("sec-ch-ua-mobile", "?0"),
    ("sec-ch-ua-platform", '"macOS"'),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
    ("accept-language", "en-US,en;q=0.9"),
]


def request(path, extra=(), method="GET", host="www.example.com"):
    return [(":method", method), (":scheme", "https"), (":authority", host), (":path", path), *extra]


def token(n):
    return "".join(rnd.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") for _ in range(n))


# A browser on one site.
c = Connection(4096)
cookie = "sid=" + token(32)
for i in range(24):
    extra = list(CHROME)
    if i % 3:
        extra.append(("referer", f"https://www.example.com/page/{i - 1}"))
    extra.append(("cookie", cookie))
    if i % 7 == 6:
        cookie = "sid=" + token(32) + "; theme=dark; cart=" + token(rnd.randrange(10, 200))
    c.request(request(f"/page/{i}?q={token(5)}", extra))

# Many names and values against tables of every size, so that entries come and go.
for capacity in (0, 40, 100, 256, 1024, 4096, 16384):
    c = Connection(capacity)
    names = [f"x-{token(rnd.randrange(1, 12)).lower()}" for _ in range(12)]
    values = [token(rnd.randrange(0, 60)) for _ in range(20)]
    for i in range(30):
        fields = request(f"/{rnd.randrange(5)}", host=rnd.choice(["a.example", "b.example"]))
        fields += [(rnd.choice(names), rnd.choice(values)) for _ in range(rnd.randrange(8))]
        c.request(fields)

# Every byte value, alone and in runs (the longest Huffman codes are 30 bits).
c = Connection(4096)
for b in range(0, 256, 4):
    c.request([("x-byte", chr(b + i)) for i in range(4)] + [(f"x-{b}", "".join(chr(b + i) for i in range(4)) * 3)])

# Values longer than the table, and long names.
c = Connection(512)
for i in range(12):
    c.request(request("/long", [("x-long", token(400 + 40 * i)), ("x-short", "s" * i), ("n" * (1 + 20 * i), "v"), ("no-value", "")]))
