"""Corpus for portable.ml: deterministic, printed to stdout as
"<kind> <payload>" lines (see the dune rule)."""

import json
import random

rng = random.Random(20261214)
out = []

# JSON numbers: the distribution of the serde_json float comparison, plus
# the bounds where a 31/32-bit int would break.
for _ in range(3000):
    k = rng.random()
    if k < 0.3:
        s = str(rng.randint(0, 10 ** rng.randint(1, 40)))
    elif k < 0.6:
        s = f"{rng.randint(0, 10 ** rng.randint(1, 25))}.{rng.randint(0, 10 ** rng.randint(1, 25))}"
    elif k < 0.8:
        s = f"{rng.randint(1, 10 ** rng.randint(1, 22))}e{rng.choice(['', '+', '-'])}{rng.randint(0, 330)}"
    else:
        s = f"{rng.randint(0, 10 ** 20)}.{rng.randint(0, 10 ** 30)}e-{rng.randint(0, 400)}"
    if rng.random() < 0.3:
        s = "-" + s
    out.append(s)
out += [
    "1e5", "1E-5", "2.5e+3", "1e308", "1e309", "-1e309", "4.9e-324", "2e-324", "1e-400",
    "9007199254740992", "9007199254740993", "1073741823", "1073741824", "2147483647", "2147483648",
    "4294967295", "4294967296", "9223372036854775807", "9223372036854775808", "-9223372036854775808",
    "-9223372036854775809", "18446744073709551615", "18446744073709551616",
    "1e2147483647", "1e2147483648", "1e-2147483648", "1e-2147483649", "0e99999999999", "1e99999999999",
    "0.0", "-0", "-0.0", "[1,2.5,-3e2,{\"a\":1e400}]", "{\"n\":123456789012345678901234}", "1.", "[1e", "01",
]
lines = [f"json {s}" for s in out]

# RFC 3339 times, across the epoch and the 31/32-bit second limits.
def stamp(y, mo, d, h, mi, s, frac, off):
    return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}{frac}{off}"

for _ in range(1500):
    frac = rng.choice(["", "." + str(rng.randint(0, 9)), f".{rng.randint(0, 999999):06d}", f".{rng.randint(0, 10**12):012d}"])
    off = rng.choice(["Z", "z", "+00:00", f"-{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}", f"+{rng.randint(0, 23):02d}{rng.randint(0, 59):02d}"])
    lines.append("time " + stamp(rng.randint(0, 9999), rng.randint(1, 12), rng.randint(1, 31), rng.randint(0, 23),
                                 rng.randint(0, 59), rng.randint(0, 60), frac, off))
lines += [f"time {t}" for t in [
    "1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999999999Z", "2004-01-10T13:37:04Z", "2004-01-10T13:37:03Z",
    "2038-01-19T03:14:07Z", "2038-01-19T03:14:08Z", "2106-02-07T06:28:16Z", "0000-01-01T00:00:00Z",
    "9999-12-31T23:59:60.5+14:00", "2026-12-14T12:00:00 Z", "2026-02-30T00:00:00Z",
]]

# Memory drafts: digests (SHA-256) over every padding boundary, and times.
for n in list(range(0, 140)) + [rng.randint(140, 5000) for _ in range(200)]:
    text = "".join(rng.choice("abcxyz é漢🙂\"\\\n") for _ in range(n))
    d = {"kind": rng.choice(["semantic", "episodic", "procedural", "profile"]), "content": {"text": text},
         "provenance": {"source": "operator"}, "label": None, "entities": [],
         "valid_from": rng.choice([None, stamp(rng.randint(1900, 2200), rng.randint(1, 12), rng.randint(1, 28), 1, 2, 3, "", "Z")]),
         "expires_at": None, "purposes": rng.sample(["support", "billing", "audit"], rng.randint(0, 2))}
    lines.append("draft " + json.dumps(d, ensure_ascii=rng.random() < 0.5))

lines += ["id"] * 20
print("\n".join(lines))
