"""Invent the DNS traffic of an infected laptop, for `kastell demo --infected` and the tests.

There is no malware here, only made-up names that copy its three habits. Every name uses a
domain reserved for examples (.test, example.org, example.net: RFC 2606), so none of them can
belong to a real server. Same seed, same file.

Usage:  python scripts/make_infection.py   ->  examples/sample_infection.jsonl
"""

import base64
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kastell.storage import DnsRecord

START = datetime(2026, 1, 15, 19, 0, tzinfo=UTC)
DEVICE = "dev-infected0d"
OUT = Path("examples/sample_infection.jsonl")
NORMAL = ["www.youtube.com", "github.com", "www.reddit.com", "web.whatsapp.com"]


def generate(seed: int = 7) -> list[DnsRecord]:
    rng = random.Random(seed)
    records = []

    def add(seconds: float, qname: str, qtype: str = "A", ips: tuple[str, ...] = ()) -> None:
        when = START + timedelta(seconds=seconds)
        records.append(DnsRecord(when, DEVICE, qname, qtype, "synthetic", list(ips)))

    # Its owner keeps using it normally.
    for _ in range(150):
        add(rng.uniform(0, 7200), rng.choice(NORMAL), ips=("192.0.2.10",))

    # 19:20 - looks for its server: 40 invented names, only the last one answers.
    for i in range(40):
        name = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=rng.randint(12, 18)))
        add(1200 + i * rng.uniform(3, 4), f"{name}.test", ips=("203.0.113.66",) * (i == 39))

    # 19:25 to 20:55 - asks for orders every 60 seconds, give or take 3.
    for i in range(90):
        add(1500 + i * 60 + rng.uniform(-3, 3), "status.example.org", ips=("203.0.113.66",))

    # 20:10 - sends a "file" (random bytes) out, 30 bytes per name.
    for i in range(120):
        piece = base64.b32encode(rng.randbytes(30)).decode().lower()
        add(4200 + i * 2, f"{piece}.{i}.files.example.net", "TXT")

    return sorted(records, key=lambda r: r.timestamp)


if __name__ == "__main__":
    records = generate()
    OUT.write_text("".join(r.to_json() + "\n" for r in records), encoding="utf-8")
    print(f"Wrote {len(records)} invented records to {OUT}")
