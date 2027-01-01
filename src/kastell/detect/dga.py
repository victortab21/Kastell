"""Rule 1: many random-looking names in a short time (domain generation algorithm, DGA).

How "random-looking" is measured: in real names some letter pairs are common ("in", "er")
and others are very rare ("qx"). bigrams.json stores, for each pair, how surprising the
second letter is after the first one, learnt from legitimate domains only
(scripts/train_dga_model.py). The score of a name is its average surprise, in bits.

One odd name means nothing (about 1 in 100 legitimate names is odd), so the rule needs
several different ones from the same device within a few minutes.
"""

import json
from collections import defaultdict
from datetime import timedelta
from functools import cache
from pathlib import Path

from kastell.detect.alerts import Alert
from kastell.normalize import NormalizedQuery, registrable_domain

MIN_LENGTH = 8  # shorter names have too few letter pairs to judge
MIN_NAMES = 5  # different random-looking names...
WINDOW = timedelta(minutes=10)  # ...within this time

# Dynamic DNS: anyone can get a free name under these, so malware likes them. Here the
# part that somebody chose is one level deeper: "xk2v9q.ddns.net" -> "xk2v9q".
DYNAMIC_DNS = (
    "ddns.net",
    "dyndns.org",
    "no-ip.org",
    "hopto.org",
    "zapto.org",
    # TODO(victor): add "duckdns.org" here (a very popular one). Then delete the
    # @pytest.mark.skip line in tests/test_detect.py and run `pytest tests/test_detect.py`.
)


@cache
def _model() -> dict:
    return json.loads((Path(__file__).parent / "bigrams.json").read_text(encoding="utf-8"))


def chosen_label(qname: str) -> str:
    """The part of the name that its owner made up: "www.google.co.uk" -> "google"."""
    domain = registrable_domain(qname)
    if domain in DYNAMIC_DNS and qname != domain:
        return qname.removesuffix("." + domain).split(".")[-1]
    return domain.split(".")[0]


def pairs(label: str) -> list[str]:
    """ "cat" -> ["^c", "ca", "at", "t$"]: ^ and $ mark the start and the end."""
    marked = f"^{label}$"
    return [marked[i : i + 2] for i in range(len(marked) - 1)]


def score(label: str) -> float:
    """Average surprise per letter pair, in bits. Higher = more random-looking."""
    bits, unseen = _model()["bits"], _model()["unseen"]
    found = pairs(label)
    return sum(bits.get(p, unseen) for p in found) / len(found)


def looks_random(qname: str) -> bool:
    label = chosen_label(qname)
    # "xn--" names are non-Latin alphabets written in ASCII: odd, but not random.
    if len(label) < MIN_LENGTH or label.startswith("xn--"):
        return False
    return score(label) > _model()["threshold"]


def find(queries: list[NormalizedQuery]) -> list[Alert]:
    first_seen: dict[str, dict[str, NormalizedQuery]] = defaultdict(dict)
    answered = set()
    for q in sorted(queries, key=lambda q: q.record.timestamp):
        if looks_random(q.qname):
            first_seen[q.record.device_id].setdefault(chosen_label(q.qname), q)
            if q.record.response_ips:
                answered.add((q.record.device_id, chosen_label(q.qname)))

    alerts = []
    for device, names in first_seen.items():
        seen = list(names.items())  # already in time order
        # Keep every name that belongs to some window with at least MIN_NAMES names.
        hits = {}
        for i in range(len(seen) - MIN_NAMES + 1):
            group = seen[i : i + MIN_NAMES]
            if group[-1][1].record.timestamp - group[0][1].record.timestamp <= WINDOW:
                hits.update(group)
        if not hits:
            continue
        # Most invented names do not exist, so they get no IP address back.
        failed = sum((device, label) not in answered for label in hits) / len(hits)
        times = [q.record.timestamp for q in hits.values()]
        examples = [q.qname for q in hits.values()][:5]
        alerts.append(
            Alert(
                rule="dga",
                device=device,
                target=f"{len(hits)} random-looking names",
                severity="high" if failed >= 0.5 else "medium",
                start=min(times),
                end=max(times),
                evidence={
                    "random_looking_names": len(hits),
                    "without_an_ip_answer_pct": round(100 * failed),
                    "examples": examples,
                },
                samples=examples,
            )
        )
    return alerts
