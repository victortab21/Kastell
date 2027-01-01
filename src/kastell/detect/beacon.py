"""Rule 2: the same name again and again at a fixed interval (beaconing).

People are irregular, programs are not. We look at the time between consecutive queries for
the same name: if most gaps are about the same length, a timer is making them.

Plenty of honest software has timers too (updates, telemetry), so names whose owner company
is known from the classification are skipped. That is why it pays to run
`kastell classify run` first.
"""

from collections import defaultdict
from datetime import timedelta
from statistics import median

from kastell.classify.models import DomainLabel
from kastell.detect.alerts import Alert
from kastell.normalize import NormalizedQuery

MIN_CHECKINS = 12
MIN_REGULARITY = 0.8  # share of gaps close to the usual gap
TOLERANCE = 0.2  # "close" = within 20% of it
MERGE = timedelta(seconds=5)  # A + AAAA + retries of one connection count as one check-in


def regularity(gaps: list[float]) -> float:
    """Share of gaps within TOLERANCE of the median gap: 1.0 = like clockwork."""
    usual = median(gaps)
    return sum(abs(g - usual) <= TOLERANCE * usual for g in gaps) / len(gaps)


def find(queries: list[NormalizedQuery], labels: dict[str, DomainLabel]) -> list[Alert]:
    times = defaultdict(list)
    for q in sorted(queries, key=lambda q: q.record.timestamp):
        label = labels.get(q.qname)
        if label and label.company != "Unknown":
            continue
        seen = times[q.record.device_id, q.qname]
        if not seen or q.record.timestamp - seen[-1] > MERGE:
            seen.append(q.record.timestamp)

    alerts = []
    for (device, qname), seen in times.items():
        if len(seen) < MIN_CHECKINS:
            continue
        gaps = [(b - a).total_seconds() for a, b in zip(seen, seen[1:], strict=False)]
        regular = regularity(gaps)
        if regular < MIN_REGULARITY:
            continue
        alerts.append(
            Alert(
                rule="beacon",
                device=device,
                target=qname,
                severity="medium",
                start=seen[0],
                end=seen[-1],
                evidence={
                    "domain": qname,
                    "check_ins": len(seen),
                    "usual_gap_seconds": round(median(gaps)),
                    "regular_gaps_pct": round(100 * regular),
                    "classified": qname in labels,
                },
                samples=[qname],
            )
        )
    return alerts
