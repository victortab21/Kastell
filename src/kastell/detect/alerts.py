"""Shared pieces of the malware detector: what an alert is, and how to get all of them.

Three simple rules look at *how* a device uses DNS, not at a list of known bad domains, so
they can notice malware nobody has reported yet:

    dga.py     many random-looking names    (malware searching for its server)
    beacon.py  same name at fixed intervals (malware asking its server for orders)
    tunnel.py  data hidden inside the names (malware sending files out through DNS)

An alert is a reason to look closer, not proof of an infection.
"""

from dataclasses import dataclass, field
from datetime import datetime

from kastell.classify.models import DomainLabel
from kastell.normalize import NormalizedQuery


@dataclass
class Alert:
    rule: str  # "dga" | "beacon" | "tunnel"
    device: str  # pseudonym
    target: str  # the domain, or a short description when there are many
    severity: str  # "high" | "medium"
    start: datetime
    end: datetime
    evidence: dict  # the numbers that fired the rule (also what the LLM sees)
    samples: list[str] = field(default_factory=list)  # example names, only shown locally


@dataclass(frozen=True)
class RuleInfo:
    title: str
    mitre: str  # technique id in MITRE ATT&CK, the industry's catalogue of attacks
    meaning: str


RULES = {
    "dga": RuleInfo(
        "Random-looking domains (DGA)",
        "T1568.002",
        "Malware often invents hundreds of names a day and tries them until one answers:"
        " that one is its control server.",
    ),
    "beacon": RuleInfo(
        "Regular check-ins (beaconing)",
        "T1071",
        "Infected devices often call their control server at fixed intervals to ask for orders."
        " Harmless apps do it too, so check who owns the domain.",
    ),
    "tunnel": RuleInfo(
        "Data hidden in DNS (tunnelling)",
        "T1071.004",
        "Long, always different subdomains can carry stolen data out, because almost every"
        " network lets DNS through.",
    ),
}


def detect(queries: list[NormalizedQuery], labels: dict[str, DomainLabel]) -> list[Alert]:
    """Run the three rules. High severity first, then by time."""
    from kastell.detect import beacon, dga, tunnel  # local import avoids a cycle

    alerts = dga.find(queries) + beacon.find(queries, labels) + tunnel.find(queries)
    return sorted(alerts, key=lambda a: (a.severity != "high", a.start))
