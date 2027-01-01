"""Rule 3: data smuggled inside DNS names (tunnelling).

Malware can cut a file into pieces and ask for "<piece>.evil.com". The query reaches the
owner of evil.com, who glues the pieces together. It leaves three marks under one domain:
many subdomains, long ones, and almost never the same one twice.
"""

from collections import defaultdict
from dataclasses import replace

from kastell.detect.alerts import Alert
from kastell.normalize import NormalizedQuery

MIN_SUBDOMAINS = 30  # different subdomains under one domain
MIN_MEAN_LENGTH = 30  # characters, dots not counted
MIN_UNIQUE = 0.8  # different subdomains / queries


def find(queries: list[NormalizedQuery]) -> list[Alert]:
    groups = defaultdict(list)
    for q in queries:
        if q.qname != q.domain:
            groups[q.record.device_id, q.domain].append(q)

    alerts = []
    for (device, domain), group in groups.items():
        subdomains = {q.qname.removesuffix("." + domain) for q in group}
        characters = sum(len(s.replace(".", "")) for s in subdomains)
        if (
            len(subdomains) < MIN_SUBDOMAINS
            or characters / len(subdomains) < MIN_MEAN_LENGTH
            or len(subdomains) / len(group) < MIN_UNIQUE
        ):
            continue
        times = [q.record.timestamp for q in group]
        alerts.append(
            Alert(
                rule="tunnel",
                device=device,
                target=domain,
                severity="high",
                start=min(times),
                end=max(times),
                # No subdomains here: they may contain stolen private data, and the
                # evidence is sent to the LLM.
                evidence={
                    "domain": domain,
                    "different_subdomains": len(subdomains),
                    "mean_subdomain_length": round(characters / len(subdomains)),
                    "characters_sent": characters,
                },
                samples=sorted(subdomains)[:2],
            )
        )
    return alerts


def hide_tunnel_data(queries: list[NormalizedQuery]) -> list[NormalizedQuery]:
    """Replace every tunnel name by its domain: "<stolen piece>.evil.com" -> "evil.com".

    The classifier, the graph and the report use this, so the pieces never reach the LLM.
    """
    tunnels = {(a.device, a.target) for a in find(queries)}
    return [
        replace(q, qname=q.domain) if (q.record.device_id, q.domain) in tunnels else q
        for q in queries
    ]
