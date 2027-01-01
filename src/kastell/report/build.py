"""Static HTML report: one file, charts embedded, opens in any browser without a server."""

import html
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from string import Template

from pydantic import BaseModel

from kastell.classify.models import DomainLabel
from kastell.detect.alerts import RULES
from kastell.detect.explain import ExplainedAlert
from kastell.graph.nl_query import LANGUAGES
from kastell.normalize import NormalizedQuery
from kastell.report import charts
from kastell.report.stats import DeviceStats, compute, template_summary

TEMPLATE = Path(__file__).parent / "templates" / "report.html"


def load_device_names(path: str | Path = "devices.toml") -> dict[str, str]:
    """Read [names] "dev-xxxx" = "Smart TV" from a local TOML file, if it exists."""
    import tomllib

    path = Path(path)
    if not path.exists():
        return {}
    with open(path, "rb") as f:
        return dict(tomllib.load(f).get("names", {}))


class SummaryReply(BaseModel):
    summary: str


def llm_summary(dev: DeviceStats, client, language: str = "en") -> str:
    """Ask the LLM for a 2-sentence summary. It only sees aggregated numbers."""
    facts = {
        "device": dev.device,
        "period_utc": f"{min(dev.times):%H:%M}-{max(dev.times):%H:%M}",
        "queries": dev.queries,
        "top_categories_pct": {
            c: round(100 * n / dev.queries) for c, n in dev.categories.most_common(5)
        },
        "top_companies": [c for c, _ in dev.companies.most_common(5)],
        "ads_tracking_pct": round(100 * dev.tracking_share),
    }
    raw = client.chat(
        [
            {
                "role": "system",
                "content": "Summarise a device's network activity for a network report in"
                f" two plain sentences in {LANGUAGES[language]}, using only the facts given."
                " Mention the time range and the ads/tracking share."
                ' Answer with JSON: {"summary": "..."}.',
            },
            {"role": "user", "content": str(facts)},
        ],
        schema=SummaryReply,
    )
    return SummaryReply.model_validate_json(raw).summary


def _table(rows: list[tuple[str, int]], total: int, header: str) -> str:
    body = "".join(
        f"<tr><td>{html.escape(name)}</td><td class='num'>{n}</td>"
        f"<td class='num'>{n / total:.0%}</td></tr>"
        for name, n in rows
    )
    return f"<table><tr><th>{header}</th><th>Queries</th><th>%</th></tr>{body}</table>"


def analysis_html(investigation: dict | None) -> str:
    """The LLM analyst's findings (from `kastell informe`), plus every query it ran."""
    if not investigation:
        return ""
    f = investigation["findings"]
    parts = [f"<section class='analysis'><h2>{html.escape(f['title'])}</h2>"]
    parts.append(
        "<ul class='findings'>"
        + "".join(f"<li>{html.escape(x)}</li>" for x in f["key_findings"])
        + "</ul>"
    )
    for sec in f["sections"]:
        parts.append(f"<h3>{html.escape(sec['heading'])}</h3>")
        parts += [f"<p>{html.escape(p)}</p>" for p in sec["paragraphs"]]
    steps = "".join(
        f"<li><b>{html.escape(st['thought'])}</b><pre>{html.escape(st['sparql'])}</pre>"
        f"<div class='note'>{html.escape(st.get('result') or st.get('error', ''))[:600]}</div>"
        "</li>"
        for st in investigation["steps"]
    )
    parts.append(
        f"<details><summary>How the analyst got here: {len(investigation['steps'])}"
        f" SPARQL queries</summary><ol>{steps}</ol></details>"
        f"<p class='note'>Written by {html.escape(investigation.get('model', 'an LLM'))}"
        " from the query results above.</p></section>"
    )
    return "".join(parts)


def alerts_html(alerts: list[ExplainedAlert], names: dict[str, str]) -> str:
    """One card per alert. Everything is escaped: the domain names come from the attacker."""
    if not alerts:
        return (
            "<p class='ok'>No signs of malware in these DNS queries. That does not prove the"
            " devices are clean.</p>"
        )
    cards = []
    for item in alerts:
        a, rule = item.alert, RULES[item.alert.rule]
        device = f"{names[a.device]} ({a.device})" if a.device in names else a.device
        opinion = (
            f"<p><b>LLM opinion:</b> {html.escape(item.opinion.replace('_', ' '))}."
            f" <b>Next step:</b> {html.escape(item.next_step)}</p>"
            if item.opinion
            else ""
        )
        samples = "".join(f"<li><code>{html.escape(n)}</code></li>" for n in a.samples)
        technique = f"https://attack.mitre.org/techniques/{rule.mitre.replace('.', '/')}/"
        cards.append(
            f"<article class='alert {a.severity}'>"
            f"<h3><span class='badge'>{a.severity}</span> {html.escape(rule.title)}</h3>"
            f"<p class='note'>{html.escape(device)} &middot; {html.escape(a.target)} &middot;"
            f" {a.start:%Y-%m-%d %H:%M} to {a.end:%H:%M} UTC &middot;"
            f" <a href='{technique}'>MITRE ATT&amp;CK {rule.mitre}</a></p>"
            f"<p>{html.escape(item.text)}</p>{opinion}"
            f"<details><summary>Example names</summary><ul>{samples}</ul></details>"
            "</article>"
        )
    return (
        "<p class='note'>Signs of malware in how a device uses DNS. An alert is a reason to"
        " look closer, not proof of an infection.</p>" + "".join(cards)
    )


def build_report(
    queries: list[NormalizedQuery],
    labels: dict[str, DomainLabel],
    out: Path,
    client=None,
    investigation: dict | None = None,
    device_names: dict[str, str] | None = None,
    language: str = "en",
    alerts: list[ExplainedAlert] | None = None,
) -> Path:
    stats = compute(queries, labels)

    totals = Counter()
    for dev in stats.devices:
        totals.update(dev.categories)
    colors = charts.category_colors([c for c, _ in totals.most_common()])

    sections, receivers = [], []
    for dev in stats.devices:
        summary = template_summary(dev)
        if client is not None:
            try:
                summary = llm_summary(dev, client, language)
            except Exception:  # an LLM hiccup must not break the report
                pass
        times = [
            (q.record.timestamp, labels[q.qname].category if q.qname in labels else "")
            for q in queries
            if q.record.device_id == dev.device
        ]
        png = charts.activity_png(times, colors, stats.start, stats.end)
        # Readable names ("Smart TV") come from a local, git-ignored devices.toml and only
        # appear in this local file: the LLM keeps seeing the pseudonym.
        readable = (device_names or {}).get(dev.device)
        name = html.escape(f"{readable} ({dev.device})" if readable else dev.device)
        sections.append(
            f"<section class='device'><h2>{name}</h2>"
            f"<p class='summary'>{html.escape(summary)}</p>"
            f"<img alt='Queries per 15 minutes for {name}, by category' "
            f"src='data:image/png;base64,{png}'>"
            "<div class='cols'>"
            f"<div><h3>Top categories</h3>"
            f"{_table(dev.categories.most_common(10), dev.queries, 'Category')}</div>"
            f"<div><h3>Top companies</h3>"
            f"{_table(dev.companies.most_common(10), dev.queries, 'Company')}</div>"
            "</div></section>"
        )
        receivers.append(
            f"<div><h3>{name} &middot; {dev.tracking_share:.0%} of queries</h3>"
            f"{_table(dev.data_receivers.most_common(10), dev.queries, 'Receiver')}</div>"
        )

    page = Template(TEMPLATE.read_text(encoding="utf-8")).substitute(
        period=f"{stats.start:%Y-%m-%d %H:%M} to {stats.end:%H:%M} UTC",
        generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        summary_source="LLM" if client is not None else "template (no LLM)",
        queries=stats.queries,
        domains=stats.domains,
        devices=len(stats.devices),
        tracking=f"{stats.tracking_share:.0%}",
        receivers="<div class='cols3'>" + "".join(receivers) + "</div>",
        device_sections="".join(sections),
        analysis=analysis_html(investigation),
        alerts=alerts_html(alerts or [], device_names or {}),
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out
