import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from kastell.classify.llm_client import LLMError
from kastell.classify.models import DomainLabel
from kastell.detect import beacon, dga, tunnel
from kastell.detect.alerts import detect
from kastell.detect.explain import explain
from kastell.normalize import normalize
from kastell.report.build import alerts_html
from kastell.storage import DnsRecord

T = datetime(2026, 1, 15, 19, 0, tzinfo=UTC)
RANDOM_NAMES = [
    "xkqzjvwpfhgt.test",
    "qjxvbzkwmrtp.test",
    "zvxqkjhwpdfg.test",
    "wqkxzjvbnmpt.test",
    "hjkqxzvwtrpl.test",
    "pqzxvjkwgthd.test",
]


def load(name):
    lines = Path(f"examples/{name}").read_text(encoding="utf-8").splitlines()
    return normalize([DnsRecord.from_json(line) for line in lines], set())


def queries(names_and_seconds, ips=()):
    return normalize(
        [
            DnsRecord(T + timedelta(seconds=s), "dev-a", name, "A", "synthetic", list(ips))
            for name, s in names_and_seconds
        ],
        set(),
    )


def test_infected_example_fires_the_three_rules_and_the_clean_one_none():
    alerts = detect(load("sample_capture.jsonl") + load("sample_infection.jsonl"), {})
    assert sorted(a.rule for a in alerts) == ["beacon", "dga", "tunnel"]
    assert {a.device for a in alerts} == {"dev-infected0d"}
    assert alerts[0].severity == "high"
    assert detect(load("sample_capture.jsonl"), {}) == []


# --- rule 1: random-looking names ---


def test_random_names_score_higher_than_real_ones():
    assert dga.looks_random("xkqzjvwpfhgt.com")
    for name in ("www.instagram.com", "stackoverflow.com", "www.scorecardresearch.com"):
        assert not dga.looks_random(name)


def test_chosen_label_knows_country_suffixes_and_dynamic_dns():
    assert dga.chosen_label("www.google.co.uk") == "google"
    assert dga.chosen_label("home.xkqzjvwpfhgt.ddns.net") == "xkqzjvwpfhgt"


@pytest.mark.skip(reason="TODO(victor): add 'duckdns.org' to DYNAMIC_DNS, then delete this line")
def test_duckdns_is_dynamic_dns():
    assert dga.chosen_label("xkqzjvwpfhgt.duckdns.org") == "xkqzjvwpfhgt"


def test_dga_needs_several_names_close_in_time():
    quick = [(name, i * 10) for i, name in enumerate(RANDOM_NAMES)]
    slow = [(name, i * 3600) for i, name in enumerate(RANDOM_NAMES)]
    repeated = [(RANDOM_NAMES[0], i * 10) for i in range(20)]
    assert dga.find(queries(quick))[0].evidence["random_looking_names"] == len(RANDOM_NAMES)
    assert dga.find(queries(slow)) == []
    assert dga.find(queries(repeated)) == []


def test_dga_is_less_severe_when_the_names_exist():
    quick = [(name, i * 10) for i, name in enumerate(RANDOM_NAMES)]
    assert dga.find(queries(quick))[0].severity == "high"
    assert dga.find(queries(quick, ips=["192.0.2.1"]))[0].severity == "medium"


# --- rule 2: fixed intervals ---


def test_beacon_finds_a_timer_but_not_a_person():
    timer = [("c2.example.org", i * 60) for i in range(20)]
    person = [("c2.example.org", i * i * 20) for i in range(20)]
    (alert,) = beacon.find(queries(timer), {})
    assert alert.evidence["usual_gap_seconds"] == 60
    assert beacon.find(queries(person), {}) == []
    assert beacon.find(queries(timer[:5]), {}) == []


def test_beacon_counts_a_and_aaaa_as_one_check_in():
    pairs = [("c2.example.org", i * 60 + extra) for i in range(20) for extra in (0, 0.1)]
    assert beacon.find(queries(pairs), {})[0].evidence["check_ins"] == 20


def test_beacon_skips_known_companies_only():
    timer = queries([("c2.example.org", i * 60) for i in range(20)])

    def label(company):
        return {
            "c2.example.org": DomainLabel(
                domain="c2.example.org",
                service="x",
                company=company,
                category="other",
                confidence=0.5,
            )
        }

    assert beacon.find(timer, label("Philips")) == []
    assert len(beacon.find(timer, label("Unknown"))) == 1


# --- rule 3: data inside the names ---


def tunnel_queries():
    return queries([(f"{i:040d}.files.example.net", i) for i in range(40)])


def test_tunnel_needs_long_and_different_subdomains():
    assert tunnel.find(tunnel_queries())[0].target == "example.net"
    assert tunnel.find(queries([(f"img{i}.example.net", i) for i in range(40)])) == []
    assert tunnel.find(queries([(f"{i % 2:040d}.example.net", i) for i in range(40)])) == []


def test_tunnel_data_is_hidden_from_everything_that_talks_to_the_llm():
    mixed = tunnel_queries() + queries([("www.youtube.com", 0)])
    assert {q.qname for q in tunnel.hide_tunnel_data(mixed)} == {"example.net", "www.youtube.com"}

    llm = FakeLLM(GOOD)
    explain(tunnel.find(mixed), llm)
    assert "example.net" in llm.seen[0] and "0000000000" not in llm.seen[0]


# --- explanations ---

GOOD = json.dumps({"opinion": "probably_harmless", "explanation": "All fine.", "next_step": "Rest"})


class FakeLLM:
    def __init__(self, reply):
        self.reply, self.seen = reply, []

    def chat(self, messages, schema=None):
        self.seen.append(messages[1]["content"])
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def infected_alerts():
    return detect(load("sample_infection.jsonl"), {})


def test_llm_explains_but_cannot_remove_or_downgrade_an_alert():
    alerts = infected_alerts()
    out = explain(alerts, FakeLLM(GOOD))
    assert [i.alert for i in out] == alerts
    assert out[0].text == "All fine." and out[0].alert.severity == "high"


@pytest.mark.parametrize("reply, calls", [("not json", 3), (LLMError("down"), 1)])
def test_alerts_survive_a_broken_llm(reply, calls):
    llm = FakeLLM(reply)
    out = explain(infected_alerts(), llm)
    assert len(out) == 3 and all(i.text and not i.opinion for i in out)
    assert len(llm.seen) == calls  # a server that is down is not asked again


def test_report_escapes_what_the_attacker_wrote():
    (item, *_) = explain(infected_alerts())
    item.alert.samples = ["<script>alert(1)</script>.test"]
    page = alerts_html([item], {"dev-infected0d": "Old laptop"})
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "Old laptop (dev-infected0d)" in page
    assert "No signs of malware" in alerts_html([], {})
