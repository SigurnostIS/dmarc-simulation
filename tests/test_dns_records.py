import tomllib
from datetime import date
from pathlib import Path

import pytest

from dmarclab.config import DEFAULT_CONFIG_PATH, load_config, parse_config
from dmarclab.dns_records import (
    LookupStatus,
    ZoneEditError,
    build_spf_record,
    find_soa_serial,
    next_serial,
    parse_dig_output,
    set_soa_serial,
)

# Synthetic zone with the same structure as the lab's tvrtka.test zone (not a copy of it).
ZONE = (Path(__file__).parent / "fixtures" / "db.tvrtka.test.synthetic").read_text(encoding="utf-8")

HEADER = ";; ->>HEADER<<- opcode: QUERY, status: {rcode}, id: 4242\n;; flags: qr aa rd ra;\n"


def test_found_txt_record_joins_split_strings():
    stdout = HEADER.format(rcode="NOERROR") + (
        ";; ANSWER SECTION:\n"
        'mail._domainkey.tvrtka.test. 300 IN TXT "v=DKIM1; k=rsa; " "p=MIIBIjAN"\n'
    )
    result = parse_dig_output("mail._domainkey.tvrtka.test", "TXT", 0, stdout, "")
    assert result.status is LookupStatus.FOUND
    assert result.values == ("v=DKIM1; k=rsa; p=MIIBIjAN",)


def test_nxdomain_and_nodata_are_not_found():
    nx = parse_dig_output("_dmarc.tvrtka.test", "TXT", 0, HEADER.format(rcode="NXDOMAIN"), "")
    nodata = parse_dig_output("tvrtka.test", "TXT", 0, HEADER.format(rcode="NOERROR"), "")
    assert nx.status is LookupStatus.NOT_FOUND and "NXDOMAIN" in nx.detail
    assert nodata.status is LookupStatus.NOT_FOUND and "NODATA" in nodata.detail


def test_failures_are_errors_not_missing_records():
    timeout = parse_dig_output("tvrtka.test", "TXT", 9, ";; connection timed out; no servers could be reached\n", "")
    servfail = parse_dig_output("tvrtka.test", "TXT", 0, HEADER.format(rcode="SERVFAIL"), "")
    garbage = parse_dig_output("tvrtka.test", "TXT", 0, "", "")
    assert {timeout.status, servfail.status, garbage.status} == {LookupStatus.ERROR}


def test_spf_record_authorises_only_the_configured_sender():
    assert build_spf_record(load_config(DEFAULT_CONFIG_PATH)) == "v=spf1 ip4:192.168.50.10 -all"

    data = tomllib.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    data["vms"]["sender"]["ip"] = "192.168.50.11"
    assert build_spf_record(parse_config(data, base_dir=Path("."))) == "v=spf1 ip4:192.168.50.11 -all"


def test_next_serial_always_increases():
    today = date(2026, 12, 7)
    assert next_serial(2026010501, today) == 2026120701   # older date -> today, change 01
    assert next_serial(2026120701, today) == 2026120702   # already today -> +1
    assert next_serial(2026121503, today) == 2026121504   # future-dated (clock skew) -> +1
    with pytest.raises(ZoneEditError):
        next_serial(2**32 - 1, today)


def test_set_soa_serial_changes_only_the_serial():
    assert find_soa_serial(ZONE) == 2026010501
    updated = set_soa_serial(ZONE, 2026120701)

    assert find_soa_serial(updated) == 2026120701
    changed = [(a, b) for a, b in zip(ZONE.splitlines(), updated.splitlines()) if a != b]
    assert changed == [(" 2026010501", " 2026120701")]
    assert updated.endswith("\n") and len(updated.splitlines()) == len(ZONE.splitlines())


def test_zone_without_exactly_one_soa_is_refused():
    commented = ZONE.replace("@ IN SOA", "; @ IN SOA")
    duplicated = ZONE + "@ IN SOA ns.tvrtka.test. hostmaster.tvrtka.test. ( 1 2 3 4 5 )\n"
    for broken in (commented, duplicated):
        with pytest.raises(ZoneEditError, match="točno jedan SOA"):
            find_soa_serial(broken)
