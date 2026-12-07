import tomllib
from pathlib import Path

from dmarclab.config import DEFAULT_CONFIG_PATH, load_config, parse_config
from dmarclab.dns_records import LookupStatus, build_spf_record, parse_dig_output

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
