import tomllib
from dataclasses import replace
from datetime import date
from pathlib import Path, PurePosixPath

import pytest

from dmarclab import dns_records, system
from dmarclab.config import DEFAULT_CONFIG_PATH, load_config, parse_config
from dmarclab.dns_records import (
    LookupResult,
    LookupStatus,
    ZoneEditError,
    apply_zone_change,
    build_dmarc_record,
    build_spf_record,
    find_soa_serial,
    next_serial,
    parse_dig_output,
    plan_dkim_publish,
    plan_dmarc_publish,
    plan_zone_block,
    set_managed_block,
    set_soa_serial,
    txt_record,
    validate_candidate,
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


SPF_LINE = '@ IN TXT "v=spf1 ip4:192.168.50.10 -all"'
SPF_BLOCK = (
    "\n"
    "; BEGIN dmarclab spf (managed by dmarclab, do not edit by hand)\n"
    f"{SPF_LINE}\n"
    "; END dmarclab spf\n"
)


def test_txt_record_quotes_escapes_and_splits():
    assert txt_record("@", "v=spf1 ip4:192.168.50.10 -all") == SPF_LINE
    assert txt_record("x", 'a"b\\c') == 'x IN TXT "a\\"b\\\\c"'
    long_line = txt_record("mail._domainkey", "p=" + "A" * 300)
    assert long_line == 'mail._domainkey IN TXT "p=' + "A" * 253 + '" "' + "A" * 47 + '"'


def test_managed_block_is_appended_replaced_and_idempotent():
    inserted = set_managed_block(ZONE, "spf", [SPF_LINE], exclusive_token="v=spf1")
    assert inserted == ZONE + SPF_BLOCK                      # appended, rest untouched
    assert set_managed_block(inserted, "spf", [SPF_LINE], "v=spf1") == inserted   # no change

    replaced = set_managed_block(inserted, "spf", ['@ IN TXT "v=spf1 -all"'], "v=spf1")
    assert replaced == ZONE + SPF_BLOCK.replace(SPF_LINE, '@ IN TXT "v=spf1 -all"')

    other = set_managed_block(inserted, "dmarc", ['_dmarc IN TXT "v=DMARC1; p=none"'])
    assert other.startswith(inserted)                        # the spf block is left alone


@pytest.mark.parametrize(
    "zone, records, message",
    [
        ("$ORIGIN tvrtka.test.\n" + ZONE, [SPF_LINE], r"\$ORIGIN"),
        (ZONE + "$INCLUDE /etc/bind/extra\n", [SPF_LINE], r"\$INCLUDE"),
        (ZONE + '@ IN TXT "v=spf1 -all"\n', [SPF_LINE], "već postoji izvan bloka"),
        (ZONE + "; BEGIN dmarclab spf\n", [SPF_LINE], "Oznake bloka"),
        (ZONE + SPF_BLOCK + SPF_BLOCK, [SPF_LINE], "Oznake bloka"),
        (ZONE, ['  IN TXT "v=spf1 -all"'], "eksplicitnim imenom"),
    ],
)
def test_unsafe_zone_edits_are_refused(zone, records, message):
    with pytest.raises(ZoneEditError, match=message):
        set_managed_block(zone, "spf", records, exclusive_token="v=spf1")


# --- Publishing: named-checkzone, rndc and dig are replaced by stand-ins ---

TODAY = date(2026, 12, 7)
SPF_VALUE = "v=spf1 ip4:192.168.50.10 -all"


@pytest.fixture
def zone_file(tmp_path):
    path = tmp_path / "db.tvrtka.test"
    path.write_text(ZONE, encoding="utf-8", newline="\n")
    return path


@pytest.fixture
def fake_tools(monkeypatch):
    """Record every command; let a test choose which commands fail and what DNS serves."""
    state = {"calls": [], "fail": {}, "served_serial": None, "served_txt": ()}

    def fake_run(args, timeout=15):
        state["calls"].append(args[0])
        failures = state["fail"].get(args[0], 0)
        if failures:
            state["fail"][args[0]] = failures - 1
        return system.CommandResult(tuple(args), 1 if failures else 0, "", "fake failure" if failures else "")

    def fake_lookup(server, name, rtype):
        if rtype == "SOA":
            value = f"ns.tvrtka.test. hostmaster.tvrtka.test. {state['served_serial']} 7200 900 604800 120"
            return LookupResult(name, rtype, LookupStatus.FOUND, (value,), "NOERROR")
        return LookupResult(name, rtype, LookupStatus.FOUND, tuple(state["served_txt"]), "NOERROR")

    monkeypatch.setattr(system, "run", fake_run)
    monkeypatch.setattr(dns_records, "lookup", fake_lookup)
    return state


def plan(zone_file):
    return plan_zone_block("tvrtka.test", zone_file, "spf", [SPF_LINE], "v=spf1", TODAY)


def apply(change, tmp_path):
    return apply_zone_change(change, tmp_path / "backups", "192.168.50.20", "tvrtka.test", SPF_VALUE,
                             attempts=2, delay=0)


def test_plan_bumps_serial_only_when_the_block_changes(zone_file):
    change = plan(zone_file)
    assert change.changed and change.new_serial == 2026120701
    assert change.new_text == set_soa_serial(ZONE + SPF_BLOCK, 2026120701)
    assert zone_file.read_text(encoding="utf-8") == ZONE          # planning never writes

    zone_file.write_text(change.new_text, encoding="utf-8", newline="\n")
    again = plan(zone_file)
    assert not again.changed and again.new_serial == 2026120701   # no second serial bump

    (zone_file.parent / "db.tvrtka.test.jnl").write_text("journal", encoding="utf-8")
    with pytest.raises(ZoneEditError, match="dinamička ažuriranja"):
        plan(zone_file)


def test_invalid_candidate_is_rejected_before_the_live_file_is_touched(zone_file, fake_tools):
    fake_tools["fail"]["named-checkzone"] = 1
    with pytest.raises(ZoneEditError, match="named-checkzone je odbio"):
        validate_candidate(plan(zone_file))
    assert zone_file.read_text(encoding="utf-8") == ZONE


def test_apply_writes_reloads_verifies_and_keeps_a_backup(zone_file, fake_tools, tmp_path):
    change = plan(zone_file)
    fake_tools.update(served_serial=change.new_serial, served_txt=(SPF_VALUE,))

    backup = apply(change, tmp_path)
    assert zone_file.read_text(encoding="utf-8") == change.new_text
    assert backup.read_text(encoding="utf-8") == ZONE
    assert fake_tools["calls"] == ["named-checkzone", "rndc"]


@pytest.mark.parametrize("failure", ["named-checkzone", "rndc", "not served"])
def test_apply_restores_the_backup_on_any_failure(zone_file, fake_tools, tmp_path, failure):
    change = plan(zone_file)
    if failure == "not served":
        fake_tools.update(served_serial=2026010501, served_txt=())    # BIND still serves the old zone
    else:
        fake_tools["fail"][failure] = 1
        fake_tools.update(served_serial=change.new_serial, served_txt=(SPF_VALUE,))

    with pytest.raises(ZoneEditError, match="izvorna zona vraćena"):
        apply(change, tmp_path)
    assert zone_file.read_text(encoding="utf-8") == ZONE
    assert fake_tools["calls"][-1] == "rndc"                       # BIND reloaded the restored zone


def test_failed_restore_points_to_the_backup(zone_file, fake_tools, tmp_path):
    fake_tools["fail"]["rndc"] = 2                                 # reload fails, and so does the restore reload
    with pytest.raises(ZoneEditError, match="VRAĆANJE NIJE USPJELO.*sigurnosne kopije"):
        apply(plan(zone_file), tmp_path)


def test_managed_block_supports_hash_comments_for_config_files():
    conf = "Syslog yes\n# Mode sv\n"
    edited = set_managed_block(conf, "dkim", ["Mode v"], exclusive_token=None, comment="#")
    assert edited == (
        "Syslog yes\n# Mode sv\n\n"
        "# BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\nMode v\n# END dmarclab dkim\n"
    )
    assert set_managed_block(edited, "dkim", ["Mode v"], comment="#") == edited      # idempotent
    # the commented-out "# Mode sv" outside the block does not count as an existing Mode option
    assert set_managed_block(edited, "dkim", ["Mode s"], "Mode", comment="#").count("\nMode s\n") == 1
    with pytest.raises(ZoneEditError, match="Nepodržani znak komentara"):
        set_managed_block(conf, "dkim", ["Mode v"], comment="//")


def test_dkim_record_gets_its_own_block_next_to_spf(zone_file):
    zone_file.write_text(ZONE + SPF_BLOCK, encoding="utf-8", newline="\n")
    cfg = replace(load_config(DEFAULT_CONFIG_PATH), zones={"tvrtka.test": PurePosixPath(str(zone_file))})
    value = "v=DKIM1; h=sha256; k=rsa; p=" + "A" * 392          # as long as a 2048-bit key
    line = txt_record("mail._domainkey", value)
    assert line.startswith('mail._domainkey IN TXT "v=DKIM1;') and '" "' in line   # two strings

    change = plan_dkim_publish(cfg, value, TODAY)
    dkim_block = f"\n; BEGIN dmarclab dkim (managed by dmarclab, do not edit by hand)\n{line}\n; END dmarclab dkim\n"
    assert change.new_text == set_soa_serial(ZONE + SPF_BLOCK + dkim_block, 2026120701)   # SPF block untouched

    zone_file.write_text(change.new_text, encoding="utf-8", newline="\n")
    assert not plan_dkim_publish(cfg, value, TODAY).changed                                # idempotent

    zone_file.write_text(ZONE + 'other IN TXT "v=DKIM1; p=XYZ"\n', encoding="utf-8", newline="\n")
    with pytest.raises(ZoneEditError, match="v=DKIM1' već postoji izvan bloka"):
        plan_dkim_publish(cfg, value, TODAY)


# --- DMARC record (R1): built only from the allowed values, own 'dmarc' block ---

@pytest.fixture
def lab_cfg(zone_file):
    """The repository lab.toml, pointed at the temporary zone."""
    return replace(load_config(DEFAULT_CONFIG_PATH), zones={"tvrtka.test": PurePosixPath(str(zone_file))})


def dmarc_block(value):
    return (
        "\n; BEGIN dmarclab dmarc (managed by dmarclab, do not edit by hand)\n"
        f'_dmarc IN TXT "{value}"\n'
        "; END dmarclab dmarc\n"
    )


@pytest.mark.parametrize("policy", ["none", "quarantine", "reject"])
@pytest.mark.parametrize("alignment", ["r", "s"])
def test_dmarc_record_for_every_policy_and_alignment(policy, alignment):
    assert build_dmarc_record(load_config(DEFAULT_CONFIG_PATH), policy, alignment) == (
        f"v=DMARC1; p={policy}; rua=mailto:reports@tvrtka.test; adkim={alignment}; aspf={alignment}"
    )


@pytest.mark.parametrize(("policy", "alignment", "message"), [
    ("None", "r", "Nepodržana DMARC politika"),
    ("block", "r", "Nepodržana DMARC politika"),
    ("", "r", "Nepodržana DMARC politika"),
    ("none", "x", "Nepodržan način usklađivanja"),
    ("none", "relaxed", "Nepodržan način usklađivanja"),
    ("none", "R", "Nepodržan način usklađivanja"),
])
def test_dmarc_record_refuses_values_outside_the_allowed_set(policy, alignment, message):
    with pytest.raises(ZoneEditError, match=message):
        build_dmarc_record(load_config(DEFAULT_CONFIG_PATH), policy, alignment)


def test_dmarc_reports_need_the_senders_reports_mailbox():
    cfg = load_config(DEFAULT_CONFIG_PATH)
    sender = replace(cfg.vms["sender"], mail_users=("zaposlenik", "direktor"))
    with pytest.raises(ZoneEditError, match="korisnika 'reports'"):
        build_dmarc_record(replace(cfg, vms={**cfg.vms, "sender": sender}), "none", "r")


def test_dmarc_record_gets_its_own_block_and_is_idempotent(zone_file, lab_cfg):
    zone_file.write_text(ZONE + SPF_BLOCK, encoding="utf-8", newline="\n")
    initial = "v=DMARC1; p=none; rua=mailto:reports@tvrtka.test; adkim=r; aspf=r"

    change = plan_dmarc_publish(lab_cfg, "none", "r", TODAY)
    assert change.changed and change.new_serial == 2026120701
    assert change.new_text == set_soa_serial(ZONE + SPF_BLOCK + dmarc_block(initial), 2026120701)  # SPF untouched
    assert zone_file.read_text(encoding="utf-8") == ZONE + SPF_BLOCK                  # planning never writes

    zone_file.write_text(change.new_text, encoding="utf-8", newline="\n")
    again = plan_dmarc_publish(lab_cfg, "none", "r", TODAY)
    assert not again.changed and again.new_serial == 2026120701                      # no second serial bump


def test_changing_the_policy_replaces_the_block_and_bumps_the_serial(zone_file, lab_cfg):
    zone_file.write_text(plan_dmarc_publish(lab_cfg, "none", "r", TODAY).new_text, encoding="utf-8", newline="\n")

    change = plan_dmarc_publish(lab_cfg, "reject", "s", TODAY)
    strict = "v=DMARC1; p=reject; rua=mailto:reports@tvrtka.test; adkim=s; aspf=s"
    assert change.changed and change.new_serial == 2026120702
    assert change.new_text == set_soa_serial(ZONE + dmarc_block(strict), 2026120702)
    assert change.new_text.count("v=DMARC1") == 1                                    # replaced, not added


def test_a_dmarc_record_outside_the_block_is_refused(zone_file, lab_cfg):
    zone_file.write_text(ZONE + '_dmarc IN TXT "v=DMARC1; p=reject"\n', encoding="utf-8", newline="\n")
    with pytest.raises(ZoneEditError, match="v=DMARC1' već postoji izvan bloka"):
        plan_dmarc_publish(lab_cfg, "none", "r", TODAY)
    assert zone_file.read_text(encoding="utf-8").count("v=DMARC1") == 1


def test_dmarc_apply_verifies_the_record_and_rolls_back_when_not_served(zone_file, lab_cfg, fake_tools, tmp_path):
    value = build_dmarc_record(lab_cfg, "quarantine", "r")
    change = plan_dmarc_publish(lab_cfg, "quarantine", "r", TODAY)

    fake_tools.update(served_serial=change.new_serial, served_txt=())                # BIND does not serve it
    with pytest.raises(ZoneEditError, match="izvorna zona vraćena"):
        apply_zone_change(change, tmp_path / "first", "192.168.50.20", "_dmarc.tvrtka.test", value,
                          attempts=2, delay=0)
    assert zone_file.read_text(encoding="utf-8") == ZONE

    fake_tools.update(served_txt=(value,))
    backup = apply_zone_change(change, tmp_path / "second", "192.168.50.20", "_dmarc.tvrtka.test", value,
                               attempts=2, delay=0)                              # own folder: same second
    assert zone_file.read_text(encoding="utf-8") == change.new_text
    assert backup.read_text(encoding="utf-8") == ZONE
