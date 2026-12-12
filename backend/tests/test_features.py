"""The recorder, redacted copies, the threat exchange and incident reports, through the REST API."""

import base64
import hashlib
import io
import json
import sqlite3
import time
import zipfile
from datetime import datetime, timezone

import pytest

from app import recorder
from app.jcs import canonicalize, checksum, sha256_hex
from app.reports import due_dates, one_month_after

from conftest import wait_until
from test_api import AGENT, SOURCE, error, post

ATTACKER = "185.220.101.7"
LOG = "\n".join([
    "Dec 13 09:10:00 srv01 clinic-app[300]: patient Arta Hoxha opened by dr.krasniqi@lumen.example",
    f"Dec 13 09:13:58 srv01 sshd[809]: Failed password for root from {ATTACKER} port 51090 ssh2",
    f"Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from {ATTACKER} port 51122 ssh2",
    "Dec 13 09:14:06 srv01 sshd[815]: Accepted publickey for backup from 8.8.4.4 port 40000 ssh2",
    "Dec 13 09:14:09 srv01 useradd[871]: new user: name=backdoor, UID=1004, GID=1004",
    "Dec 13 09:14:10 srv01 sshd[899]: Failed password for root from 10.0.0.9 port 1 ssh2",
    "",
])


def seal(api, content=LOG.encode(), **extra):
    meta = {
        "title": "Unauthorized root login on srv01",
        "hostname": "srv01",
        "rule": "root-login",
        "line": "root login",
        "detectedAt": datetime.now(timezone.utc).isoformat(),
        "sources": {"auth.log": SOURCE},
        **extra,
    }
    answer = api.post(
        "/api/agent/seal", headers=AGENT, data={"meta": json.dumps(meta)}, files=[("files[]", ("auth.log", content))]
    )
    return f"/api/incidents/{answer.json()['incidentId']}"


@pytest.fixture
def incident(api):
    return seal(api)


def checkpoint(api, content=LOG.encode(), intact=True, **extra):
    file = {"source": SOURCE, "sha256": sha256_hex(content).upper(), "size": len(content), "intact": intact}
    body = {"hostname": "srv01", "intervalSeconds": 5, "files": [file], **extra}
    return api.post("/api/agent/checkpoint", headers=AGENT, json=body).json()


def open_zip(content):
    archive = zipfile.ZipFile(io.BytesIO(content))
    return {name: archive.read(name) for name in archive.namelist()}


def all_fields(value):
    if isinstance(value, dict):
        return set(value).union(*(all_fields(item) for item in value.values()))
    return set().union(*(all_fields(item) for item in value)) if isinstance(value, list) else set()


def assert_profile_describes(compellio, record):
    profile = next(json.loads(tar["raw"]) for tar in compellio.stored if tar["id"] == record["@context"])
    assert all_fields(record) - {"@context"} <= set(profile["@context"][1])


# --- Recorder ---------------------------------------------------------------


def test_checkpoints_are_chained_signed_and_anchored(api, compellio):
    assert [checkpoint(api)["seq"] for _ in range(3)] == [1, 2, 3]
    wait_until(lambda: api.get("/api/hosts").json()[0]["anchoredCount"] == 3)
    host = api.get("/api/hosts/northpeak.srv01").json()
    assert host["state"] == "recording" and host["gaps"] == [] and host["changes"] == []
    versions = host["checkpoints"]
    assert [v["record"]["event"] for v in versions] == ["STARTED", "CHECKPOINT", "CHECKPOINT"]
    assert [v["record"]["prevChecksum"] for v in versions] == [None, versions[0]["checksum"], versions[1]["checksum"]]
    assert versions[0]["record"]["files"][0]["sha256"] == sha256_hex(LOG.encode())
    assert_profile_describes(compellio, versions[0]["record"])
    report = api.get("/api/hosts/northpeak.srv01/onchain").json()
    assert report["verdict"] == "consistent" and report["chainTotalVersions"] == 3
    assert error(api.get("/api/hosts/nobody")) == (404, "host_not_found")


def test_a_restarted_agent_can_ask_for_the_last_checkpoint(api):
    path = "/api/agent/checkpoint?hostname=srv01"
    assert api.get(path, headers=AGENT).json() == {"seq": None, "at": None, "files": []}
    checkpoint(api)
    last = api.get(path, headers=AGENT).json()
    assert last["seq"] == 1 and last["files"][0]["size"] == len(LOG.encode())


def test_a_rewritten_log_shows_up(api):
    checkpoint(api)
    checkpoint(api, b"short", intact=False)
    assert [change["seq"] for change in api.get("/api/hosts").json()[0]["changes"]] == [2]


def test_an_edited_checkpoint_is_found(api, settings):
    checkpoint(api)
    wait_until(lambda: api.get("/api/hosts").json()[0]["anchoredCount"] == 1)
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute("UPDATE checkpoints SET record_json = replace(record_json, 'STARTED', 'STOPPED')")
    conn.close()
    assert api.get("/api/hosts/northpeak.srv01/onchain").json()["verdict"] == "db_tampered"


@pytest.fixture
def impatient(monkeypatch):
    monkeypatch.setattr(recorder, "MIN_SILENCE_S", 1)
    monkeypatch.setattr(recorder, "MISSED_CHECKPOINTS", 0)


def test_silence_opens_a_case_and_the_return_is_noted(api, compellio, impatient):
    checkpoint(api)
    wait_until(lambda: api.get("/api/incidents").json())
    incident = f"/api/incidents/{api.get('/api/incidents').json()[0]['incidentId']}"
    record = api.get(incident).json()["versions"][0]["record"]
    assert record["event"] == "SILENCE" and record["silence"]["lastSeq"] == 1
    assert_profile_describes(compellio, record)
    assert api.get("/api/hosts").json()[0]["state"] == "silent"
    time.sleep(0.2)
    assert len(api.get("/api/incidents").json()) == 1  # reported once

    checkpoint(api, b"cleaned", intact=False)
    notes = [v["record"] for v in api.get(incident).json()["versions"][1:]]
    assert [note["event"] for note in notes] == ["NOTE"] and "auth.log" in notes[0]["summary"]
    host = api.get("/api/hosts/northpeak.srv01").json()
    assert host["checkpoints"][-1]["record"]["event"] == "STARTED"
    assert host["gaps"][0]["changed"] == [SOURCE]


def test_silence_goes_into_the_case_the_agent_was_sealing(api, incident, impatient):
    checkpoint(api, incidentId=incident.rpartition("/")[2])
    wait_until(lambda: api.get(incident).json()["versions"][-1]["record"]["event"] == "SILENCE")
    assert len(api.get("/api/incidents").json()) == 1


def test_a_planned_stop_is_not_silence(api, impatient):
    checkpoint(api)
    checkpoint(api, stopping=True)
    time.sleep(1.5)
    assert api.get("/api/incidents").json() == []
    assert api.get("/api/hosts").json()[0]["state"] == "stopped"


def test_a_seal_names_the_checkpoint_before_it(api):
    before = LOG.encode()[:200]
    seq = checkpoint(api, before)["seq"]
    wait_until(lambda: api.get("/api/hosts").json()[0]["anchoredCount"] == 1)
    incident = seal(api, checkpointSeq=seq)
    record = api.get(incident).json()["versions"][0]["record"]
    manifest = json.loads(open_zip(api.get(f"{incident}/package").content)["witness-package.json"])
    [proof] = manifest["recorder"]
    assert record["recorder"] == {key: proof[key] for key in ("hostId", "tarId", "checksum")} | {"seq": 1}
    assert proof["checksum"] == checksum(proof["data"])
    [file] = proof["data"]["files"]
    assert sha256_hex(LOG.encode()[: file["size"]]) == file["sha256"]


# --- Redacted copies --------------------------------------------------------


def redact(api, incident, hide, **extra):
    body = {"actingOrg": "lumen", "recipient": "Insurer", "reason": "Patient names", "files": {"EV-0001": hide}}
    return post(api, f"{incident}/redacted", **{**body, **extra})


def line_seal_is_anchored(api, incident):
    def ready():
        answer = redact(api, incident, [])
        assert answer.status_code == 200 or answer.json()["error"] == "not_anchored"
        return answer.status_code == 200

    wait_until(ready)


def test_a_redacted_copy_proves_what_it_shows(api, incident, compellio):
    line_seal_is_anchored(api, incident)
    detail = redact(api, incident, [1]).json()
    version = detail["versions"][-1]
    assert version["record"]["event"] == "REDACTED"
    assert version["record"]["redaction"]["files"] == [{"evidenceId": "EV-0001", "lines": 7, "hidden": 1}]
    assert_profile_describes(compellio, version["record"])

    content = api.get(f"{incident}/redacted/{version['version']}").content
    assert sha256_hex(content) == version["record"]["redaction"]["packageSha256"]
    parts = open_zip(content)
    manifest = json.loads(parts["witness-redacted.json"])
    assert b"Hoxha" not in b"".join(parts.values())
    # With the hash of the whole file, a hidden name could be guessed
    assert sha256_hex(LOG.encode()).encode() not in b"".join(parts.values())

    # Everything a receiver needs, computed without our own code
    [file], [sealed] = manifest["files"], manifest["seal"]["data"]["files"]
    leaves = [
        bytes.fromhex(line["leaf"]) if "leaf" in line
        else hashlib.sha256(bytes.fromhex(line["salt"]) + line["text"].encode()).digest()
        for line in file["lines"]
    ]
    assert hashlib.sha256(b"".join(leaves)).hexdigest() == sealed["root"] and len(leaves) == sealed["lines"]
    assert checksum(manifest["seal"]["data"]) == manifest["seal"]["checksum"]
    address = manifest["seal"]["tarId"].rpartition(":")[2]
    assert "0x" + compellio.contracts[address][manifest["seal"]["version"] - 1] == manifest["seal"]["checksum"]
    assert_profile_describes(compellio, manifest["seal"]["data"])


def test_personal_data_is_suggested(api, incident):
    lines = api.get(f"{incident}/evidence/EV-0001/lines").json()["lines"]
    assert [line["n"] for line in lines if line["personal"]] == [1]
    assert "\n".join(line["text"] for line in lines) == LOG


def test_redaction_refuses_bad_input(api, incident, settings):
    line_seal_is_anchored(api, incident)
    assert error(redact(api, incident, [99])) == (422, "invalid_request")
    assert error(redact(api, incident, [], files={"EV-0009": []})) == (404, "evidence_not_found")
    assert error(api.get(f"{incident}/redacted/1")) == (404, "package_not_found")
    binary = seal(api, b"\x00\x01")
    assert error(api.get(f"{binary}/evidence/EV-0001/lines")) == (409, "not_redactable")
    next((settings.data_dir / "evidence").rglob("EV-0001__auth.log")).write_bytes(b"edited")
    assert error(redact(api, incident, [1])) == (409, "copy_altered")


# --- Threat exchange --------------------------------------------------------


def share(api, incident, *indicators, org="northpeak"):
    chosen = [{"kind": kind, "value": value} for kind, value in indicators]
    return post(api, f"{incident}/share", actingOrg=org, indicators=chosen)


def test_candidates_come_from_the_evidence(api, incident):
    found = {item["value"]: item for item in api.get(f"{incident}/indicators").json()}
    assert set(found) == {ATTACKER, "8.8.4.4", "backdoor"}  # not our own 10.0.0.9
    assert found[ATTACKER]["suggested"] and found[ATTACKER]["lines"] == 2
    assert not found["8.8.4.4"]["suggested"]
    assert found[ATTACKER]["pattern"] == f"[ipv4-addr:value = '{ATTACKER}']"


def test_a_shared_warning_reaches_the_others(api, incident, compellio):
    record = share(api, incident, ("ip", ATTACKER), ("user", "backdoor")).json()["versions"][-1]["record"]
    assert record["event"] == "SHARED" and record["share"]["via"] == "BCBCTI"
    assert_profile_describes(compellio, record)
    threats = {item["value"]: item for item in api.get("/api/threats").json()}
    threat = threats[ATTACKER]
    assert threat["trusted"] and threat["sharedBy"] == "northpeak" and threat["incidentId"] in incident
    assert threat["tarId"] == record["share"]["indicators"][0]["tarId"]

    def for_agents(org):
        return {item["value"] for item in api.get(f"/api/agent/threats?orgId={org}", headers=AGENT).json()}

    assert for_agents("lumen") == {ATTACKER, "backdoor"} and for_agents("northpeak") == set()
    assert error(share(api, incident, ("ip", ATTACKER))) == (409, "already_shared")
    assert error(share(api, incident, ("ip", "1.1.1.1"))) == (400, "unknown_indicator")

    digest = record["share"]["indicators"][0]["sha256"]

    name = base64.urlsafe_b64encode(bytes.fromhex(digest)).decode().rstrip("=")
    assert api.get(f"/stix/objects/{name}.json").json()["id"] == threat["stixId"]


def stix(value="10.1.2.3", **extra):
    moment = "2026-12-13T10:00:00.000Z"
    return {
        "type": "indicator", "spec_version": "2.1", "id": "indicator--11111111-2222-4333-8444-555555555555",
        "created": moment, "modified": moment, "valid_from": moment, "name": "Block this",
        "pattern": f"[ipv4-addr:value = '{value}']", "pattern_type": "stix", **extra,
    }


def test_a_planted_warning_is_not_trusted(api, compellio):
    compellio.publish(stix())
    wait_until(lambda: api.get("/api/threats").json())
    [threat] = api.get("/api/threats").json()
    assert threat["checks"] == {"content": True, "chain": True, "signature": False}
    assert not threat["trusted"] and "signed" in threat["problem"]
    assert api.get("/api/agent/threats?orgId=lumen", headers=AGENT).json() == []
    sighting = {"orgId": "lumen", "hostname": "clinic01", "stixId": threat["stixId"], "line": "x", "action": "seen",
                "seenAt": "2026-12-13T10:00:00Z"}
    assert error(api.post("/api/agent/sighting", headers=AGENT, json=sighting)) == (404, "threat_not_found")


def test_a_false_newer_version_does_not_replace_a_warning(api, incident, compellio):
    share(api, incident, ("ip", ATTACKER))
    genuine = api.get("/api/threats").json()[0]
    compellio.publish({**genuine["stix"], "modified": "2027-01-01T00:00:00.000Z", "pattern": "[ipv4-addr:value = '1.1.1.1']"})
    wait_until(lambda: api.get("/api/threats").json()[0]["rejectedVersions"] == 1)
    [threat] = api.get("/api/threats").json()
    assert threat["trusted"] and threat["value"] == ATTACKER


def test_a_warning_changed_in_the_exchange_is_found(api, incident, compellio):
    share(api, incident, ("ip", ATTACKER))
    genuine = api.get("/api/threats").json()[0]["stix"]
    changed = {**genuine, "id": "indicator--11111111-2222-4333-8444-555555555555"}
    compellio.publish(changed, described=genuine)
    wait_until(lambda: len(api.get("/api/threats").json()) == 2)
    threat = next(item for item in api.get("/api/threats").json() if item["stixId"] == changed["id"])
    assert threat["checks"] == {"content": False, "chain": True, "signature": False}


def test_checks_can_be_repeated(api, incident, compellio):
    share(api, incident, ("ip", ATTACKER))
    threat = api.get("/api/threats").json()[0]
    assert post(api, f"/api/threats/{threat['stixId']}/check").json()["trusted"]
    compellio.contracts[threat["tarId"].rpartition(":")[2]][0] = "00" * 32
    assert post(api, f"/api/threats/{threat['stixId']}/check").json()["checks"]["chain"] is False
    assert api.get("/api/agent/threats?orgId=lumen", headers=AGENT).json() == []


def test_a_sighting_is_signed_by_who_saw_it(api, incident, compellio):
    share(api, incident, ("ip", ATTACKER))
    threat = api.get("/api/agent/threats?orgId=lumen", headers=AGENT).json()[0]
    body = {"orgId": "lumen", "hostname": "clinic01", "stixId": threat["stixId"], "line": f"from {ATTACKER}",
            "action": "blocked", "seenAt": "2026-12-13T10:00:00Z"}
    assert [api.post("/api/agent/sighting", headers=AGENT, json=body).json()["new"] for _ in range(2)] == [True, False]
    wait_until(lambda: api.get("/api/threats").json()[0]["sightings"][0]["tarId"])
    published = compellio.collection[-1][0]
    assert published["type"] == "sighting" and published["sighting_of_ref"] == threat["stixId"]
    assert published["x_witness_signature"]["orgId"] == "lumen"
    assert len(api.get("/api/threats").json()) == 1  # a sighting is not a warning


def test_nothing_is_recorded_if_the_exchange_is_down(api, incident, compellio):
    compellio.exchange_up = False
    assert error(share(api, incident, ("ip", ATTACKER))) == (503, "exchange_unreachable")
    assert len(api.get(incident).json()["versions"]) == 1


# --- Incident reports -------------------------------------------------------


def test_deadlines():
    aware = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)
    due = due_dates(aware, None)
    assert [due[stage].isoformat()[:16] for stage in due] == ["2026-12-14T09:00", "2026-12-16T09:00", "2027-01-16T09:00"]
    assert due_dates(aware, aware)["final_report"].day == 13
    assert one_month_after(datetime(2027, 1, 31)) == datetime(2027, 2, 28)


def test_a_report_is_drafted_filed_and_packed(api, incident, compellio):
    overview = api.get(f"{incident}/reports").json()
    assert [stage["state"] for stage in overview["stages"]] == ["open"] * 3
    draft = api.get(f"{incident}/reports/early_warning/draft").json()
    fields = {field["key"]: field["value"] for field in draft["fields"]}
    assert "root login" in fields["summary"] and fields["unlawful"] == "yes"
    assert draft["facts"]["evidence"][0]["sha256"] == sha256_hex(LOG.encode())

    def send(**changes):
        return post(api, f"{incident}/reports", actingOrg="lumen", stage="early_warning",
                    recipient="Cyber Security Agency", fields={**fields, **changes})

    assert error(send(summary=" ")) == (422, "invalid_request")
    assert error(send(unlawful="perhaps")) == (422, "invalid_request")
    version = send().json()["versions"][-1]
    assert version["record"]["event"] == "REPORTED" and version["record"]["report"]["onTime"] is True
    assert_profile_describes(compellio, version["record"])
    assert error(send()) == (409, "already_filed")

    stage = api.get(f"{incident}/reports").json()["stages"][0]
    assert stage["state"] == "filed" and stage["filed"]["seq"] == 2
    document = api.get(f"{incident}/reports/early_warning").content
    assert sha256_hex(document) == stage["filed"]["documentSha256"]
    parts = open_zip(api.get(f"{incident}/package").content)
    [listed] = json.loads(parts["witness-package.json"])["reports"]
    assert listed == {"stage": "early_warning", "seq": 2, "path": "reports/early_warning.json"}
    assert parts[listed["path"]] == document == canonicalize(json.loads(document))
    assert error(api.get(f"{incident}/reports/final_report")) == (404, "report_not_found")


def test_a_late_report_says_so(api, incident, settings, monkeypatch):
    monkeypatch.setattr("app.reports.now_iso", lambda: "2030-01-01T00:00:00Z")
    monkeypatch.setattr("app.reports.utc_now", lambda: datetime(2030, 1, 1, tzinfo=timezone.utc))
    assert api.get(f"{incident}/reports").json()["stages"][0]["state"] == "overdue"
    fields = {"summary": "x", "unlawful": "yes", "crossBorder": "no"}
    post(api, f"{incident}/reports", actingOrg="lumen", stage="early_warning", recipient="Agency", fields=fields)
    assert api.get(f"{incident}/reports").json()["stages"][0]["state"] == "filed_late"


def test_an_agent_can_work_for_another_organisation(api):
    detail = api.get(seal(api, orgId="lumen", hostname="clinic01")).json()
    assert detail["holder"] == "lumen"
    assert detail["versions"][0]["record"]["signature"]["orgId"] == "lumen"


def test_the_first_checkpoint_has_nothing_to_differ_from(api):
    checkpoint(api, intact=False)
    assert api.get("/api/hosts").json()[0]["changes"] == []
