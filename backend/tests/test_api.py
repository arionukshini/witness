"""Custody rules, tampering and Registry faults, through the REST API."""

import io
import json
import sqlite3
import zipfile

import pytest

from app.jcs import canonicalize, checksum, sha256_hex

from conftest import wait_until

AGENT = {"X-Witness-Agent-Token": "test-token"}
SOURCE = "srv01:/var/log/auth.log"
LOG = b"first line\nroot login\nlast line\n"


def seal(api, incident_id=None, content=LOG, field="files[]"):
    meta = {
        "incidentId": incident_id,
        "title": "Unauthorized root login on srv01",
        "hostname": "srv01",
        "rule": "root-login",
        "line": "root login",
        "detectedAt": "2026-12-13T09:14:05Z",
        "sources": {"auth.log": SOURCE},
    }
    return api.post("/api/agent/seal", headers=AGENT, data={"meta": json.dumps(meta)}, files=[(field, ("auth.log", content))])


@pytest.fixture
def incident(api):
    return f"/api/incidents/{seal(api).json()['incidentId']}"


def post(api, path, **body):
    return api.post(path, json=body)


def error(response):
    return response.status_code, response.json()["error"]


# --- Sealing ----------------------------------------------------------------


@pytest.mark.parametrize("field", ["files[]", "files"])
def test_seal_creates_an_anchored_incident(api, field):
    sealed = seal(api, field=field).json()
    detail = api.get(f"/api/incidents/{sealed['incidentId']}").json()
    record = detail["versions"][0]["record"]
    assert sealed["version"] == 1 and sealed["anchored"] and sealed["tarId"] == detail["tarId"]
    assert record["event"] == "SEALED" and record["prevChecksum"] is None
    assert record["evidence"][0]["sha256"] == sha256_hex(LOG)
    assert record["evidence"][0]["source"] == SOURCE
    assert sealed["checksum"] == checksum(record)


def test_versions_are_chained(api, incident):
    seal(api, incident.rpartition("/")[2], b"second file")
    detail = post(api, f"{incident}/notes", actingOrg="lumen", text="Seen").json()
    versions = detail["versions"]
    assert [v["record"]["seq"] for v in versions] == [1, 2, 3]
    assert [v["record"]["prevChecksum"] for v in versions[1:]] == [v["checksum"] for v in versions[:-1]]
    assert [e["evidenceId"] for e in versions[-1]["record"]["evidence"]] == ["EV-0001", "EV-0002"]


def test_agent_needs_its_token(api):
    assert error(api.post("/api/agent/heartbeat", json={})) == (401, "bad_agent_token")


def test_errors_have_one_shape(api):
    assert error(api.get("/api/incidents/INC-2026-9999")) == (404, "incident_not_found")
    assert error(api.get("/nope")) == (404, "not_found")
    assert error(post(api, "/api/incidents", title="x", actingOrg="stranger")) == (422, "invalid_request")


# --- Hand-off rules ---------------------------------------------------------


def test_handover_changes_the_holder_only_when_accepted(api, incident):
    offered = post(api, f"{incident}/handover", actingOrg="northpeak", to="sentinel").json()
    assert offered["holder"] == "northpeak"
    assert offered["pendingHandover"] == {"from": "northpeak", "to": "sentinel", "offeredSeq": 2}
    accepted = post(api, f"{incident}/handover/accept", actingOrg="sentinel").json()
    assert accepted["holder"] == "sentinel" and accepted["status"] == "handed_over"
    assert accepted["pendingHandover"] is None
    record = accepted["versions"][-1]["record"]
    assert record["signature"]["orgId"] == "sentinel"
    assert record["handover"]["packageSha256"] == offered["versions"][-1]["record"]["handover"]["packageSha256"]


def test_who_may_do_what(api, incident):
    assert error(post(api, f"{incident}/handover", actingOrg="lumen", to="sentinel")) == (403, "not_holder")
    assert error(post(api, f"{incident}/handover", actingOrg="northpeak", to="northpeak")) == (400, "same_org")
    assert error(post(api, f"{incident}/handover/accept", actingOrg="sentinel")) == (409, "no_pending_handover")
    assert error(post(api, f"{incident}/close", actingOrg="sentinel")) == (403, "not_holder")

    post(api, f"{incident}/handover", actingOrg="northpeak", to="sentinel")
    assert error(post(api, f"{incident}/handover/accept", actingOrg="northpeak")) == (403, "not_recipient")
    assert error(post(api, f"{incident}/handover/accept", actingOrg="lumen")) == (403, "not_recipient")
    assert error(post(api, f"{incident}/handover", actingOrg="northpeak", to="lumen")) == (409, "handover_pending")
    assert error(post(api, f"{incident}/close", actingOrg="northpeak")) == (409, "handover_pending")

    post(api, f"{incident}/handover/accept", actingOrg="sentinel")
    assert error(post(api, f"{incident}/close", actingOrg="northpeak")) == (403, "not_holder")
    assert post(api, f"{incident}/close", actingOrg="sentinel").json()["status"] == "closed"
    assert error(post(api, f"{incident}/notes", actingOrg="sentinel", text="late")) == (409, "incident_closed")


def test_manual_incident_and_upload(api):
    opened = post(api, "/api/incidents", title="Lost laptop", description="", actingOrg="lumen").json()
    assert opened["versions"][0]["record"]["event"] == "OPENED" and opened["holder"] == "lumen"
    url = f"/api/incidents/{opened['incidentId']}/evidence"
    files = [("files[]", ("a.txt", b"a")), ("files[]", ("b.txt", b"b"))]
    assert error(api.post(url, data={"actingOrg": "northpeak"}, files=files)) == (403, "not_holder")
    detail = api.post(url, data={"actingOrg": "lumen", "summary": "Two files"}, files=files).json()
    assert detail["counts"] == {"evidence": 2, "verified": 2, "compromised": 0}
    assert detail["versions"][-1]["record"]["trigger"] is None


def test_package_stops_before_the_offer(api, incident):
    offer = post(api, f"{incident}/handover", actingOrg="northpeak", to="sentinel").json()["versions"][-1]["record"]
    handed_over = api.get(f"{incident}/package", params={"offeredSeq": 2}).content
    assert sha256_hex(handed_over) == offer["handover"]["packageSha256"]
    full = api.get(f"{incident}/package")
    assert "-v2.zip" in full.headers["content-disposition"]
    for content, versions in ((handed_over, 1), (full.content, 2)):
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            manifest = json.loads(archive.read("witness-package.json"))
            assert [v["version"] for v in manifest["incident"]["versions"]] == list(range(1, versions + 1))
            assert archive.read(manifest["files"][0]["path"]) == LOG
            assert "HOW-TO-VERIFY.txt" in archive.namelist()
            assert all(org["checksum"] == checksum(org["data"]) for org in manifest["organizations"])
    assert error(api.get(f"{incident}/package", params={"offeredSeq": 1})) == (404, "package_not_found")


def test_a_swapped_package_cannot_be_accepted(api, incident, settings):
    post(api, f"{incident}/handover", actingOrg="northpeak", to="sentinel")
    next((settings.data_dir / "packages").rglob("*.zip")).write_bytes(b"other")
    assert error(post(api, f"{incident}/handover/accept", actingOrg="sentinel")) == (409, "package_altered")


# --- Evidence that changes --------------------------------------------------


def test_source_changes_are_flagged_and_shown(api, incident):
    incident_id = incident.rpartition("/")[2]
    assert error(api.get(f"{incident}/evidence/EV-0001/diff")) == (404, "no_drift")
    cleaned = b"first line\nlast line\n"
    meta = json.dumps({"hostname": "srv01", "incidentId": incident_id, "source": SOURCE})
    assert api.post("/api/agent/drift", headers=AGENT, data={"meta": meta}, files={"file": ("auth.log", cleaned)}).json() == {"ok": True}
    item = api.get(incident).json()["evidence"][0]
    assert item["status"] == "source_modified" and item["currentSha256"] == sha256_hex(cleaned)
    diff = api.get(f"{incident}/evidence/EV-0001/diff").json()
    assert diff["removed"] == ["root login"] and diff["added"] == []
    assert "-root login" in diff["unifiedDiff"].splitlines()


def test_stored_copy_is_checked(api, incident, settings):
    path = next((settings.data_dir / "evidence").rglob("EV-0001__auth.log"))
    path.write_bytes(b"edited")
    assert api.get(incident).json()["evidence"][0]["status"] == "copy_altered"
    path.unlink()
    detail = api.get(incident).json()
    assert detail["evidence"][0]["status"] == "missing"
    assert detail["counts"] == {"evidence": 1, "verified": 0, "compromised": 1}


def test_insider_is_caught_and_cannot_build_on_the_edit(api, incident, settings):
    incident_id = incident.rpartition("/")[2]
    assert api.get(f"{incident}/onchain").json()["verdict"] == "consistent"
    with sqlite3.connect(settings.db_path) as conn:
        record = json.loads(conn.execute("SELECT record_json FROM versions").fetchone()[0])
        record["evidence"][0]["sha256"] = sha256_hex(b"edited")
        conn.execute(
            "UPDATE versions SET record_json = ?, checksum = ?", (canonicalize(record).decode(), checksum(record))
        )
        conn.execute("UPDATE evidence SET sha256 = ?", (sha256_hex(b"edited"),))
    conn.close()
    next((settings.data_dir / "evidence").rglob("EV-0001__auth.log")).write_bytes(b"edited")

    assert api.get(incident).json()["evidence"][0]["status"] == "verified"
    report = api.get(f"{incident}/onchain").json()
    assert report["verdict"] == "db_tampered" and report["rows"][0]["match"] is False
    assert error(post(api, f"{incident}/notes", actingOrg="northpeak", text="x")) == (409, "db_tampered")
    assert error(seal(api, incident_id)) == (409, "db_tampered")


# --- TAR profiles -----------------------------------------------------------


def test_records_point_to_their_profile(api, incident, compellio):
    by_id = {tar["id"]: json.loads(tar["raw"]) for tar in compellio.stored}
    record = api.get(incident).json()["versions"][0]["record"]
    org = by_id[record["actor"]["orgTar"]]
    for data, name in ((record, "WitnessCustodyRecord"), (org, "WitnessOrganization")):
        assert data["type"] == name
        root, terms = by_id[data["@context"]]["@context"]
        assert name in terms
        assert by_id[root]["@id"] == "https://gateway.satp.ietf.org/asset_schema/"


def test_the_profile_describes_every_field(api, incident, compellio):
    post(api, f"{incident}/handover", actingOrg="northpeak", to="sentinel")
    versions = post(api, f"{incident}/handover/accept", actingOrg="sentinel").json()["versions"]
    profile = next(json.loads(t["raw"]) for t in compellio.stored if t["id"] == versions[0]["record"]["@context"])

    def fields(value):
        if isinstance(value, dict):
            return set(value).union(*(fields(item) for item in value.values()))
        return set().union(*(fields(item) for item in value)) if isinstance(value, list) else set()

    used = set().union(*(fields(version["record"]) for version in versions)) - {"@context"}
    assert used <= set(profile["@context"][1])


# --- Registry and chain faults ----------------------------------------------


def test_registry_receives_canonical_bytes(api, incident, compellio):
    detail = api.get(incident).json()
    sent = next(tar["raw"] for tar in compellio.stored if tar["id"] == detail["tarId"])
    assert sent.encode() == canonicalize(detail["versions"][0]["record"])


def test_a_lost_put_is_sent_again(api, incident, compellio):
    compellio.lose_next_put = True
    post(api, f"{incident}/notes", actingOrg="lumen", text="Lost at first")
    wait_until(lambda: api.get(incident).json()["versions"][-1]["anchored"])
    # The Registry counted the lost one, the chain did not
    tar_id = api.get(incident).json()["tarId"]
    assert [tar["version"] for tar in compellio.stored if tar["id"] == tar_id] == [1, 2, 3]
    post(api, f"{incident}/notes", actingOrg="lumen", text="Afterwards")
    report = api.get(f"{incident}/onchain").json()
    assert report["verdict"] == "consistent" and report["chainTotalVersions"] == 3
    assert all(row["match"] for row in report["rows"])


@pytest.mark.parametrize("new_tar", [True, False])
def test_an_error_after_success_makes_no_duplicate(api, incident, compellio, new_tar):
    def custody_records():
        return sum('"type":"WitnessCustodyRecord"' in tar["raw"] for tar in compellio.stored)

    before = custody_records()
    compellio.fail_after_next_write = True
    if new_tar:
        assert seal(api).json()["anchored"]
    else:
        assert post(api, f"{incident}/notes", actingOrg="lumen", text="x").json()["versions"][-1]["anchored"]
    assert custody_records() == before + 1


@pytest.mark.parametrize("fault", ["registry_up", "chain_up"])
def test_evidence_is_sealed_even_when_services_are_down(api, compellio, fault):
    setattr(compellio, fault, False)
    sealed = seal(api).json()
    assert sealed["tarId"] is None and sealed["anchored"] is False
    incident = f"/api/incidents/{sealed['incidentId']}"
    assert api.get(incident).json()["evidence"][0]["status"] == "verified"
    assert error(api.get(f"{incident}/onchain")) == (409, "not_anchored")
    setattr(compellio, fault, True)
    wait_until(lambda: api.get(incident).json()["versions"][0]["anchored"])
    assert api.get(f"{incident}/onchain").json()["verdict"] == "consistent"


def test_organisations_are_registered_again_after_a_chain_reset(api, compellio):
    before = api.get("/api/orgs").json()
    compellio.contracts.clear()
    compellio.stored.clear()
    seal(api)  # takes an address that used to belong to an organisation
    wait_until(lambda: len(compellio.contracts) == 10)  # incident, line seal, 5 profiles and 3 organisations
    wait_until(lambda: {o["tarId"] for o in api.get("/api/orgs").json()} != {o["tarId"] for o in before})
    for org in api.get("/api/orgs").json():
        stored = next(tar for tar in compellio.stored if tar["id"] == org["tarId"])
        assert json.loads(stored["raw"])["publicKey"] == org["publicKey"]


def test_an_edited_record_is_never_anchored(api, compellio, settings):
    compellio.registry_up = False
    incident = f"/api/incidents/{seal(api).json()['incidentId']}"
    with sqlite3.connect(settings.db_path) as conn:
        record = json.loads(conn.execute("SELECT record_json FROM versions").fetchone()[0])
        record["summary"] = "Nothing happened"
        conn.execute(
            "UPDATE versions SET record_json = ?, checksum = ?", (canonicalize(record).decode(), checksum(record))
        )
    conn.close()
    compellio.registry_up = True
    other = post(api, "/api/incidents", title="Other", actingOrg="lumen").json()  # gives the retry loop time to run
    assert not api.get(incident).json()["versions"][0]["anchored"]
    on_chain = {digest for digests in compellio.contracts.values() for digest in digests}
    assert checksum(other["versions"][0]["record"]).removeprefix("0x") in on_chain
    assert checksum(record).removeprefix("0x") not in on_chain


def test_health(api, compellio):
    def health():
        status = api.get("/api/health").json()
        assert status["chainId"] == 31337 and status["network"] == "local"
        return status["registry"], status["chain"], status["exchange"]

    assert health() == ("ok", "ok", "ok")
    compellio.registry_up = compellio.chain_up = compellio.exchange_up = False
    assert health() == ("down", "down", "down")
