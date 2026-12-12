"""Incident reports to the authorities: the deadlines, a first draft, and proof of what was reported when.

Witness does not send anything. It records the exact report that was sent, so
the company can prove later that it reported in time, and what it knew then.

The deadlines are those of Article 23(4) of the NIS2 directive (EU) 2022/2555.
The government's draft of Kosovo's Law 08/L-173 on cyber security also gives
operators of essential services 24 hours (Article 6). This is not legal advice.
"""

import asyncio
import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta

from .clock import iso, now_iso, utc_now
from .errors import ApiError
from .incidents import Incidents, report_path
from .jcs import canonicalize, sha256_hex
from .orgs import Organizations

FRAMEWORK = "NIS2"


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class Stage:
    stage: str
    title: str
    basis: str
    fields: tuple[Field, ...]


YES_NO = ("yes", "no", "not known yet")

STAGES = [
    Stage(
        "early_warning",
        "Early warning",
        "NIS2 Article 23(4)(a): within 24 hours of becoming aware",
        (
            Field("summary", "What happened"),
            Field("unlawful", "Caused by an unlawful or malicious act?", YES_NO),
            Field("crossBorder", "Could it affect other countries?", YES_NO),
        ),
    ),
    Stage(
        "notification",
        "Incident notification",
        "NIS2 Article 23(4)(b): within 72 hours of becoming aware",
        (
            Field("summary", "What happened, with updates since the early warning"),
            Field("severity", "Severity", ("low", "medium", "high", "critical")),
            Field("impact", "Impact"),
            Field("indicators", "Indicators of compromise"),
        ),
    ),
    Stage(
        "final_report",
        "Final report",
        "NIS2 Article 23(4)(d): within one month of the incident notification",
        (
            Field("description", "Detailed description, severity and impact"),
            Field("rootCause", "Type of threat or root cause"),
            Field("measures", "Measures taken and ongoing"),
            Field("crossBorder", "Effect on other countries"),
        ),
    ),
]
BY_NAME = {stage.stage: stage for stage in STAGES}


def one_month_after(moment: datetime) -> datetime:
    year, month = (moment.year + 1, 1) if moment.month == 12 else (moment.year, moment.month + 1)
    return moment.replace(year=year, month=month, day=min(moment.day, calendar.monthrange(year, month)[1]))


def due_dates(aware: datetime, notified: datetime | None) -> dict[str, datetime]:
    """Until the notification is filed, the final report is counted from its deadline."""
    notification = aware + timedelta(hours=72)
    return {
        "early_warning": aware + timedelta(hours=24),
        "notification": notification,
        "final_report": one_month_after(notified or notification),
    }


class Reports:
    def __init__(self, orgs: Organizations, incidents: Incidents):
        self._orgs = orgs
        self._incidents = incidents
        self._filing = asyncio.Lock()  # each report is recorded once

    def overview(self, incident_id: str) -> dict:
        detail = self._incidents.detail(incident_id)
        records = [version["record"] for version in detail["versions"]]
        filed = {record["report"]["stage"]: record for record in records if record["event"] == "REPORTED"}
        aware = datetime.fromisoformat(records[0]["at"])
        notified = datetime.fromisoformat(filed["notification"]["at"]) if "notification" in filed else None
        due = due_dates(aware, notified)
        now = utc_now()
        stages = []
        for stage in STAGES:
            record = filed.get(stage.stage)
            if record:
                state = "filed" if record["report"]["onTime"] else "filed_late"
            else:
                state = "overdue" if now > due[stage.stage] else "open"
            stages.append({
                "stage": stage.stage,
                "title": stage.title,
                "basis": stage.basis,
                "dueAt": record["report"]["dueAt"] if record else iso(due[stage.stage]),
                "state": state,
                "filed": {
                    "at": record["at"],
                    "by": record["actor"]["orgId"],
                    "recipient": record["report"]["recipient"],
                    "seq": record["seq"],
                    "documentSha256": record["report"]["documentSha256"],
                } if record else None,
            })
        return {"framework": FRAMEWORK, "awareAt": records[0]["at"], "stages": stages}

    def draft(self, incident_id: str, stage_name: str) -> dict:
        """A first draft from sealed facts only. A person has to check and finish it."""
        stage = BY_NAME[stage_name]
        detail = self._incidents.detail(incident_id)
        records = [version["record"] for version in detail["versions"]]
        seals = [record for record in records if record["trigger"]]
        story = " ".join(f"{record['at']}: {record['summary']}." for record in records if record["event"] in ("OPENED", "SEALED", "SILENCE"))
        shared = [
            f"{item['kind']} {item['value']}"
            for record in records if record["event"] == "SHARED"
            for item in record["share"]["indicators"]
        ]
        suggested = {
            "summary": f"{detail['title']}. {story}",
            "description": f"{detail['title']}. {story}",
            "unlawful": "yes" if seals else "not known yet",
            "crossBorder": "not known yet",
            "severity": "high" if seals else "medium",
            "indicators": ", ".join(shared),
        }
        return {
            "stage": stage.stage,
            "title": stage.title,
            "basis": stage.basis,
            "fields": [
                {"key": f.key, "label": f.label, "choices": list(f.choices), "value": suggested.get(f.key, "")}
                for f in stage.fields
            ],
            "facts": self._facts(detail),
        }

    @staticmethod
    def _facts(detail: dict) -> dict:
        """What the report can prove, straight from the custody records."""
        return {
            "incidentTar": detail["tarId"],
            "custodyVersions": len(detail["versions"]),
            "firstSealedAt": detail["versions"][0]["record"]["at"],
            "evidence": [
                {"evidenceId": e["evidenceId"], "name": e["name"], "source": e["source"], "sha256": e["sha256"]}
                for e in detail["evidence"]
            ],
        }

    async def file(self, incident_id: str, acting: str, stage_name: str, recipient: str, fields: dict[str, str]) -> dict:
        async with self._filing:
            return await self._file(incident_id, acting, stage_name, recipient, fields)

    async def _file(self, incident_id: str, acting: str, stage_name: str, recipient: str, fields: dict[str, str]) -> dict:
        stage = BY_NAME[stage_name]
        overview = self.overview(incident_id)
        current = next(item for item in overview["stages"] if item["stage"] == stage_name)
        if current["filed"]:
            raise ApiError(409, "already_filed", f"The {stage.title.lower()} of {incident_id} was already recorded.")
        missing = [f.label for f in stage.fields if not fields.get(f.key, "").strip()]
        if missing:
            raise ApiError(422, "invalid_request", f"Please fill in: {', '.join(missing)}.")
        wrong = [f.label for f in stage.fields if f.choices and fields[f.key] not in f.choices]
        if wrong:
            raise ApiError(422, "invalid_request", f"Please choose one of the given answers for: {', '.join(wrong)}.")
        await self._incidents.require_open(incident_id, acting)
        org = self._orgs.get(acting)
        filed_at = now_iso()
        on_time = filed_at <= current["dueAt"]
        detail = self._incidents.detail(incident_id)
        document = canonicalize({
            "type": "WitnessIncidentReport",
            "schema": 1,
            "incidentId": incident_id,
            "title": detail["title"],
            "framework": overview["framework"],
            "stage": stage.stage,
            "stageTitle": stage.title,
            "basis": stage.basis,
            "recipient": recipient,
            "organisation": {"orgId": acting, "name": org["name"], "tarId": org["tar_id"]},
            "awareAt": overview["awareAt"],
            "dueAt": current["dueAt"],
            "filedAt": filed_at,
            "answers": [{"question": f.label, "answer": fields[f.key].strip()} for f in stage.fields],
            "facts": self._facts(detail),
        })
        self._incidents.save_file(report_path(incident_id, stage.stage), document)
        return await self._incidents.add_event(
            incident_id,
            acting,
            "REPORTED",
            f"{org['name']} reported to {recipient}: {stage.title.lower()}, {'on time' if on_time else 'after the deadline'}",
            {"report": {
                "framework": overview["framework"],
                "stage": stage.stage,
                "recipient": recipient,
                "dueAt": current["dueAt"],
                "onTime": on_time,
                "documentSha256": sha256_hex(document),
            }},
        )

    def document(self, incident_id: str, stage_name: str) -> bytes:
        content = self._incidents.read_file(report_path(incident_id, stage_name))
        if content is None:
            raise ApiError(404, "report_not_found", f"{incident_id} has no {BY_NAME[stage_name].title.lower()} yet.")
        return content
