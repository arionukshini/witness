"""REST API (contract section 7). Run it from backend/ with: uvicorn app.main:app --port 8000"""

import asyncio
import base64
import binascii
import hmac
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from typing import Annotated, Literal, TypeVar

import httpx
from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, ValidationError
from starlette.datastructures import FormData, UploadFile
from starlette.exceptions import HTTPException

from .anchoring import Anchorer
from .chain import Chain, ChainError
from .compare import onchain_report
from .config import DEFAULT_TOKEN, Settings, load_settings
from .copies import RedactedCopies
from .db import Database
from .errors import ApiError
from .exchange import Exchange
from .incidents import Incidents, Upload, base_name
from .orgs import AGENT_ORG, Organizations, public_view
from .profiles import Profiles
from .recorder import Recorder
from .registry import Registry
from .reports import Reports
from .taxii import Taxii

log = logging.getLogger("witness.api")

MAX_FILE_MB = 50
CONSOLE_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]

OrgId = Literal["northpeak", "lumen", "sentinel"]
StageName = Literal["early_warning", "notification", "final_report"]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
OptionalText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=8000)]
Hostname = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$", to_lower=True)]
Model = TypeVar("Model", bound=BaseModel)


class NewIncident(BaseModel):
    title: Text
    description: OptionalText = ""
    actingOrg: OrgId


class Acting(BaseModel):
    actingOrg: OrgId


class Note(Acting):
    text: Text


class Handover(Acting):
    to: OrgId


class EvidenceForm(Acting):
    summary: OptionalText = ""


class SharedIndicator(BaseModel):
    kind: Literal["ip", "user", "url"]
    value: Text


class Share(Acting):
    indicators: list[SharedIndicator] = Field(min_length=1, max_length=20)
    note: OptionalText = ""


class RedactedCopy(Acting):
    recipient: Text
    reason: Text
    # Evidence id -> numbers of the lines to hide, starting at 1. An empty list shows the whole file
    files: dict[str, list[int]] = Field(min_length=1)


class Report(Acting):
    stage: StageName
    recipient: Text
    fields: dict[str, OptionalText]


class SealMeta(BaseModel):
    orgId: OrgId = AGENT_ORG
    incidentId: str | None = None
    checkpointSeq: int | None = None
    title: Text
    hostname: Text
    rule: Text
    line: Annotated[str, StringConstraints(max_length=8000)]  # evidence, so keep its whitespace
    detectedAt: AwareDatetime
    sources: dict[str, str] = {}


class RecordedFile(BaseModel):
    source: Text
    kind: Literal["log", "file"] = "log"
    sha256: Sha256
    size: int = Field(ge=0)
    intact: bool


class Checkpoint(BaseModel):
    orgId: OrgId = AGENT_ORG
    hostname: Hostname
    intervalSeconds: int = Field(ge=1, le=86400)
    files: list[RecordedFile]
    incidentId: str | None = None
    stopping: bool = False


class Sighting(BaseModel):
    orgId: OrgId
    hostname: Hostname
    stixId: Text
    line: Annotated[str, StringConstraints(max_length=8000)]
    action: Literal["seen", "blocked"]
    seenAt: AwareDatetime


class SourceReport(BaseModel):
    source: Text
    sha256: Sha256
    size: int = Field(ge=0)
    appendOnly: bool


class Heartbeat(BaseModel):
    hostname: str
    incidentId: str | None = None
    files: list[SourceReport]


class DriftMeta(BaseModel):
    incidentId: str
    source: Text


def _error(status: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse({"error": code, "detail": detail}, status_code=status)


def _zip(name: str, content: bytes) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{name}"'}
    return Response(content, media_type="application/zip", headers=headers)


def _describe(errors: list[dict]) -> str:
    return "; ".join(f"{'.'.join(str(part) for part in e['loc'])}: {e['msg']}" for e in errors)


def _parse(model: type[Model], raw: str | dict) -> Model:
    try:
        return model.model_validate_json(raw) if isinstance(raw, str) else model.model_validate(raw)
    except ValidationError as exc:
        raise ApiError(422, "invalid_request", _describe(exc.errors())) from exc


def _form_text(form: FormData, name: str) -> str:
    value = form.get(name)
    if not isinstance(value, str):
        raise ApiError(422, "invalid_request", f"The form field {name} is missing.")
    return value


async def _read(file: UploadFile) -> bytes:
    limit = MAX_FILE_MB * 1024 * 1024
    content = await file.read(limit + 1)
    if len(content) > limit:
        raise ApiError(413, "file_too_large", f"{file.filename} is larger than {MAX_FILE_MB} MB.")
    return content


async def _uploads(form: FormData, sources: dict[str, str], origin: str) -> list[Upload]:
    """Accepts the form field with and without brackets."""
    files = [f for f in form.getlist("files[]") + form.getlist("files") if isinstance(f, UploadFile) and f.filename]
    if not files:
        raise ApiError(422, "no_files", "Send at least one file in the form field files[].")
    return [
        Upload(
            name=base_name(file.filename),
            content=await _read(file),
            source=sources.get(file.filename) or f"{origin}:{base_name(file.filename)}",
        )
        for file in files
    ]


def create_app(
    settings: Settings | None = None,
    registry: Registry | None = None,
    chain: Chain | None = None,
    taxii: Taxii | None = None,
) -> FastAPI:
    """Tests pass in their own Registry, chain and threat exchange."""
    settings = settings or load_settings()
    client = httpx.AsyncClient()
    registry = registry or Registry(settings.registry_url, client)
    chain = chain or Chain(settings.chain_rpc, client)
    taxii = taxii or Taxii(settings.exchange_url, client)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.agent_token == DEFAULT_TOKEN:
            log.warning("WITNESS_AGENT_TOKEN is still the default. Set your own in .env.")
        db = Database(settings.db_path)
        db.create()
        orgs = Organizations(settings, db)
        orgs.create_missing()
        profiles = Profiles(db)
        anchorer = Anchorer(db, registry, chain, orgs, profiles)
        app.state.orgs = orgs
        incidents = Incidents(settings, db, orgs, profiles, registry, chain, anchorer)
        app.state.incidents = incidents
        app.state.recorder = Recorder(db, orgs, profiles, anchorer, incidents)
        app.state.exchange = Exchange(db, orgs, incidents, registry, chain, taxii)
        app.state.copies = RedactedCopies(db, orgs, incidents)
        app.state.reports = Reports(orgs, incidents)
        loops = (anchorer.run_forever(), app.state.recorder.watch(), app.state.exchange.run_forever())
        workers = [asyncio.create_task(loop) for loop in loops]
        yield
        for worker in workers:
            worker.cancel()
            with suppress(asyncio.CancelledError):
                await worker
        await client.aclose()

    app = FastAPI(title="Witness", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CONSOLE_ORIGINS,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )

    # --- Errors -------------------------------------------------------------

    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.detail)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        return _error(422, "invalid_request", _describe(exc.errors()))

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return _error(exc.status_code, "not_found" if exc.status_code == 404 else "http_error", str(exc.detail))

    @app.exception_handler(UnicodeEncodeError)
    async def unicode_error(_: Request, __: UnicodeEncodeError) -> JSONResponse:
        return _error(422, "invalid_request", "The text contains characters that are not valid Unicode.")

    # --- Dependencies -------------------------------------------------------

    def service(name: str) -> Callable[[Request], object]:
        def find(request: Request) -> object:
            return getattr(request.app.state, name)

        return find

    def agent_only(token: Annotated[str, Header(alias="X-Witness-Agent-Token")] = "") -> None:
        if not hmac.compare_digest(token.encode(), settings.agent_token.encode()):
            raise ApiError(401, "bad_agent_token", "The X-Witness-Agent-Token header is missing or wrong.")

    Service = Annotated[Incidents, Depends(service("incidents"))]
    RecorderService = Annotated[Recorder, Depends(service("recorder"))]
    ExchangeService = Annotated[Exchange, Depends(service("exchange"))]
    CopyService = Annotated[RedactedCopies, Depends(service("copies"))]
    ReportService = Annotated[Reports, Depends(service("reports"))]
    agent = [Depends(agent_only)]

    # --- Status -------------------------------------------------------------

    @app.get("/api/health")
    async def health() -> dict:
        async def chain_id() -> int | None:
            try:
                return await chain.chain_id(timeout=3)
            except ChainError:
                return None

        registry_up, found, exchange_up = await asyncio.gather(registry.is_up(), chain_id(), taxii.is_up())
        shown = settings.chain_id if found is None else found
        return {
            "registry": "ok" if registry_up else "down",
            "chain": "down" if found is None else "ok",
            "exchange": "ok" if exchange_up else "down",
            "chainId": shown,
            "network": settings.network(shown),
        }

    @app.get("/api/orgs")
    async def orgs(request: Request) -> list[dict]:
        return [public_view(org) for org in request.app.state.orgs.all()]

    # --- Incidents ----------------------------------------------------------

    @app.get("/api/incidents")
    async def list_incidents(service: Service) -> list[dict]:
        return service.list_all()

    @app.post("/api/incidents")
    async def open_incident(body: NewIncident, service: Service) -> dict:
        return await service.open(body.title, body.description, body.actingOrg)

    @app.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: str, service: Service) -> dict:
        return service.detail(incident_id)

    @app.post("/api/incidents/{incident_id}/evidence")
    async def add_evidence(incident_id: str, request: Request, service: Service) -> dict:
        async with request.form() as form:
            fields = _parse(EvidenceForm, {k: v for k, v in form.items() if isinstance(v, str)})
            uploads = await _uploads(form, {}, "upload")
        return await service.add_evidence(incident_id, fields.actingOrg, fields.summary, uploads)

    @app.post("/api/incidents/{incident_id}/notes")
    async def add_note(incident_id: str, body: Note, service: Service) -> dict:
        return await service.add_note(incident_id, body.actingOrg, body.text)

    @app.post("/api/incidents/{incident_id}/handover")
    async def offer_handover(incident_id: str, body: Handover, service: Service) -> dict:
        return await service.offer_handover(incident_id, body.actingOrg, body.to)

    @app.post("/api/incidents/{incident_id}/handover/accept")
    async def accept_handover(incident_id: str, body: Acting, service: Service) -> dict:
        return await service.accept_handover(incident_id, body.actingOrg)

    @app.post("/api/incidents/{incident_id}/close")
    async def close_incident(incident_id: str, body: Acting, service: Service) -> dict:
        return await service.close(incident_id, body.actingOrg)

    @app.get("/api/incidents/{incident_id}/onchain")
    async def onchain(incident_id: str, service: Service) -> dict:
        return await service.onchain(incident_id)

    @app.get("/api/incidents/{incident_id}/package")
    async def package(incident_id: str, service: Service, offeredSeq: int | None = None) -> Response:
        """`offeredSeq` returns the exact zip that was handed over with that offer."""
        return _zip(*service.package(incident_id, offeredSeq))

    @app.get("/api/incidents/{incident_id}/evidence/{evidence_id}/diff")
    async def diff(incident_id: str, evidence_id: str, service: Service) -> dict:
        return service.diff(incident_id, evidence_id)

    # --- Redacted copies ----------------------------------------------------

    @app.get("/api/incidents/{incident_id}/evidence/{evidence_id}/lines")
    async def evidence_lines(incident_id: str, evidence_id: str, service: CopyService) -> dict:
        return service.lines(incident_id, evidence_id)

    @app.post("/api/incidents/{incident_id}/redacted")
    async def make_redacted_copy(incident_id: str, body: RedactedCopy, service: CopyService) -> dict:
        hide = {evidence_id: set(numbers) for evidence_id, numbers in body.files.items()}
        return await service.create(incident_id, body.actingOrg, body.recipient, body.reason, hide)

    @app.get("/api/incidents/{incident_id}/redacted/{seq}")
    async def redacted_copy(incident_id: str, seq: int, service: CopyService) -> Response:
        """`seq` is the version whose event is REDACTED."""
        return _zip(*service.get(incident_id, seq))

    # --- Incident reports ---------------------------------------------------

    @app.get("/api/incidents/{incident_id}/reports")
    async def reports(incident_id: str, service: ReportService) -> dict:
        return service.overview(incident_id)

    @app.post("/api/incidents/{incident_id}/reports")
    async def file_report(incident_id: str, body: Report, service: ReportService) -> dict:
        return await service.file(incident_id, body.actingOrg, body.stage, body.recipient, body.fields)

    @app.get("/api/incidents/{incident_id}/reports/{stage}/draft")
    async def report_draft(incident_id: str, stage: StageName, service: ReportService) -> dict:
        return service.draft(incident_id, stage)

    @app.get("/api/incidents/{incident_id}/reports/{stage}")
    async def report_document(incident_id: str, stage: StageName, service: ReportService) -> Response:
        """The exact bytes whose hash is in the custody record."""
        return Response(service.document(incident_id, stage), media_type="application/json")

    # --- Threat exchange ----------------------------------------------------

    @app.get("/api/incidents/{incident_id}/indicators")
    async def indicator_candidates(incident_id: str, service: ExchangeService) -> list[dict]:
        return service.candidates(incident_id)

    @app.post("/api/incidents/{incident_id}/share")
    async def share(incident_id: str, body: Share, service: ExchangeService) -> dict:
        chosen = list(dict.fromkeys((item.kind, item.value) for item in body.indicators))
        return await service.share(incident_id, body.actingOrg, chosen, body.note)

    @app.get("/api/threats")
    async def threats(service: ExchangeService) -> list[dict]:
        return service.threats()

    @app.post("/api/threats/{stix_id}/check")
    async def check_threat(stix_id: str, service: ExchangeService) -> dict:
        return await service.check_again(stix_id)

    @app.get("/stix/objects/{name}.json")
    async def stix_object(name: str, service: ExchangeService) -> dict:
        """Where a StixBundle TAR says the private STIX object can be fetched."""
        try:
            digest = base64.urlsafe_b64decode(name + "=" * (-len(name) % 4)).hex()
        except (binascii.Error, ValueError):
            digest = ""
        item = service.stix_object(digest)
        if item is None:
            raise ApiError(404, "not_found", "There is no such object.")
        return item

    # --- Recorder -----------------------------------------------------------

    @app.get("/api/hosts")
    async def hosts(service: RecorderService) -> list[dict]:
        return service.list_all()

    @app.get("/api/hosts/{host_id}")
    async def host(host_id: str, service: RecorderService) -> dict:
        return service.detail(host_id)

    @app.get("/api/hosts/{host_id}/onchain")
    async def host_onchain(host_id: str, service: RecorderService) -> dict:
        return await onchain_report(registry, chain, *service.rows_to_compare(host_id))

    # --- Agent --------------------------------------------------------------

    @app.post("/api/agent/seal", dependencies=agent)
    async def seal(request: Request, service: Service) -> dict:
        async with request.form() as form:
            meta = _parse(SealMeta, _form_text(form, "meta"))
            uploads = await _uploads(form, meta.sources, meta.hostname)
        return await service.seal(
            meta.incidentId, meta.title, meta.hostname, meta.rule, meta.line, meta.detectedAt, uploads,
            meta.orgId, meta.checkpointSeq,
        )

    @app.get("/api/agent/checkpoint", dependencies=agent)
    async def last_checkpoint(hostname: str, service: RecorderService, orgId: OrgId = AGENT_ORG) -> dict:
        return service.last_files(orgId, hostname)

    @app.post("/api/agent/checkpoint", dependencies=agent)
    async def checkpoint(body: Checkpoint, service: RecorderService) -> dict:
        files = [file.model_dump() for file in body.files]
        return await service.checkpoint(
            body.orgId, body.hostname, body.intervalSeconds, files, body.incidentId, body.stopping
        )

    @app.get("/api/agent/threats", dependencies=agent)
    async def agent_threats(orgId: OrgId, service: ExchangeService) -> list[dict]:
        return service.trusted_for(orgId)

    @app.post("/api/agent/sighting", dependencies=agent)
    async def sighting(body: Sighting, service: ExchangeService) -> dict:
        return service.report_sighting(
            body.orgId, body.hostname, body.stixId, body.line, body.action, body.seenAt
        )

    @app.post("/api/agent/heartbeat", dependencies=agent)
    async def heartbeat(body: Heartbeat, service: Service) -> dict:
        if body.incidentId is not None:
            service.heartbeat(body.incidentId, [file.model_dump() for file in body.files])
        return {"ok": True}

    @app.post("/api/agent/drift", dependencies=agent)
    async def drift(request: Request, service: Service) -> dict:
        async with request.form() as form:
            meta = _parse(DriftMeta, _form_text(form, "meta"))
            file = form.get("file")
            if not isinstance(file, UploadFile):
                raise ApiError(422, "no_files", "Send the current content in the form field file.")
            content = await _read(file)
        service.drift(meta.incidentId, meta.source, content)
        return {"ok": True}

    return app


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s  %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
app = create_app()
