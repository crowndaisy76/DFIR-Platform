from fastapi import APIRouter
from pydantic import BaseModel, Field

from .. import responses
from ..services import cases_service as service

router = APIRouter(prefix="/cases", tags=["사건"])


class Answer(BaseModel):
    answer: str = Field(max_length=4096)


class Detection(BaseModel):
    rule_id: str
    spl: str = Field(max_length=32768)
    earliest: str = "0"
    latest: str = "now"


class Note(BaseModel):
    content: str


class Report(BaseModel):
    root_cause: str
    timeline_utc: str
    iocs: str
    containment: str
    eradication: str
    recovery_lessons: str


router.get("", response_model=responses.Cases)(service.list_cases)
router.get("/{case_id}", response_model=responses.CaseDetail)(service.get_case_detail)
router.post("/{case_id}/checkpoints/{cp_id}/hint", response_model=responses.Hints)(service.reveal_hint)
router.get("/{case_id}/reports", response_model=responses.Reports)(service.reports)


@router.post("/{case_id}/checkpoints/{cp_id}/submit")
def submit(case_id: str, cp_id: str, body: Answer) -> responses.Submission:
    return service.submit(case_id, cp_id, body.answer)


@router.post("/{case_id}/detection-eval")
def evaluate(case_id: str, body: Detection) -> responses.Evaluation:
    return service.evaluate_detection_rule(case_id, **body.model_dump())


@router.get("/{case_id}/notes")
def read_notes(case_id: str) -> responses.Note:
    return service.notes(case_id)


@router.put("/{case_id}/notes")
def save_notes(case_id: str, body: Note) -> responses.Note:
    return service.notes(case_id, body.content)


@router.post("/{case_id}/reports")
def save_report(case_id: str, body: Report) -> responses.Report:
    return service.save_report(case_id, body.model_dump())
