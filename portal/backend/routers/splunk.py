from fastapi import APIRouter
from pydantic import BaseModel, Field

from .. import responses
from ..services import splunk_service as service

router = APIRouter(prefix="/splunk", tags=["Splunk"])


class TimeRange(BaseModel):
    earliest: str = "0"
    latest: str = "now"


class Search(TimeRange):
    spl: str = Field(max_length=32768)
    max_rows: int = Field(default=200, ge=1, le=10000)


class Index(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    max_size_mb: int = Field(default=2048, gt=0)


class RunRule(TimeRange):
    index_override: str | None = None


class SaveRule(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    search: str = Field(max_length=32768)
    description: str = ""


router.get("/health", response_model=responses.SplunkHealth)(service.get_health)
router.get("/indexes", response_model=responses.Indexes)(service.list_indexes)
router.get("/rules", response_model=responses.Rules)(service.list_rules)


@router.post("/indexes")
def create_index(body: Index) -> responses.CreatedIndex:
    return service.create_index(**body.model_dump())


@router.post("/search")
def search(body: Search) -> responses.SearchResult:
    return service.run_search(**body.model_dump())


@router.post("/rules")
def save_rule(body: SaveRule) -> responses.RuleUpdate:
    return service.create_or_update_rule(**body.model_dump())


@router.post("/rules/{rule_name}/run")
def run_rule(rule_name: str, body: RunRule) -> responses.RuleRun:
    return service.run_rule(rule_name, **body.model_dump())
