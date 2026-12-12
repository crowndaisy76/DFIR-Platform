from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel, Field

from .. import responses
from ..services import lab_service as service

router = APIRouter(prefix="/lab", tags=["실습 환경"])


class Clone(BaseModel):
    template_id: str
    instance_name: str = Field(min_length=1, max_length=100)
    snapshot: str | None = None
    auto_start: bool = False
    gui: bool = False


class Start(BaseModel):
    gui: bool = False


class Stop(BaseModel):
    hard: bool = False


class Snapshot(BaseModel):
    name: str = Field(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f]+$")


class AcquireMemory(BaseModel):
    case_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
    os_family: Literal["windows", "linux"] = "windows"
    verify_vol3: bool = False


router.get("/templates", response_model=responses.Templates)(service.templates)
router.get("/vms", response_model=responses.VmList)(service.vms)
router.get("/storage", response_model=responses.Storage)(service.storage)
router.get("/tools", response_model=responses.Tools)(service.tools)


@router.post("/vms/clone")
def clone(body: Clone) -> responses.VmAction:
    return service.vm_action("clone", **body.model_dump())


@router.post("/vms/{instance_name}/start")
def start(instance_name: str, body: Start) -> responses.VmAction:
    return service.vm_action("start", instance_name, gui=body.gui)


@router.post("/vms/{instance_name}/stop")
def stop(instance_name: str, body: Stop) -> responses.VmAction:
    return service.vm_action("stop", instance_name, hard=body.hard)


@router.post("/vms/{instance_name}/suspend")
def suspend(instance_name: str) -> responses.VmAction:
    return service.vm_action("suspend", instance_name)


@router.post("/vms/{instance_name}/snapshot")
def snapshot(instance_name: str, body: Snapshot) -> responses.VmAction:
    return service.vm_action("snapshot", instance_name, snapshot=body.name)


@router.post("/vms/{instance_name}/acquire-memory")
def acquire_memory(instance_name: str, body: AcquireMemory) -> responses.MemoryAcquisition:
    return service.acquire_vm_memory(
        instance_name,
        case_id=body.case_id,
        os_family=body.os_family,
        verify_vol3=body.verify_vol3,
    )


@router.delete("/vms/{instance_name}")
def destroy(instance_name: str) -> responses.VmAction:
    return service.vm_action("destroy", instance_name)
