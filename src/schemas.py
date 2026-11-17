from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def text(limit=200):
    return Field(min_length=1, max_length=limit)


class AssetIn(Input):
    name: str = text()
    owner: str = text()
    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class FindingIn(Input):
    asset_id: int = Field(gt=0)
    title: str = text()
    source: str = text()
    description: str = text(5000)


class TriageIn(Input):
    cvss: float = Field(gt=0, le=10)


class AssignIn(Input):
    assignee: str = text()
    root_cause: str = text(2000)


class EvidenceIn(Input):
    filename: str = Field(pattern=r"^[\w.-]{1,100}\.(txt|log|png|pdf)$")
    content: str = text(7_000_000)  


class RescanIn(Input):
    passed: StrictBool
    reference: str = text()


class ApprovalIn(Input):
    reason: str = text(2000)
    control: str = text(2000)
    expires: date

class ZapReport(BaseModel):
    site: list[dict]