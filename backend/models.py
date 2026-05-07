from pydantic import BaseModel, field_validator
from typing import Optional


class Rule(BaseModel):
    field: str
    condition: str
    value: str

    @field_validator("field")
    @classmethod
    def field_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Rule field cannot be empty")
        return v.strip()

    @field_validator("value")
    @classmethod
    def value_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Rule value cannot be empty")
        return v.strip()


class EventConfig(BaseModel):
    enabled: bool = True
    onmatch: str = "exclude"
    groupRelation: str = "or"
    rules: list[Rule] = []

    @field_validator("onmatch")
    @classmethod
    def valid_onmatch(cls, v: str) -> str:
        if v not in ("include", "exclude"):
            raise ValueError("onmatch must be 'include' or 'exclude'")
        return v

    @field_validator("groupRelation")
    @classmethod
    def valid_group_relation(cls, v: str) -> str:
        if v not in ("or", "and"):
            raise ValueError("groupRelation must be 'or' or 'and'")
        return v


class GlobalConfig(BaseModel):
    hash_algorithms: list[str] = ["MD5", "SHA256", "IMPHASH"]
    archive_directory: str = "Sysmon"
    check_revocation: bool = False
    dns_lookup: bool = False


class GenerateRequest(BaseModel):
    global_config: GlobalConfig
    events: dict[str, EventConfig]
