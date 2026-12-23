"""The two security lattices: integrity (who could have written this?) and
confidentiality (who may see this?)."""

from __future__ import annotations

from enum import IntEnum
from typing import Any, Self

from pydantic import GetCoreSchemaHandler
from pydantic_core import CoreSchema, core_schema


class _Level(IntEnum):
    """IntEnum that reads and writes as its lower-case name."""

    @classmethod
    def parse(cls, value: Any) -> Self:
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            try:
                return cls[value.upper()]
            except KeyError:
                pass
        raise ValueError(f"expected one of {[m.label for m in cls]}, got {value!r}")

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return core_schema.no_info_plain_validator_function(
            cls.parse,
            serialization=core_schema.plain_serializer_function_ser_schema(lambda v: v.label),
        )


class Integrity(_Level):
    UNTRUSTED = 0  #: an outside party could have written it
    TRUSTED = 1  #: returned by a system of record the organisation controls
    USER = 2  #: stated by the human principal, or attested by an approver


class Confidentiality(_Level):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3
