from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Status(str, Enum):
    PASS = "PASS"                  # cumple, con evidencia suficiente
    WARN = "WARN"                  # cumple parcialmente / riesgo residual
    FAIL = "FAIL"                  # incumple
    INCONCLUSIVE = "INCONCLUSIVE"  # faltan campos o pruebas para decidir


@dataclass(frozen=True)
class CheckSpec:
    id: str
    title: str
    source: str        # citas verificadas contra el PDF NIST SP 800-63B-4
    source_extra: str  # citas externas al PDF (RFC, OWASP), pendientes de verificar
    applicability: str
    method: str
    fields: tuple[str, ...]


@dataclass
class Finding:
    spec: CheckSpec
    status: Status
    evidence: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
