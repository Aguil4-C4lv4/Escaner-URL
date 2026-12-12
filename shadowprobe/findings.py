"""Modelo de hallazgo común a todos los chequeos."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    # Categoría sugerida de la Bugcrowd Vulnerability Rating Taxonomy.
    vrt: str = ""
    # False cuando, por sí solo, casi todos los programas lo cierran como N/A o informativo.
    reportable_alone: bool = False
    note: str = ""

    def __post_init__(self):
        if self.severity not in SEVERITIES:
            raise ValueError(f"Severidad inválida: {self.severity}")

    def to_dict(self) -> dict:
        return asdict(self)
