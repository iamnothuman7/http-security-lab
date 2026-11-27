"""Modelos e contrato estável do relatório, sem valores de cookies."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Literal

from . import __version__

Severity = Literal["info", "low", "medium", "high"]
ObservationState = Literal["observed", "not_applicable", "indeterminate"]
SEVERITIES: tuple[Severity, ...] = ("info", "low", "medium", "high")


@dataclass(frozen=True)
class Context:
    deployment: str
    framing: str
    cookie_roles: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Capture:
    origin: str
    scheme: str
    hostname: str
    status: int
    request_method: str
    context: Context
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    captured_at: datetime | None = None

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    title: str
    detail: str
    recommendation: str
    location: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class Observation:
    check: str
    state: ObservationState
    detail: str


@dataclass
class Analysis:
    scope: dict[str, object]
    findings: list[Finding] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "tool": {"name": "http-security-lab", "version": __version__, "offline": True},
            "scope": self.scope,
            "finding_counts": {
                level: sum(f.severity == level for f in self.findings)
                for level in SEVERITIES
            },
            "findings": [asdict(item) for item in self.findings],
            "observations": [asdict(item) for item in self.observations],
            "limitations": [
                "A captura e seu contexto são declarações de quem forneceu o arquivo.",
                "Não há acesso à rede nem verificação de TLS, DNS, navegador ou aplicação.",
                "Uma resposta não representa todas as rotas, usuários ou momentos da aplicação.",
                "O corpo, CSP em meta, políticas anteriores e estado do navegador não são analisados.",
                "Os parsers cobrem um subconjunto documentado; não simulam um navegador.",
                "Ausência de achados não prova segurança. Não há nota, auditoria ou certificação.",
                "Valores brutos de headers e cookies e caminho/query/fragmento da URL não são exportados.",
            ],
        }
