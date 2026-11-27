"""Parsers deliberadamente pequenos; não substituem o processamento do navegador."""

import re
from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime

from .input import TOKEN

COOKIE_VALUE = re.compile(r"^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$")
MEDIA_TYPE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")


@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: dict[str, str]
    duplicate_attributes: bool

    def is_deletion(self, captured_at: datetime | None) -> bool:
        if self.duplicate_attributes:
            return False  # Não resolver silenciosamente atributos conflitantes.
        age = self.attributes.get("max-age")
        if age is not None and re.fullmatch(r"-?[0-9]+", age):
            # Não converter números arbitrariamente grandes em int.
            return age.startswith("-") or not age.strip("0")
        # Um Max-Age inválido é ignorado; Expires ainda pode ser aplicável.
        if captured_at and "expires" in self.attributes:
            try:
                expires = parsedate_to_datetime(self.attributes["expires"])
                return expires.tzinfo is not None and expires <= captured_at
            except (ValueError, TypeError, OverflowError):
                pass
        return False


def parse_cookie(value: str) -> Cookie | None:
    parts = value.split(";")
    name, separator, secret = parts[0].strip().partition("=")
    if not separator or not TOKEN.fullmatch(name) or len(name) > 256:
        return None
    if secret.startswith('"') and secret.endswith('"') and len(secret) >= 2:
        secret = secret[1:-1]
    if not COOKIE_VALUE.fullmatch(secret):
        return None
    attributes: dict[str, str] = {}
    duplicates = False
    for part in parts[1:]:
        key, _, val = part.strip().partition("=")
        key = key.lower()
        if not key:
            continue
        if not TOKEN.fullmatch(key):
            return None
        duplicates = duplicates or key in attributes
        attributes[key] = val.strip()
    # O valor do cookie é descartado; apenas nome e atributos seguem adiante.
    return Cookie(name, attributes, duplicates)


def content_kind(values: list[str]) -> str:
    if len(values) != 1:
        return "unknown"
    mime = values[0].split(";", 1)[0].strip().lower()
    if not MEDIA_TYPE.fullmatch(mime):
        return "unknown"
    if mime in ("text/html", "application/xhtml+xml"):
        return "html"
    if mime == "application/json" or (mime.startswith("application/") and mime.endswith("+json")):
        return "json"
    return "other"


def parse_csp(values: list[str]) -> tuple[list[dict[str, tuple[str, ...]]], bool]:
    policies: list[dict[str, tuple[str, ...]]] = []
    duplicates = False
    for value in values:
        for serialized in value.split(","):
            directives: dict[str, tuple[str, ...]] = {}
            for part in serialized.split(";"):
                tokens = part.strip().split()
                if not tokens:
                    continue
                name = tokens[0].lower()
                if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
                    continue
                if name in directives:
                    duplicates = True  # A primeira diretiva de mesmo nome prevalece.
                    continue
                directives[name] = tuple(tokens[1:])
            if directives:
                policies.append(directives)
    return policies, duplicates


def ancestor_scope(tokens: tuple[str, ...]) -> str:
    lowered = tuple(t.lower() for t in tokens)
    if not lowered or lowered == ("'none'",):
        return "deny"
    effective = set(lowered) - {"'none'"}
    if effective == {"'self'"}:
        return "same-origin"
    if "*" in effective:
        return "allow"
    return "indeterminate"  # Listas de hosts exigem a cadeia de ancestrais real.


def parse_hsts(value: str) -> str | None:
    directives: dict[str, str] = {}
    for part in value.split(";"):
        if not part.strip():
            continue
        name, equal, val = part.strip().partition("=")
        name = name.strip().lower()
        if not TOKEN.fullmatch(name) or name in directives:
            return None
        if name == "includesubdomains" and equal:
            return None
        directives[name] = val.strip()
    age = directives.get("max-age")
    if age is None:
        return None
    if len(age) >= 2 and age.startswith('"') and age.endswith('"'):
        age = age[1:-1]
    if not re.fullmatch(r"[0-9]+", age):
        return None
    return "enabled" if age.strip("0") else "disabled"
