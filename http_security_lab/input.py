"""Leitura de uma captura JSON versionada; não faz requisições HTTP."""

import json
import re
from datetime import datetime
from urllib.parse import urlsplit

from .models import Capture, Context

MAX_BYTES = 1_048_576
MAX_HEADERS = 256
MAX_VALUE_LENGTH = 8192
TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class InputError(ValueError):
    """Erro esperado na captura; sua mensagem não reproduz valores sensíveis."""


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("O JSON contém uma chave de objeto repetida.")
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise InputError("NaN e Infinity não são valores JSON aceitos.")


def _mapping(value: object, allowed: set[str], label: str) -> dict:
    if not isinstance(value, dict):
        raise InputError(f"{label} deve ser um objeto JSON.")
    if set(value) - allowed:
        raise InputError(f"{label} contém campos desconhecidos.")
    return value


def parse_capture(data: bytes) -> Capture:
    """Valida o schema e retém só a origem da URL, nunca seu caminho ou query."""
    if len(data) > MAX_BYTES:
        raise InputError("A captura excede o limite de 1 MiB.")
    try:
        raw = json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                         parse_constant=_constant)
    except UnicodeDecodeError as exc:
        raise InputError("A captura deve usar UTF-8.") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"JSON inválido na linha {exc.lineno}, coluna {exc.colno}.") from exc
    except (RecursionError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("O JSON excede os limites de estrutura ou números suportados.") from exc

    obj = _mapping(raw, {"schema_version", "url", "status", "request_method",
                         "headers", "context", "captured_at"}, "A captura")
    if type(obj.get("schema_version")) is not int or obj["schema_version"] != 1:
        raise InputError("schema_version deve ser o inteiro 1.")
    status = obj.get("status")
    if type(status) is not int or not 100 <= status <= 599:
        raise InputError("status deve ser um inteiro entre 100 e 599.")

    raw_url = obj.get("url")
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 8192:
        raise InputError("url deve ser uma URL HTTP(S) de até 8192 caracteres.")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw_url):
        raise InputError("url não pode conter espaços ou caracteres de controle.")
    try:
        url = urlsplit(raw_url)
        if (url.scheme not in ("http", "https") or not url.hostname
                or url.username is not None or url.password is not None):
            raise ValueError
        port = url.port
        host = url.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if not host or any(c in host for c in "\\<>\"'`{}|^"):
            raise ValueError
    except (ValueError, UnicodeError) as exc:
        raise InputError("url deve ser HTTP(S), ter um host válido e não conter credenciais.") from exc
    authority = f"[{host}]" if ":" in host else host
    origin = f"{url.scheme}://{authority}" + (f":{port}" if port is not None else "")

    method = obj.get("request_method", "GET")
    if not isinstance(method, str) or not TOKEN.fullmatch(method) or len(method) > 32:
        raise InputError("request_method deve ser um token HTTP de até 32 caracteres.")
    context = _mapping(obj.get("context"), {"deployment", "framing", "cookie_roles"}, "context")
    deployment = context.get("deployment")
    if deployment not in ("public", "local"):
        raise InputError("context.deployment deve ser public ou local.")
    framing = context.get("framing", "unspecified")
    if framing not in ("deny", "same-origin", "allow", "unspecified"):
        raise InputError("context.framing deve ser deny, same-origin, allow ou unspecified.")
    roles = context.get("cookie_roles", {})
    if not isinstance(roles, dict) or len(roles) > MAX_HEADERS:
        raise InputError("context.cookie_roles deve ser um objeto com até 256 nomes.")
    for name, role in roles.items():
        if not TOKEN.fullmatch(name) or len(name) > 256:
            raise InputError("Os nomes em cookie_roles devem ser tokens de até 256 caracteres.")
        if role not in ("session", "javascript", "preference", "unknown"):
            raise InputError("Uma finalidade de cookie não é reconhecida.")

    headers = obj.get("headers")
    if not isinstance(headers, list) or len(headers) > MAX_HEADERS:
        raise InputError("headers deve ser uma lista de até 256 pares [nome, valor].")
    validated: list[tuple[str, str]] = []
    for pair in headers:
        if not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(v, str) for v in pair):
            raise InputError("Cada header deve ser um par [nome, valor] de strings.")
        name, value = pair
        if not TOKEN.fullmatch(name) or len(name) > 256:
            raise InputError("Nome de header inválido ou maior que 256 caracteres.")
        if len(value) > MAX_VALUE_LENGTH:
            raise InputError("Valor de header excede 8192 caracteres.")
        if any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in value):
            raise InputError("Valores de headers não podem conter controles ou quebras de linha.")
        validated.append((name, value))

    captured_at = None
    if "captured_at" in obj:
        value = obj["captured_at"]
        if not isinstance(value, str):
            raise InputError("captured_at deve ser um timestamp ISO 8601 com fuso.")
        try:
            captured_at = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if captured_at.tzinfo is None:
                raise ValueError
        except ValueError as exc:
            raise InputError("captured_at deve ser um timestamp ISO 8601 com fuso.") from exc

    return Capture(origin, url.scheme, host, status, method.upper(),
                   Context(deployment, framing, dict(roles)), tuple(validated), captured_at)
