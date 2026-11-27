import json
from pathlib import Path

from http_security_lab.analysis import analyze
from http_security_lab.input import parse_capture

ROOT = Path(__file__).resolve().parents[1]


def fixture(name: str = "html_contextual") -> dict:
    return json.loads((ROOT / "fixtures" / f"{name}.json").read_text(encoding="utf-8"))


def replace_header(obj: dict, name: str, *values: str) -> None:
    obj["headers"] = [pair for pair in obj["headers"] if pair[0].lower() != name.lower()]
    obj["headers"].extend([name, value] for value in values)


def evaluate(obj: dict):
    return analyze(parse_capture(json.dumps(obj).encode("utf-8")))


def codes(obj: dict) -> set[str]:
    return {item.code for item in evaluate(obj).findings}
