"""Serialização determinística; nenhum valor bruto de cookie entra no relatório."""

import html
import json

from .models import Analysis, SEVERITIES


def render_json(analysis: Analysis) -> str:
    return json.dumps(analysis.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _text(value: object) -> str:
    text = "Não informada" if value is None else str(value)
    text = " ".join(text.splitlines())
    for char in "\\`*_{}[]()#+-.!|":
        text = text.replace(char, "\\" + char)
    return html.escape(text, quote=True)


def render_markdown(analysis: Analysis) -> str:
    data = analysis.to_dict()
    lines = ["# HTTP Security Lab — relatório offline", "",
             "Análise limitada à captura fornecida. As contagens não são uma nota de segurança.", "",
             "## Escopo", ""]
    labels = {"origin": "Origem", "status": "Status", "request_method": "Método",
              "content_kind": "Tipo reconhecido", "deployment": "Contexto",
              "framing_intent": "Intenção de enquadramento", "captured_at": "Capturada em",
              "header_count": "Headers", "cookie_count": "Linhas Set-Cookie"}
    for key, label in labels.items():
        lines.append(f"- **{label}:** {_text(analysis.scope.get(key, '—'))}")
    lines += ["", "## Achados", ""]
    counts = data["finding_counts"]
    lines.append(" · ".join(f"{level}: {counts[level]}" for level in SEVERITIES))
    lines.append("")
    if not analysis.findings:
        lines += ["Nenhum achado nas regras e no contexto avaliados. Isso não comprova segurança da aplicação.", ""]
    for finding in analysis.findings:
        lines += [f"### [{finding.severity}] {_text(finding.title)}", "",
                  f"**Código:** {_text(finding.code)}  ",
                  f"**Local:** {_text(finding.location)}", "",
                  _text(finding.detail), "",
                  "**Ação sugerida:** " + _text(finding.recommendation), ""]
        if finding.references:
            # As URLs vêm apenas das regras internas, nunca de valores da captura.
            lines += ["Referências: " + " · ".join(
                f"[fonte {i}]({url})" for i, url in enumerate(finding.references, 1)), ""]
    lines += ["## Observações de contexto", ""]
    for item in analysis.observations:
        lines.append(f"- **{_text(item.check)}** ({item.state}): {_text(item.detail)}")
    lines += ["", "## Limitações", ""]
    lines += ["- " + _text(item) for item in data["limitations"]]
    return "\n".join(lines) + "\n"
