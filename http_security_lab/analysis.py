"""Regras contextuais sobre uma captura; sem rede, pontuação ou veredito global."""

import ipaddress
import re

from .models import Analysis, Capture, Finding, Observation, ObservationState, Severity
from .parsing import ancestor_scope, content_kind, parse_cookie, parse_csp, parse_hsts

CSP_REF = "https://www.w3.org/TR/CSP3/"
HSTS_REF = "https://www.rfc-editor.org/rfc/rfc6797.html"
COOKIE_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie"
REFERRER_REF = "https://www.w3.org/TR/referrer-policy/"
NOSNIFF_REF = "https://fetch.spec.whatwg.org/#x-content-type-options-header"
FRAME_REF = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options"


def analyze(capture: Capture) -> Analysis:
    """Produz evidências limitadas ao arquivo e à intenção explicitamente declarada."""
    representation = (capture.request_method != "HEAD" and capture.status >= 200
                      and capture.status not in (204, 205, 301, 302, 303, 304, 307, 308))
    kind = content_kind(capture.values("Content-Type")) if representation else "not_evaluated"
    result = Analysis({
        "origin": capture.origin,
        "status": capture.status,
        "request_method": capture.request_method,
        "content_kind": kind,
        "deployment": capture.context.deployment,
        "framing_intent": capture.context.framing,
        "captured_at": capture.captured_at.isoformat() if capture.captured_at else None,
        "header_count": len(capture.headers),
        "cookie_count": len(capture.values("Set-Cookie")),
    })

    def add(code: str, severity: Severity, title: str, detail: str,
            recommendation: str, location: str, *references: str) -> None:
        result.findings.append(Finding(code, severity, title, detail,
                                       recommendation, location, references))

    def note(check: str, state: ObservationState, detail: str) -> None:
        result.observations.append(Observation(check, state, detail))

    public = capture.context.deployment == "public"
    if public and capture.scheme == "http":
        add("transport.http", "medium", "Transporte HTTP declarado em contexto público",
            "Esta captura declara HTTP. Não foi observada a conexão real nem a cadeia de redirecionamentos.",
            "Revisar o uso de HTTPS e o redirecionamento inicial conforme a finalidade desta resposta.",
            "url", HSTS_REF)

    if representation:
        types = capture.values("Content-Type")
        if not types:
            add("content_type.missing", "medium", "Content-Type não informado",
                "Sem tipo explícito, não é possível aplicar com confiança as regras próprias de HTML ou JSON.",
                "Declarar o tipo correto da representação e verificar a resposta salva.", "Content-Type")
        elif kind == "unknown":
            add("content_type.ambiguous", "medium", "Content-Type ambíguo ou inválido",
                "O tipo está repetido ou não foi reconhecido. O analisador não escolhe um valor arbitrário.",
                "Salvar uma resposta com um único Content-Type válido.", "Content-Type")
        nosniff = capture.values("X-Content-Type-Options")
        if not nosniff:
            add("nosniff.missing", "low", "nosniff não observado",
                "A captura não declara a proteção adicional contra algumas interpretações indevidas de MIME.",
                "Avaliar X-Content-Type-Options: nosniff junto do Content-Type correto.",
                "X-Content-Type-Options", NOSNIFF_REF)
        elif len(nosniff) != 1 or nosniff[0].strip().lower() != "nosniff":
            add("nosniff.review", "low", "Revisar X-Content-Type-Options",
                "A forma esperada é um único valor nosniff; valores duplicados ou diferentes não foram validados.",
                "Normalizar o header e conferir a interpretação no navegador alvo.",
                "X-Content-Type-Options", NOSNIFF_REF)
        else:
            note("nosniff", "observed", "Um header nosniff foi observado; o corpo e seu MIME real não foram verificados.")
    else:
        note("representation", "not_applicable", "HEAD, resposta sem corpo ou redirecionamento: regras de representação não aplicadas.")

    if kind == "html":
        policies, duplicates = parse_csp(capture.values("Content-Security-Policy"))
        if not policies:
            detail = "Não foi identificada uma CSP aplicada por header nesta resposta HTML."
            if capture.values("Content-Security-Policy-Report-Only"):
                detail += " Report-Only permite observação e não bloqueia conteúdo."
            add("csp.missing", "medium", "CSP aplicada não observada", detail,
                "Construir uma política compatível com a aplicação; validar em Report-Only antes de aplicar.",
                "Content-Security-Policy", CSP_REF)
        else:
            note("csp", "observed", "CSP aplicada presente; sua eficácia completa depende do documento e do navegador.")
        if duplicates:
            add("csp.duplicate_directive", "info", "Diretiva CSP repetida",
                "A primeira diretiva de mesmo nome em cada política é a utilizada pelo parser.",
                "Remover duplicações para tornar a política legível e previsível.", "Content-Security-Policy", CSP_REF)
        if len(policies) > 1:
            note("csp.scripts", "indeterminate", "Múltiplas políticas se combinam por restrição; o lint de scripts não calcula sua interseção.")
        elif len(policies) == 1:
            policy = policies[0]
            sources = policy.get("script-src-elem", policy.get("script-src", policy.get("default-src")))
            if sources is None:
                add("csp.script_unrestricted", "low", "Sem lista de fontes efetiva para scripts de elemento",
                    "Não há script-src-elem, script-src ou default-src nesta política.",
                    "Avaliar uma lista de fontes para scripts conforme os recursos necessários.",
                    "Content-Security-Policy", CSP_REF)
            else:
                lowered = {token.lower() for token in sources}
                has_nonce_hash = any(re.fullmatch(r"'(?:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'", token)
                                     for token in sources)
                if "'unsafe-inline'" in lowered and not has_nonce_hash and "'strict-dynamic'" not in lowered:
                    add("csp.unsafe_inline", "medium", "Scripts inline amplamente permitidos",
                        "A lista efetiva contém unsafe-inline sem nonce/hash reconhecido ou strict-dynamic.",
                        "Revisar o uso de nonces ou hashes compatíveis com o documento real.",
                        "Content-Security-Policy", CSP_REF)
                if has_nonce_hash or "'strict-dynamic'" in lowered:
                    note("csp.nonce_hash", "indeterminate", "Nonce/hash ou strict-dynamic observado; validade criptográfica, entropia e uso no corpo não são avaliados.")
            eval_sources = policy.get("script-src", policy.get("default-src", ()))
            if "'unsafe-eval'" in {token.lower() for token in eval_sources}:
                add("csp.unsafe_eval", "medium", "Avaliação dinâmica de JavaScript permitida",
                    "A lista efetiva para execução dinâmica contém unsafe-eval.",
                    "Verificar se a aplicação pode operar sem essa permissão.", "Content-Security-Policy", CSP_REF)

        intent = capture.context.framing
        ancestors = [policy["frame-ancestors"] for policy in policies if "frame-ancestors" in policy]
        xfo = capture.values("X-Frame-Options")
        if intent == "allow":
            note("framing", "not_applicable", "O contexto permite enquadramento; ausência de bloqueio não é um achado.")
        elif intent == "unspecified":
            note("framing", "indeterminate", "A intenção de enquadramento não foi declarada.")
        elif ancestors:
            scopes = [ancestor_scope(tokens) for tokens in ancestors]
            matches = ("deny" in scopes or (intent == "same-origin" and "same-origin" in scopes))
            if matches:
                note("framing", "observed", "Uma política frame-ancestors restringe o enquadramento conforme a intenção declarada.")
            elif "indeterminate" in scopes:
                add("framing.review", "info", "Revisar lista frame-ancestors",
                    "A lista requer contexto de origens/ancestrais que não está na captura; X-Frame-Options não a substitui.",
                    "Conferir a lista e a cadeia de frames no navegador.", "Content-Security-Policy", CSP_REF)
            else:
                add("framing.mismatch", "medium", "Enquadramento diverge da intenção declarada",
                    "frame-ancestors é menos restritivo que a intenção declarada. X-Frame-Options não corrige a CSP aplicada.",
                    "Ajustar frame-ancestors conforme a intenção real da aplicação.", "Content-Security-Policy", CSP_REF)
        elif len(xfo) == 1 and xfo[0].strip().upper() in ("DENY", "SAMEORIGIN"):
            if intent == "deny" and xfo[0].strip().upper() == "SAMEORIGIN":
                add("framing.mismatch", "medium", "X-Frame-Options permite mesma origem",
                    "SAMEORIGIN não corresponde à intenção de negar todo enquadramento.",
                    "Revisar a intenção e adotar uma política compatível.", "X-Frame-Options", FRAME_REF)
            else:
                note("framing", "observed", "X-Frame-Options corresponde à intenção; frame-ancestors não foi observado.")
        else:
            add("framing.missing", "medium", "Restrição de enquadramento não observada",
                "Não há frame-ancestors aplicado nem um X-Frame-Options reconhecido para a intenção declarada. default-src e Report-Only não são substitutos.",
                "Declarar frame-ancestors; avaliar X-Frame-Options para compatibilidade necessária.",
                "Content-Security-Policy / X-Frame-Options", CSP_REF, FRAME_REF)

        recognized = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
                      "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
        referrers = [token.strip().lower() for value in capture.values("Referrer-Policy") for token in value.split(",")]
        chosen = next((token for token in reversed(referrers) if token in recognized), None)
        if chosen is None:
            add("referrer.unspecified", "info", "Referrer-Policy explícita não reconhecida",
                "Não foi reconhecida uma política por header. Isso não significa que o navegador use um padrão permissivo.",
                "Documentar a intenção e considerar uma política explícita compatível com a aplicação.",
                "Referrer-Policy", REFERRER_REF)
        elif chosen == "unsafe-url":
            add("referrer.unsafe_url", "medium", "Referência detalhada pode sair da origem",
                "O último token reconhecido é unsafe-url, que permite divulgar caminho/query em mais contextos.",
                "Revisar se a aplicação precisa divulgar esse nível de informação.", "Referrer-Policy", REFERRER_REF)
        else:
            note("referrer", "observed", f"Política reconhecida: {chosen}; atributos de elementos e requisições não são analisados.")
    else:
        note("document_policies", "not_applicable", "CSP, enquadramento e Referrer-Policy não são exigidos pelas regras de documento fora de HTML identificado.")

    try:
        ipaddress.ip_address(capture.hostname)
        ip_literal = True
    except ValueError:
        ip_literal = False
    hsts = capture.values("Strict-Transport-Security")
    if capture.scheme != "https":
        note("hsts", "not_applicable", "HSTS recebido por HTTP é ignorado pelo navegador; sua ausência não é pontuada aqui.")
    elif (not public or ip_literal or capture.hostname == "localhost" or capture.hostname.endswith(".localhost")):
        note("hsts", "not_applicable", "HSTS não é exigido pelo perfil local nem para IP literal/localhost.")
    elif not hsts:
        add("hsts.missing", "low", "HSTS não observado nesta resposta HTTPS",
            "O estado anterior, herança por subdomínio e listas de preload são desconhecidos.",
            "Avaliar HSTS após confirmar a disponibilidade de HTTPS; ausência nesta captura não prova ausência no navegador.",
            "Strict-Transport-Security", HSTS_REF)
    else:
        if len(hsts) > 1:
            add("hsts.multiple", "info", "HSTS repetido", "Apenas o primeiro header HSTS é processado nesta análise.",
                "Normalizar a resposta para enviar um único header.", "Strict-Transport-Security", HSTS_REF)
        state = parse_hsts(hsts[0])
        if state is None:
            add("hsts.invalid", "medium", "HSTS não reconhecido", "max-age está ausente, inválido ou há diretivas conflitantes.",
                "Revisar a sintaxe de HSTS; o parser não valida extensões desconhecidas.", "Strict-Transport-Security", HSTS_REF)
        elif state == "disabled":
            add("hsts.disabled", "low", "HSTS com max-age zero", "O header solicita remover a política deste host; isso pode ser intencional.",
                "Confirmar se a desativação corresponde ao objetivo da mudança.", "Strict-Transport-Security", HSTS_REF)
        else:
            note("hsts", "observed", "max-age positivo observado em HTTPS público; TLS, herança, preload e cobertura de rotas não foram verificados.")

    seen: set[str] = set()
    for index, value in enumerate(capture.values("Set-Cookie"), 1):
        cookie = parse_cookie(value)
        location = f"Set-Cookie #{index}"
        if cookie is None:
            add("cookie.malformed", "low", "Cookie não interpretado", "A linha não corresponde ao subconjunto de Set-Cookie suportado; seu valor foi omitido.",
                "Salvar cada Set-Cookie em uma linha separada e revisar sua sintaxe.", location, COOKIE_REF)
            continue
        seen.add(cookie.name)
        location += f" ({cookie.name})"
        attrs = cookie.attributes
        role = capture.context.cookie_roles.get(cookie.name, "unknown")
        if cookie.duplicate_attributes:
            add("cookie.duplicate_attributes", "info", "Atributo de cookie repetido",
                "Há atributos repetidos; o parser usa a última ocorrência e não concede a exceção de exclusão de cookie.",
                "Remover a ambiguidade e verificar o comportamento do navegador alvo.", location, COOKIE_REF)
        if cookie.is_deletion(capture.captured_at):
            note(location, "not_applicable", "Cookie expirado/exclusão declarada; os requisitos de armazenamento não são aplicados.")
            continue
        if public and capture.scheme == "http" and role == "session":
            add("cookie.session_over_http", "high", "Cookie de sessão em resposta HTTP pública",
                "A finalidade session foi declarada e a captura usa HTTP. O header pode expor o identificador no transporte.",
                "Revisar o fluxo de autenticação e fornecer cookies de sessão apenas por HTTPS.", location, COOKIE_REF)
        if public and "secure" not in attrs:
            add("cookie.secure_missing", "medium" if role == "session" else "low", "Cookie sem atributo Secure",
                "Em contexto público, o cookie não declara restrição de envio a transporte seguro.",
                "Avaliar Secure e HTTPS de acordo com a finalidade deste cookie.", location, COOKIE_REF)
        elif "secure" in attrs:
            note(location + ":Secure", "observed", "Secure presente; a presença do atributo conta mesmo se houver um valor textual.")
        if role == "session" and "httponly" not in attrs:
            add("cookie.httponly_missing", "medium", "Cookie de sessão acessível a JavaScript",
                "A finalidade session foi declarada e HttpOnly não aparece no header.",
                "Usar HttpOnly quando o código cliente não precisa ler o cookie de sessão.", location, COOKIE_REF)
        elif role == "javascript":
            note(location + ":HttpOnly", "indeterminate" if "httponly" in attrs else "not_applicable",
                 "A finalidade declarada exige leitura por JavaScript; HttpOnly impede essa leitura e sua ausência não é um achado automático.")
        elif "httponly" in attrs:
            note(location + ":HttpOnly", "observed", "HttpOnly observado; não impede o navegador de enviar o cookie em requisições.")
        else:
            note(location + ":HttpOnly", "indeterminate", "A finalidade não exige HttpOnly automaticamente; confirmar se JavaScript precisa ler este cookie.")
        samesite = attrs.get("samesite", "").lower()
        if samesite not in ("strict", "lax", "none"):
            add("cookie.samesite_unspecified", "low", "SameSite explícito não reconhecido",
                "O atributo está ausente ou não foi reconhecido; padrões do navegador não são tratados como None.",
                "Escolher uma política compatível com os fluxos entre sites e verificar a proteção CSRF separadamente.", location, COOKIE_REF)
        elif samesite == "none" and "secure" not in attrs:
            add("cookie.samesite_none_without_secure", "medium", "SameSite=None sem Secure",
                "Esse par de atributos não atende ao requisito de Secure dos navegadores para SameSite=None.",
                "Usar Secure com HTTPS ou revisar se o cookie precisa de contexto entre sites.", location, COOKIE_REF)
        else:
            note(location + ":SameSite", "observed", f"SameSite={samesite} observado; isso não comprova proteção completa contra CSRF.")
    for name in sorted(set(capture.context.cookie_roles) - seen):
        note("cookie_role:" + name, "indeterminate", "Há uma finalidade declarada para um cookie não reconhecido nesta captura.")
    return result
