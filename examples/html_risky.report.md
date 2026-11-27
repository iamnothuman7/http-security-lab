# HTTP Security Lab — relatório offline

Análise limitada à captura fornecida. As contagens não são uma nota de segurança.

## Escopo

- **Origem:** http://example\.test
- **Status:** 200
- **Método:** GET
- **Tipo reconhecido:** html
- **Contexto:** public
- **Intenção de enquadramento:** deny
- **Capturada em:** Não informada
- **Headers:** 5
- **Linhas Set-Cookie:** 1

## Achados

info: 0 · low: 1 · medium: 7 · high: 1

### [medium] Transporte HTTP declarado em contexto público

**Código:** transport\.http  
**Local:** url

Esta captura declara HTTP\. Não foi observada a conexão real nem a cadeia de redirecionamentos\.

**Ação sugerida:** Revisar o uso de HTTPS e o redirecionamento inicial conforme a finalidade desta resposta\.

Referências: [fonte 1](https://www.rfc-editor.org/rfc/rfc6797.html)

### [low] nosniff não observado

**Código:** nosniff\.missing  
**Local:** X\-Content\-Type\-Options

A captura não declara a proteção adicional contra algumas interpretações indevidas de MIME\.

**Ação sugerida:** Avaliar X\-Content\-Type\-Options: nosniff junto do Content\-Type correto\.

Referências: [fonte 1](https://fetch.spec.whatwg.org/#x-content-type-options-header)

### [medium] CSP aplicada não observada

**Código:** csp\.missing  
**Local:** Content\-Security\-Policy

Não foi identificada uma CSP aplicada por header nesta resposta HTML\. Report\-Only permite observação e não bloqueia conteúdo\.

**Ação sugerida:** Construir uma política compatível com a aplicação; validar em Report\-Only antes de aplicar\.

Referências: [fonte 1](https://www.w3.org/TR/CSP3/)

### [medium] Restrição de enquadramento não observada

**Código:** framing\.missing  
**Local:** Content\-Security\-Policy / X\-Frame\-Options

Não há frame\-ancestors aplicado nem um X\-Frame\-Options reconhecido para a intenção declarada\. default\-src e Report\-Only não são substitutos\.

**Ação sugerida:** Declarar frame\-ancestors; avaliar X\-Frame\-Options para compatibilidade necessária\.

Referências: [fonte 1](https://www.w3.org/TR/CSP3/) · [fonte 2](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options)

### [medium] Referência detalhada pode sair da origem

**Código:** referrer\.unsafe\_url  
**Local:** Referrer\-Policy

O último token reconhecido é unsafe\-url, que permite divulgar caminho/query em mais contextos\.

**Ação sugerida:** Revisar se a aplicação precisa divulgar esse nível de informação\.

Referências: [fonte 1](https://www.w3.org/TR/referrer-policy/)

### [high] Cookie de sessão em resposta HTTP pública

**Código:** cookie\.session\_over\_http  
**Local:** Set\-Cookie \#1 \(demo\_session\)

A finalidade session foi declarada e a captura usa HTTP\. O header pode expor o identificador no transporte\.

**Ação sugerida:** Revisar o fluxo de autenticação e fornecer cookies de sessão apenas por HTTPS\.

Referências: [fonte 1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)

### [medium] Cookie sem atributo Secure

**Código:** cookie\.secure\_missing  
**Local:** Set\-Cookie \#1 \(demo\_session\)

Em contexto público, o cookie não declara restrição de envio a transporte seguro\.

**Ação sugerida:** Avaliar Secure e HTTPS de acordo com a finalidade deste cookie\.

Referências: [fonte 1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)

### [medium] Cookie de sessão acessível a JavaScript

**Código:** cookie\.httponly\_missing  
**Local:** Set\-Cookie \#1 \(demo\_session\)

A finalidade session foi declarada e HttpOnly não aparece no header\.

**Ação sugerida:** Usar HttpOnly quando o código cliente não precisa ler o cookie de sessão\.

Referências: [fonte 1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)

### [medium] SameSite=None sem Secure

**Código:** cookie\.samesite\_none\_without\_secure  
**Local:** Set\-Cookie \#1 \(demo\_session\)

Esse par de atributos não atende ao requisito de Secure dos navegadores para SameSite=None\.

**Ação sugerida:** Usar Secure com HTTPS ou revisar se o cookie precisa de contexto entre sites\.

Referências: [fonte 1](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)

## Observações de contexto

- **hsts** (not_applicable): HSTS recebido por HTTP é ignorado pelo navegador; sua ausência não é pontuada aqui\.

## Limitações

- A captura e seu contexto são declarações de quem forneceu o arquivo\.
- Não há acesso à rede nem verificação de TLS, DNS, navegador ou aplicação\.
- Uma resposta não representa todas as rotas, usuários ou momentos da aplicação\.
- O corpo, CSP em meta, políticas anteriores e estado do navegador não são analisados\.
- Os parsers cobrem um subconjunto documentado; não simulam um navegador\.
- Ausência de achados não prova segurança\. Não há nota, auditoria ou certificação\.
- Valores brutos de headers e cookies e caminho/query/fragmento da URL não são exportados\.
