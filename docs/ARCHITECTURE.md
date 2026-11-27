# Arquitetura e decisões

## Escopo

O HTTP Security Lab recebe metadados de uma resposta salva, valida sua estrutura e produz observações determinísticas. O contexto de uso é parte obrigatória da entrada, pois a presença isolada de um header não permite deduzir as necessidades de uma aplicação.

Não existe cliente HTTP, serviço web, banco de dados, telemetria ou integração externa. `urllib.parse` é usado apenas para decompor a URL declarada. Uma referência técnica no relatório é um link de leitura; o programa não a consulta durante a análise.

## Módulos

| Módulo | Responsabilidade |
| --- | --- |
| `input.py` | Limites, JSON estrito, tipos, origem HTTP(S), headers e contexto. Rejeita quebras de linha em valores. |
| `models.py` | Contratos de captura, achado, observação e relatório versionado. |
| `parsing.py` | Subconjuntos de Content-Type, CSP, HSTS e Set-Cookie. |
| `analysis.py` | Regras que cruzam os headers com representação, transporte e intenção declarada. |
| `report.py` | JSON determinístico e Markdown com escape de dados dinâmicos. |
| `cli.py` | Entrada local/stdin, saída exclusiva e códigos de processo. |

O núcleo recebe `Capture` e retorna `Analysis`; não lê arquivos nem consulta o relógio. A camada CLI mantém esses efeitos fora das regras. Não há timestamp de geração, para que a mesma entrada produza a mesma saída.

## Regras e escolhas conservadoras

**Representação.** HTML inclui `text/html` e `application/xhtml+xml`. JSON inclui `application/json` e sufixos `+json` de tipos `application/`. Um Content-Type duplicado recebe revisão, mesmo com valores iguais: esta versão não tenta reproduzir a resolução de conflitos de cada cliente. HEAD, códigos 1xx, 204/205/304 e redirecionamentos 301/302/303/307/308 não recebem regras de representação. Cookies e transporte ainda são avaliados.

**CSP.** `Report-Only` é separado da política aplicada. A primeira diretiva repetida prevalece. O lint de scripts usa `script-src-elem`, `script-src` e `default-src` na ordem pertinente; a permissão de eval usa `script-src`/`default-src`. Nonces/hashes e `strict-dynamic` evitam uma conclusão simplista sobre `unsafe-inline`. Não são validados entropia, conteúdo de scripts, hashes, event handlers ou toda a gramática de fontes. Com múltiplas políticas, o lint de scripts fica indeterminado em vez de ignorar a combinação restritiva. [CSP Level 3](https://www.w3.org/TR/CSP3/) é uma especificação em desenvolvimento, consultada como tal.

**Frames.** A intenção `deny` ou `same-origin` permite comparar restrições conhecidas. `allow` dispensa exigir bloqueio; `unspecified` registra incerteza. `frame-ancestors` aplicado é preferido ao fallback X-Frame-Options. `default-src` não o substitui. Listas de hosts em `frame-ancestors` ficam para revisão, pois não há cadeia de frames real. `ALLOW-FROM` não é aceito como proteção válida. Fontes: [CSP](https://www.w3.org/TR/CSP3/#directive-frame-ancestors) e [documentação Mozilla de X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options).

**HSTS.** A análise considera somente HTTPS público com hostname e usa o primeiro header. `max-age=0` indica desativação; idade positiva é observada sem impor um mínimo arbitrário. Diretivas duplicadas ou idade inválida geram revisão. Não é exigido `includeSubDomains` nem preload, e não se inferem políticas em cache ou herdadas. A sintaxe completa de extensões desconhecidas não é avaliada. Fonte: [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html), especialmente seções 6–8.

**Cookies.** Cada linha Set-Cookie é preservada; uma vírgula em `Expires` não divide cookies. Atributos de presença como Secure/HttpOnly não viram booleanos a partir do texto após `=`. A finalidade `session` exige atenção a HttpOnly; `javascript` informa que a leitura por código cliente é necessária. SameSite ausente não é tratado como None. Uma exclusão inequívoca por Max-Age, ou Expires comparado a `captured_at`, suspende requisitos de armazenamento. Max-Age válido tem precedência sobre Expires. Duplicatas de atributos são sinalizadas, a última ocorrência é usada pelo subconjunto, e a exceção de exclusão não é aplicada nesse caso. Fontes: [RFC 6265](https://httpwg.org/specs/rfc6265.html) e [Set-Cookie na documentação Mozilla](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).

**Referrer e MIME.** A última política de referência reconhecida é selecionada. Ausência de política explícita gera informação sem afirmar que o padrão do navegador é permissivo. A regra de nosniff pede uma forma simples e inequívoca; não valida o MIME do corpo. Fontes: [Referrer Policy](https://www.w3.org/TR/referrer-policy/) e [WHATWG Fetch — X-Content-Type-Options](https://fetch.spec.whatwg.org/#x-content-type-options-header).

## Fronteiras dos dados

O arquivo é lido com limite de tamanho antes da análise. O schema rejeita campos desconhecidos, preserva headers repetidos e exige contexto explícito. A URL é reduzida à origem no objeto `Capture`. Headers ficam fora da representação textual automática do objeto, mas permanecem em memória pelo tempo da análise.

O parser de cookies descarta o valor principal ao criar `Cookie`. Achados não incluem headers brutos nem seus atributos brutos. Markdown escapa pontuação antes de converter caracteres HTML; isso evita transformar dados em marcação e preserva entidades como as de aspas. A saída não inclui o caminho do arquivo de entrada. Origem e nomes de cookies permanecem visíveis e ainda podem identificar um sistema.

Mensagens de erros esperados são curtas e não reproduzem a captura. A saída usa criação exclusiva para impedir sobrescrita acidental. O programa não apaga o arquivo de origem e não oferece garantias de saneamento de arquivos que o usuário já tenha salvo em disco.

## Limites que orientam a interpretação

Esta implementação não é uma biblioteca completa de parsing HTTP nem um navegador. Não valida valores de atributos Domain/Path, escopo de cookies, prefixos de cookies, Partitioned, políticas de terceiros ou a gramática integral de datas e CSP. Dados ambíguos podem precisar de revisão manual. Ausência de achado não é confirmação de conformidade.

O bloqueio de APIs de rede nos testes cobre os caminhos exercitados, e a implementação não contém código de rede. Isso não configura isolamento de rede do sistema operacional: arquivos em volumes montados, ambiente Python modificado e alterações futuras exigem revisão própria.

As severidades são uma convenção explícita do projeto. Não representam CVSS, exploração confirmada ou probabilidade de incidente. Não há modificações automáticas de configurações nem decisões de publicação/deploy.
