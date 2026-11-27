<img src="./assets/header.svg" alt="HTTP Security Lab — análise offline de respostas HTTP" width="100%" />

# HTTP Security Lab

CLI defensivo em Python para revisar **respostas HTTP já salvas em JSON**, com contexto declarado e relatórios em JSON ou Markdown. O programa trabalha com arquivos locais ou stdin, sem buscar URLs, seguir redirecionamentos ou acessar serviços externos.

O projeto demonstra validação de entrada, análise contextual, tratamento de dados potencialmente sensíveis e testes de comportamento. É um laboratório de portfólio: seus achados ajudam a orientar revisão, sem atribuir uma nota de “site seguro”, substituir uma auditoria ou oferecer certificação.

## Executar localmente

Requisito: **Python 3.12**; a execução registrada usou 3.12.14. Todos os módulos de execução e testes pertencem à biblioteca padrão. Não há instalação de dependências por `pip`.

Abra o terminal na pasta do projeto:

```bash
python3 -m http_security_lab --help
python3 -m http_security_lab fixtures/html_contextual.json
python3 -m http_security_lab fixtures/html_risky.json --format json
```

Para ler de stdin ou salvar um relatório:

```bash
cat fixtures/api_json.json | python3 -m http_security_lab - --format json
mkdir -p reports
python3 -m http_security_lab fixtures/html_risky.json --format markdown --output reports/review.md
```

A opção `--output` cria um arquivo novo e recusa sobrescrever um existente, inclusive a própria captura. Se repetir o exemplo, escolha outro nome. Sem essa opção, o relatório vai para stdout; erros vão para stderr.

## O que é analisado

| Área | Comportamento |
| --- | --- |
| Tipo de conteúdo | Distingue HTML, JSON e `application/*+json`. Tipo ausente, inválido ou duplicado é sinalizado sem supor HTML. |
| CSP | Em HTML, diferencia aplicação de `Report-Only`, verifica alguns padrões de scripts e registra limites quando há várias políticas. |
| Enquadramento | Compara `frame-ancestors` ou `X-Frame-Options` com a intenção declarada. Permitir frames pode ser uma escolha válida. |
| MIME e referência | Verifica `nosniff`; em HTML, interpreta a última política de referência reconhecida. |
| HSTS | Avalia em HTTPS público com hostname. Não exige HSTS em HTTP, contexto local, localhost ou IP literal. |
| Cookies | Preserva cada `Set-Cookie`, verifica `Secure`, `SameSite` e `HttpOnly` conforme a finalidade declarada. |

`HttpOnly` não é exigido automaticamente de um cookie que o JavaScript precisa ler. `frame-ancestors` aplicado evita exigir um `X-Frame-Options` redundante. JSON não recebe os mesmos requisitos de documento HTML. Essas escolhas e suas fontes estão em [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Formato da captura

A versão 1 aceita **somente o formato JSON abaixo**. Não é HAR nem uma resposta HTTP bruta. Headers ficam em uma lista para preservar ordem e repetições; cada `Set-Cookie` deve ocupar seu próprio par.

```json
{
  "schema_version": 1,
  "url": "https://example.test/resource",
  "status": 200,
  "request_method": "GET",
  "captured_at": "2026-11-27T12:00:00Z",
  "context": {
    "deployment": "public",
    "framing": "unspecified",
    "cookie_roles": {}
  },
  "headers": [
    ["Content-Type", "application/json"],
    ["X-Content-Type-Options", "nosniff"],
    ["Strict-Transport-Security", "max-age=86400"]
  ]
}
```

| Campo | Regra |
| --- | --- |
| `schema_version` | Obrigatório, inteiro `1`. |
| `url` | Obrigatória, HTTP(S), com host e sem credenciais. É contexto declarado; o programa não a acessa. |
| `status` | Obrigatório, inteiro entre 100 e 599. |
| `headers` | Obrigatório, lista de pares de strings; pode ser vazia. |
| `request_method` | Opcional, padrão `GET`; `HEAD` suspende as regras de representação. |
| `captured_at` | Opcional, ISO 8601 com fuso. Permite interpretar exclusão por `Expires` sem usar o relógio atual. |
| `context.deployment` | Obrigatório: `public` ou `local`. Não é inferido a partir do domínio. |
| `context.framing` | `deny`, `same-origin`, `allow` ou `unspecified` (padrão). |
| `context.cookie_roles` | Mapa opcional de nomes para `session`, `javascript`, `preference` ou `unknown`. Nomes são sensíveis a maiúsculas. |

Escolha o contexto com base no comportamento real que deseja revisar. Uma declaração incorreta pode ocultar problemas ou gerar recomendações inadequadas. Cookies sem finalidade informada recebem `unknown`; o analisador não tenta reconhecer uma sessão pelo nome do cookie.

Entradas têm limite de **1 MiB**, até **256 headers** e até **8192 caracteres por valor**. Chaves JSON duplicadas, campos desconhecidos, tipos incorretos e controles/CRLF nos headers são rejeitados. Mensagens de erro não repetem o conteúdo da entrada.

## Interpretar o resultado

Cada achado contém código estável, severidade, local, explicação, ação sugerida e, quando aplicável, referência técnica. As severidades servem para priorização dentro do contexto declarado:

| Severidade | Uso neste laboratório |
| --- | --- |
| `high` | Exposição potencial mais direta, como cookie declarado de sessão em resposta HTTP pública. |
| `medium` | Configuração que merece revisão prioritária no contexto, como sessão sem `HttpOnly` ou `SameSite=None` sem `Secure`. |
| `low` | Reforço de configuração ou comportamento que precisa de confirmação adicional. |
| `info` | Ambiguidade, intenção a confirmar ou manutenção de configuração. |

São classificações locais, sem CVSS ou cálculo de probabilidade de exploração. As observações usam `observed`, `not_applicable` e `indeterminate`; “observado” indica presença, não aprovação de segurança.

Por padrão, a análise retorna `0` mesmo com achados. Para um processo local que precise de um limiar explícito:

```bash
python3 -m http_security_lab fixtures/html_risky.json --format json --fail-on high
```

Esse exemplo produz o relatório e retorna `1`, pois a fixture contém um achado `high`.

| Código de saída | Significado |
| --- | --- |
| `0` | Análise concluída sem atingir um limiar solicitado, ou sem `--fail-on`. |
| `1` | Análise concluída com achado no limiar solicitado ou acima. |
| `2` | Erro de argumentos, entrada ou acesso a arquivo. Não representa um achado HTTP. |

## Exemplos e validação

| Fixture | Cenário | Resultado registrado |
| --- | --- | --- |
| `html_contextual.json` | HTML HTTPS, bloqueio de frames e dois cookies com finalidades distintas | 0 achados nas regras avaliadas |
| `html_risky.json` | HTTP público, CSP apenas em Report-Only e cookie de sessão sem atributos esperados | 9 achados: 1 high, 7 medium, 1 low |
| `api_json.json` | JSON estruturado sem headers exclusivos de documento HTML | 0 achados nas regras avaliadas |
| `local_http.json` | Desenvolvimento local e cookie de preferência | 0 achados nas regras avaliadas |

Os [relatórios demonstrativos](examples/README.md) foram gerados pelo CLI real a partir da fixture sintética. Zero achados significa apenas que essas regras não encontraram uma divergência naquele contexto.

Execute a suíte:

```bash
python3 -m unittest discover -s tests -v
```

**38 testes passaram** na execução documentada em [VALIDATION.md](docs/VALIDATION.md), incluindo subprocessos do CLI, entradas malformadas, dados hostis em Markdown, cookies repetidos e análise com APIs de rede bloqueadas.

## Dados e limites

O relatório conserva a origem, nomes de cookies e metadados necessários à explicação. Ele **omite valores de cookies, valores brutos de headers e caminho/query/fragmento da URL**. A captura de entrada permanece intacta; não é apagada ou saneada pelo programa. Use dados sintéticos ou remova informações sensíveis antes de compartilhar capturas e relatórios.

Não são analisados corpo, JavaScript, TLS real, DNS, autenticação, autorização, CORS, CSRF completo, cookies já armazenados nem outras rotas. Não há simulação completa de navegador, coleta de tráfego ou varredura de alvos. As limitações do subconjunto de CSP e cookies estão documentadas na arquitetura.

## Organização

- `http_security_lab/`: entrada, modelos, parsers, regras, relatórios e CLI.
- `fixtures/`: quatro capturas sintéticas reproduzíveis.
- `tests/`: testes unitários e de integração usando `unittest`.
- `examples/`: relatórios gerados e instruções para reproduzi-los.
- `docs/`: decisões técnicas e resultados de validação.

O projeto não inclui uma licença de redistribuição escolhida pelo autor.
