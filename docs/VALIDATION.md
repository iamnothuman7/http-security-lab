# Validação executada

Registro de execução local em **27/11/2026**, Linux, **Python 3.12.14**, sem instalação de dependências externas. Resultados se referem ao código e às fixtures entregues nesta revisão.

## Suíte automatizada

Comando executado na raiz do projeto:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

Saída final observada:

```text
Ran 38 tests in 1.014s

OK
```

O tempo é uma observação daquela execução, não um benchmark. A variável apenas evita caches de bytecode durante a preparação do projeto; não é necessária para uso normal.

| Grupo | Testes | Riscos exercitados |
| --- | --- | --- |
| Entrada | 8 | Chaves repetidas, tipos, limites, controles/CRLF, UTF-8, números grandes, estrutura profunda, URLs e timestamp. |
| Contexto HTTP | 13 | HTML/JSON, tipo ambíguo, respostas sem corpo, Report-Only, fallback de frames, CSP múltipla/duplicada, nonce/hash, Referrer e HSTS. |
| Cookies | 9 | Repetição legítima de Set-Cookie, finalidades, atributos de presença, SameSite, exclusão, Expires com vírgula, atributos repetidos e sessão em HTTP. |
| Relatórios | 2 | JSON determinístico, omissão de valores sensíveis/caminho/query e escape de HTML/Markdown hostil. |
| CLI | 6 | Ajuda/versão, arquivos/stdin, erros esperados, recusa de sobrescrita, limiares e execução com APIs de rede bloqueadas. |

Os testes de CLI usam subprocessos reais com `python -m http_security_lab`. A proteção offline também é exercitada dentro do processo, substituindo APIs comuns de socket, DNS, urllib e HTTP por funções que falhariam imediatamente se chamadas. As quatro fixtures passam pelos dois renderizadores nesse cenário. Isso verifica os caminhos cobertos, sem alegar isolamento completo do sistema operacional.

## Resultados das fixtures

| Captura | info | low | medium | high | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| `api_json.json` | 0 | 0 | 0 | 0 | 0 |
| `html_contextual.json` | 0 | 0 | 0 | 0 | 0 |
| `html_risky.json` | 0 | 1 | 7 | 1 | 9 |
| `local_http.json` | 0 | 0 | 0 | 0 | 0 |

Os resultados sem achados são expectativas específicas dessas fixtures e do contexto declarado. Não são um atestado de segurança.

## Relatórios efetivamente gerados

Os dois comandos abaixo foram executados com sucesso, código `0`, para criar os arquivos incluídos em `examples/`:

```bash
python3 -m http_security_lab fixtures/html_risky.json --format json --output examples/html_risky.report.json
python3 -m http_security_lab fixtures/html_risky.json --format markdown --output examples/html_risky.report.md
```

Esses destinos já existem no projeto entregue. Para repetir, gere cópias com outros nomes; a recusa de sobrescrita é intencional. A ajuda do CLI também foi executada e exibiu entrada local/stdin, formatos, saída e limiar de severidade.

## O que esta execução não valida

Não houve acesso a alvos externos, tráfego real, teste de exploração, comparação com navegadores ou auditoria externa. Não foram testadas outras versões de Python/sistemas operacionais. A suíte verifica decisões concretas do parser, regras e interface dentro do escopo descrito em [ARCHITECTURE.md](ARCHITECTURE.md).
