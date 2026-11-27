# Relatórios demonstrativos

Os arquivos `html_risky.report.json` e `html_risky.report.md` foram produzidos pelo CLI a partir de `fixtures/html_risky.json`. A captura é sintética e usa um domínio reservado para exemplos. Não representa um serviço real.

Para gerar novas cópias, execute na raiz do projeto:

```bash
mkdir -p reports
python3 -m http_security_lab fixtures/html_risky.json --format json --output reports/html_risky.json
python3 -m http_security_lab fixtures/html_risky.json --format markdown --output reports/html_risky.md
```

O comando recusa substituir arquivos existentes. Escolha outro nome se executar novamente. Nenhum valor de cookie, caminho ou query da URL aparece nos relatórios; nomes de cookies e a origem permanecem visíveis.
