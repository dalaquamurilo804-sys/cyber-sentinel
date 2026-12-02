# Cyber Sentinel — painel de avaliação de detecção de intrusão

Ferramenta em Python que desenvolvi para um artigo acadêmico de segurança da informação
(Tecnologia em Análise e Desenvolvimento de Sistemas, Fatec). O artigo compara a detecção
de ataques de um **IDS (Snort)** sozinho, de um **honeypot SSH (Cowrie)** sozinho e dos dois
integrados.

A ferramenta lê os logs do Snort e do Cowrie, cruza os dois pelo IP de origem e pelo horário,
calcula as métricas de detecção (taxa de detecção, falsos positivos, falsos negativos, tempo
até o alerta) e protege os arquivos com hash SHA-256 para garantir a integridade das evidências.

- **Python 3.9+ só com a biblioteca padrão**, sem dependências externas.
- Painel web local com linha do tempo, gráficos, tabelas e exportação para CSV/HTML.
- Roda no Windows e em Linux (Debian).
- Testes automatizados com dados fictícios (`python run_tests.py`).

> As referências a "seções" e ao "Quadro 1" abaixo são do artigo.

## Abrir o painel

    python cyber_sentinel.py painel

No Windows também dá para dar dois cliques em `abrir_painel.bat`.

O painel abre em http://127.0.0.1:8765. Ele só escuta no próprio computador. Carregue:

1. o log do Snort (`alert_fast` ou `alert_json`);
2. o `cowrie.json`;
3. o arquivo de cenários. Copie `cenarios.modelo.json` e preencha com o que foi
   executado de fato: IP de origem, início e fim (UTC) de cada cenário.

O botão **Usar dados de teste** carrega os arquivos de `tests/fixtures`. Esses dados são
fictícios e servem só para conferir o software. O painel mostra um aviso enquanto eles
estiverem em uso.

## O que o painel mostra

- **Linha do tempo**: janela de cada cenário e o que Snort, Cowrie e a integração
  registraram nela. Eventos fora de qualquer cenário aparecem como círculos vazados.
- **Quadro 1**: as cinco métricas nas quatro visões. O botão **Copiar tabela** cola
  direto no Word.
- **Falsos positivos e falsos negativos** por visão.
- **Volume de alertas ao longo do tempo** e **volume por tipo de alerta**.
- **Por cenário**: alertas e tempo até o primeiro alerta.
- **Eventos**: tabela com filtros por fonte, cenário e situação na integração.
- **Integridade**: SHA-256 dos arquivos e o botão **Verificar agora**.

## As quatro visões

| Visão | O que entra |
|---|---|
| Snort | só os alertas do Snort |
| Cowrie | só os eventos do Cowrie |
| União | os dois somados, sem cruzamento |
| Integrado | todos os eventos do Cowrie, mais os alertas do Snort **corroborados**: há um evento do Cowrie do mesmo IP de origem até 60 s antes ou depois |

Alertas do Snort de prioridade 1 entram na visão integrada mesmo sem corroboração, para
não perder ataques que nunca chegam ao honeypot (seção 2.3). Os parâmetros podem ser
mudados no painel ou na linha de comando: `--corroboracao`, `--prioridade` (0 desliga) e
`--tolerancia`.

A comparação que testa a hipótese do artigo (seção 5) é **União x Integrado**: a redução
de falsos positivos aparece no topo do painel e no rodapé do Quadro 1.

## Como as métricas são calculadas

Um evento pertence a um cenário quando o IP de origem é o do cenário e o horário cai na
janela, com tolerância de ±5 s. Por isso o NTP precisa estar ajustado (seção 4.1).

| Métrica | Cálculo |
|---|---|
| Taxa de detecção | cenários com ao menos um evento ÷ total de cenários |
| Falsos positivos | eventos que não pertencem a nenhum cenário |
| Falsos negativos | cenários sem nenhum evento |
| Tempo médio de alerta | média de (primeiro evento − início do cenário) |
| Volume de alertas | total de eventos, por ferramenta, por cenário e por tipo |

## Arquivos gerados

Cada análise fica numa pasta própria dentro de `resultados/`:

| Arquivo | Conteúdo |
|---|---|
| `logs/` | cópia exata dos arquivos de entrada |
| `relatorio.html` | o painel com os dados embutidos; abre sem servidor |
| `eventos.csv` | todos os eventos, com cenário e situação na integração (abre no Excel) |
| `metricas_por_cenario.csv` | tabela comparativa cenário a cenário |
| `metricas.json`, `resultado.json` | os mesmos dados para análise externa |
| `hashes.sha256` | SHA-256 de todos os arquivos acima |

## Linha de comando

    python cyber_sentinel.py analisar --snort alert --cowrie cowrie.json --cenarios cenarios.json
    python cyber_sentinel.py verificar resultados/20261018-140000

Nas VMs Debian a conferência também funciona com `cd resultados/<pasta> && sha256sum -c hashes.sha256`.

## Formatos aceitos

- Snort: `alert_fast` (Snort 2.9 ou 3) e `alert_json` (Snort 3). Rode com `-U` (UTC) e `-y`
  (ano). Sem eles, informe o fuso e o ano. O formato unified2 (binário) não é lido; converta
  antes com `u2spewfoo` ou configure a saída `alert_fast`.
- Cowrie: `cowrie.json` (JSON lines, padrão do Cowrie).

## Testes

    python run_tests.py

Para regenerar os dados de teste: `python tests/fixtures/gerar_fixtures.py`.
