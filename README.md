# ioc-feeds — listas de IPs e URLs maliciosos (IOCs)

## Objetivo

Este repositório disponibiliza **listas agregadas, validadas e atualizadas automaticamente** de IPs maliciosos (IOCs), no formato mais simples possível: um **cabeçalho de comentários** (linhas a começar por `#`) e, a seguir, **um IP por linha**. Destinam-se a ser integradas em firewalls, SIEM, IDS/IPS ou outras ferramentas que consigam consumir um URL ou um ficheiro de texto com IPs. Há também **listas de URLs maliciosos** no mesmo formato (um URL por linha), mais pequenas: ver [Listas de URLs](#listas-de-urls).

O objetivo é **equilibrar fiabilidade e proteção**. Nenhuma lista pública tem zero falsos positivos (FP) e uma lista demasiado apertada deixa passar ameaças reais; por isso há **três níveis de rigor**, calibrados com dados medidos (ver [Calibração](#calibração-com-dados-reais)) e com **monitorização contínua da taxa de FP** ([`stats.json`](stats.json) e [`history.csv`](history.csv)). Pode excluir endereços em [`allowlist.txt`](allowlist.txt) (já inclui resolvers DNS públicos; adicione os IPs da sua organização) e acrescentar IPs à mão em [`manual.txt`](manual.txt).

> **Aviso:** as listas são fornecidas “como estão”, sem garantias, e o seu uso é da responsabilidade de quem as aplicar. **Nenhuma lista pública garante zero falsos positivos.** Comece em modo de monitorização/deteção (quando o produto o permitir), valide os logs e só depois passe a bloquear. Revise a allowlist antes de aplicar em produção.

## Que lista usar

| Ficheiro | Nível | Regras de evidência (qualquer uma) | Persistência | IPs (aprox., 09/12/2026; valor atual em [`stats.json`](stats.json)) | Quando usar |
|---|---|---|---|---|---|
| [`ips-strict.txt`](ips-strict.txt) | **estrito** | IPsum ≥ 6 · IPsum ≥ 5 + 1 feed ao vivo · IPsum ≥ 3 + 2 feeds ao vivo | total (IP novo só entra após 3 execuções seguidas) | ~2 300 | Bloqueio automático no perímetro onde um FP custa caro |
| [`ips.txt`](ips.txt) | **equilibrado** (recomendado) | IPsum ≥ 6 · **IPsum ≥ 4 + 1 feed ao vivo** · IPsum ≥ 3 + 2 feeds ao vivo | leve (2 execuções seguidas, exceto se confirmado por ≥ 2 feeds) | ~4 300 | Por omissão: bloqueio depois de validar em modo de deteção/log |
| [`ips-aggressive.txt`](ips-aggressive.txt) | **agressivo** | IPsum ≥ 5 · IPsum ≥ 3 + 1 feed ao vivo · IPsum ≥ 2 + 2 feeds ao vivo | nenhuma | ~8 500 | Deteção/log, SIEM, ou bloqueio só de tráfego de entrada |

"Feed ao vivo" conta blocklist.de, CINS Army, ET e, desde 09/12/2026, um bloco do Spamhaus DROP que contenha o IP (ver [Sem contar duas vezes a mesma origem](#1-sem-contar-duas-vezes-a-mesma-origem)).

As três são **aninhadas** (estrito ⊂ equilibrado ⊂ agressivo) e têm exatamente o mesmo formato. O aninhamento é **garantido** pelo gerador: se um IP estiver num nível mais estrito, é incluído automaticamente nos níveis mais latos, mesmo que aí estivesse em cooldown ou à espera de persistência (só `falsos-positivos.txt` e a allowlist, que valem para todos os níveis, o podem excluir). Em todas se aplicam as mesmas exclusões de infraestrutura benigna. URLs raw:

```
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips.txt             (equilibrado, recomendado)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips-strict.txt      (estrito)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips-aggressive.txt   (agressivo)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/nets-drop.txt        (redes CIDR do Spamhaus DROP, objeto separado)

https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls.txt             (URLs, equilibrado, recomendado)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls-strict.txt      (URLs, estrito)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls-aggressive.txt   (URLs, agressivo)
```

As listas de URLs são texto simples com um URL por linha, **sem esquema** (`http://`/`https://`), ver [Listas de URLs](#listas-de-urls).

- **Agendadas de hora a hora** pelo GitHub Actions (minuto :23 de cada hora), ver [`.github/workflows/update.yml`](.github/workflows/update.yml). Uma execução demora ~1–2 min (as listas de exclusão e o PTR vêm de cache). As listas de URLs são geradas num passo separado da mesma execução. Só há commit quando os IPs ou os URLs mudam (a linha da data no cabeçalho é ignorada na comparação); `stats.json`, `ioc-details.csv`, `history.csv` e `removals.csv` vão no mesmo commit e, se nem os IPs nem os URLs mudarem, uma vez por dia (~03:23 UTC), para não gerar um commit por execução só de estatísticas. O histórico completo (1 linha por execução) vive no branch [`state`](../../tree/state) e é copiado para o `history.csv`.
- O agendamento horário do GitHub Actions é de melhor esforço (*best-effort*): o cron está no minuto :23, mas o GitHub pode saltar execuções. Na prática há **2 a 3 execuções por dia** e as listas podem ficar **5 a 10 horas** desatualizadas (o atraso costuma ser maior ao fim de semana). As horas em falta não são recuperadas. O cabeçalho `#` de cada ficheiro indica a data e hora UTC da última geração. Os consumidores (qualquer firewall, SIEM ou outra ferramenta) podem continuar a consultar o URL com a frequência que quiserem, sem prejuízo: recebem sempre a última versão publicada.
- [`stats.json`](stats.json) mostra o funil de validação, as taxas de FP e a rotação de cada nível na última execução.
- [`ioc-details.csv`](ioc-details.csv) (**informativo**; as listas de texto acima continuam a ser o produto principal): uma linha por IP do nível agressivo (que contém os outros dois), com as colunas `ip`, `tier` (o nível mais estrito em que o IP está: `strict`, `balanced` ou `aggressive`), `sources` (fontes que reportam o IP **nesta** execução, separadas por `;`; `manual` = veio de `manual.txt`), `ipsum_score` (n.º de listas no IPsum, vazio se o IP não estiver no IPsum), `first_seen` (quando o IP entrou na lista, UTC ISO 8601) e `last_evidence` (última vez que cumpriu a regra de evidência de um nível, UTC ISO 8601). Um IP com `last_evidence` antigo está em tolerância e sai se não voltar a ter evidência dentro de `grace_hours`. É atualizado no mesmo commit que `stats.json`. URL raw: `https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ioc-details.csv`

## Calibração com dados reais

Para escolher o nível por omissão, o script [`tools/calibrate.py`](tools/calibrate.py) avalia várias políticas com os dados reais de 04/12/2026 (~14:40 UTC). Para cada política mede:

- **Benignos antes da exclusão** = IPs que cumprem a política mas caem em listas de scanners/CDN/DNS/vendors (MISP warninglists). É o melhor proxy de FP que as regras de evidência produziriam *sem* a exclusão: mostra o que o filtro evita.
- **O que sobra depois da exclusão**, medido por proxies independentes: sobreposição com a infraestrutura dos **1 000 sites do topo do Tranco** (IPs de `domínio` e `www.domínio` resolvidos por DNS-over-HTTPS), IPs na mesma /24 dessa infraestrutura, e **PTR com padrão de scanner/serviço** (`*.census.shodan.io`, `scanner.*`, `probe`, `crawl`...).
- **Confirmação independente**: IPs trusted (strongips) ou presentes em ≥ 2 feeds ao vivo (blocklist.de, CINS, ET); com 1 feed; sem nenhum feed ao vivo (só no snapshot diário do IPsum).
- **Retenção/novos** face a um snapshot de ~4,5 h antes (proxy do efeito da persistência).

| Política | Cumprem a política | Benignos antes da exclusão | **Após exclusão** | Confirmados (≥ 2 feeds/trusted) | 1 feed ao vivo | 0 feeds ao vivo | PTR de scanner (residual) | Sobreposição Tranco top‑1000 (IP) | Novos em ~4,5 h |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **estrito** (6 · 5+1 · 3+2) | 2 284 | 896 (39,2 %) | **1 388** | 623 | 759 | 6 | 5 (0,4 %) | 0 | 15 (1,1 %) |
| IPsum ≥ 5 | 2 612 | 1 270 (48,6 %) | 1 342 | 521 | 759 | 62 | 5 (0,4 %) | 0 | 0 |
| IPsum ≥ 4 + 1 feed | 5 498 | 1 988 (36,2 %) | 3 510 | 587 | 2 923 | 0 | 12 (0,3 %) | 0 | 60 (1,7 %) |
| IPsum ≥ 4 | 7 677 | 3 758 (49,0 %) | 3 919 | 587 | 2 923 | 409 | 12 (0,3 %) | 0 | 0 |
| **equilibrado** (6 · 4+1 · 3+2) | 5 635 | 2 083 (37,0 %) | **3 552** | 623 | 2 923 | 6 | 12 (0,3 %) | 0 | 66 (1,9 %) |
| IPsum ≥ 3 + 1 feed | 11 098 | 3 746 (33,8 %) | 7 352 | 623 | 6 729 | 0 | 19 (0,3 %) | 0 | 153 (2,1 %) |
| **agressivo** (5 · 3+1 · 2+2) | 11 678 | 4 254 (36,4 %) | **7 424** | 633 | 6 729 | 62 | 19 (0,3 %) | 0 | 153 (2,1 %) |
| IPsum ≥ 3 (sem feeds ao vivo) | 17 183 | 7 795 (45,4 %) | 9 388 | 623 | 6 729 | 2 036 | 28 (0,3 %) | 0 | 0 |
| IPsum ≥ 2 + 2 feeds | 768 | 135 (17,6 %) | 633 | 633 | 0 | 0 | 2 (0,3 %) | 0 | 20 (3,2 %) |

**O que os dados mostram**

1. **A exclusão é o que mais reduz FP**: em todas as políticas, 34–49 % do que cumpre as regras era scanner de investigação/CDN/DNS/vendor. É por isso que a lista anterior (1 388) não era "demasiado apertada por causa do consenso", mas sim pelo critério de 5+1 feed, que deixava de fora ~2 200 IPs de nível 4 com confirmação ao vivo.
2. **Com a exclusão ligada, os proxies de FP residual são ≈ constantes** e muito baixos: 0 IPs na infraestrutura dos 1 000 sites do topo em todas as políticas, e 0,3–0,4 % com PTR típico de scanner (em geral Shodan/Censys/outros não listados nas warninglists). Esses são agora **excluídos automaticamente por PTR** (ver abaixo). Ou seja, subir de 1,4 k para 7,4 k IPs **não fez aumentar o FP visível** por estes proxies.
3. **A confirmação independente não cresce com o volume**: ~620 IPs têm ≥ 2 feeds ou trusted; todo o resto depende de 1 feed ao vivo (ou de nenhum). Quanto mais largo o nível, maior a parte que assenta só em consenso do IPsum. É esta a razão de manter 3 níveis em vez de um só.
4. **Políticas sem feed ao vivo** (IPsum ≥ 3, ≥ 4 ou ≥ 5 isolados) acrescentam 400–2 000 IPs que só existem no snapshot diário do IPsum, sem confirmação recente: são os candidatos mais fracos (dinâmicos já reatribuídos) e por isso só o nível agressivo aceita a regra 5 isolada.
5. **Persistência**: em ~4,5 h entram 1–2 % de IPs novos (feeds ao vivo mudam de hora a hora; o IPsum é diário). A persistência custa pouco (atrasa ~1–2 % dos IPs algumas horas) e filtra picos transitórios; no equilibrado fica "leve" (IPs confirmados por ≥ 2 feeds entram logo).

**Escolha do nível por omissão: equilibrado (IPsum ≥ 4 + 1 feed ao vivo).** É o maior volume onde cada IP tem simultaneamente (a) ≥ 4 listas independentes a concordar no snapshot diário **e** (b) presença atual num feed ao vivo, e onde os FP residuais medidos se mantêm no mesmo valor baixo do estrito. Passa de 1 388 para ~3 550 IPs (×2,6). O agressivo duplica de novo a cobertura com a regra 3 + 1 feed, que tem o mesmo FP visível mas menor suporte independente (nível 3), pelo que fica como opção para deteção ou para quem aceita mais risco.

### Frequência esperada de falsos positivos (leitura honesta)

Sem tráfego legítimo de referência não é possível medir FP **reais** (ex.: IPs dinâmicos reatribuídos, máquinas legítimas comprometidas, partilha de IP/CGNAT). O que está medido:

| | estrito | equilibrado | agressivo |
|---|---:|---:|---:|
| FP "evitados" pela exclusão (benignos nos IPs que cumprem a política) | 39 % | 37 % | 36 % |
| FP residual **detetável** (scanner por PTR / infraestrutura de sites top) | ≈ 0,4 % | ≈ 0,3 % | ≈ 0,3 % |
| IPs confirmados por ≥ 2 feeds ou trusted | 45 % | 18 % | 9 % |

Isto significa: o filtro retira ~1/3 de "ruído" evidente e o que sobra tem **≈ 1 IP em 300 com sinal claro de ser benigno**, valor que o PTR já elimina em cada execução. O risco que não se vê (reatribuição de IPs dinâmicos) cresce com o nível e **só se mede no vosso ambiente**: use o modo *Detect* e conte quantos IPs da lista aparecem em tráfego legítimo (clientes, parceiros, SaaS). Esses IPs vão para a [`allowlist.txt`](allowlist.txt), e a taxa de acertos legítimos por nível dá a vossa taxa de FP real. Para acompanhar a evolução das listas (e detetar um FP sistémico), veja [Monitorização](#monitorização-contínua).

## Validação e redução de falsos positivos

Cada execução aplica este funil a **cada nível** (contagens reais de 04/12/2026, também em [`stats.json`](stats.json)):

| Etapa | O que faz | Estrito | Equilibrado | Agressivo |
|---|---|---:|---:|---:|
| 0. Fonte de evidência | IPsum: IPs públicos válidos com o nº de listas em que aparecem | 184 367 | 184 367 | 184 367 |
| 1. Política de evidência + trusted | Regras do nível (tabela acima) + blocklist.de `strongips` (sempre) | 2 285 | 5 634 | 11 669 |
| 2. Exclusão de infraestrutura benigna | Scanners de investigação, CDNs/anycast, DNS público, serviços de vendors, sinkholes, núcleo do GitHub (CIDR) | −896 | −2 083 | −4 256 |
| 3. Exclusão por PTR | Remove IPs cujo reverse DNS é de scanner conhecido (Shodan, Censys...) | ≈ −5 | ≈ −12 | −18 |
| 4. Persistência | IP novo tem de qualificar em várias execuções seguidas (ver abaixo) | 3 execuções | 2 execuções (leve) | — |
| 5. `allowlist.txt` / `manual.txt` | A allowlist tem sempre prioridade; o manual acrescenta | — | — | — |
| **Resultado** (04/12/2026) | | **~1 400** | **~3 500** | **~7 400** |

### 1. Sem contar duas vezes a mesma origem

O IPsum **já agrega** o blocklist.de, o CINS Army, o Emerging Threats `compromised-ips` e o Feodo (feeds do [Maltrail](https://github.com/stamparm/maltrail)). Somar estes feeds ao IPsum seria contar a mesma origem duas vezes. Por isso:

- o **nível do IPsum** é a única medida de "quantas listas concordam";
- blocklist.de (48 h), CINS Army e ET são usados **apenas como confirmação ao vivo** (o IP está lá *agora*, não só num snapshot diário do IPsum) e **nunca somam votos**;
- **Fontes desligadas e revalidação imediata**: uma fonte com `"enabled": false` deixa de contar (não entra no cabeçalho `# Fontes:` nem no número de fontes OK). Se tiver também `"retired": true`, essa lista é descarregada só para saber que IPs eram seus: um IP listado dessa fonte que **não** qualifica hoje com as fontes restantes (em nenhum nível) perde a tolerância e sai **nesta** execução, com o motivo `fonte-retirada:<fonte>` em `removals.csv` (sem cooldown). Se outras fontes ainda o qualificam pelas regras normais, mantém-se. Se não for possível descarregar a fonte desligada, nada é revalidado e aplica-se a tolerância normal. Foi assim que o Feodo Tracker foi retirado em 09/12/2026.
- o IPsum é rejeitado se o cabeçalho indicar mais de 72 h (lista desatualizada) ou tiver menos de 50 000 entradas;
- o **Spamhaus DROP** (blocos de rede sequestrados ou entregues a operações criminosas) entra como **mais uma confirmação**, igual a um feed ao vivo: um IP que o IPsum já reporta e que está dentro de um bloco DROP ganha 1 confirmação. Os blocos **nunca são expandidos** em IPs nem publicados (as listas continuam a ter só IPs individuais) e um IP que só está no DROP, sem o IPsum o ver, **nunca entra**. Decisão: o DROP não qualifica um IP sozinho porque é uma lista de redes (milhões de endereços, a maioria sem atividade observada); como confirmação é muito fiável, porque a Spamhaus só lista blocos que não estão sob controlo de nenhuma rede legítima.

Nota honesta: as listas subjacentes também partilham sensores e dados entre si; a independência total não existe em listas públicas.

### 2. Exclusão automática de infraestrutura benigna (CIDR)

Usa as [MISP warninglists](https://github.com/MISP/misp-warninglists) (licença **CC0**), descarregadas a cada execução (~127 listas), mais o `api.github.com/meta` (hooks, web, api, git, pages, packages — a lista é servida pelo `raw.githubusercontent.com`, que nunca deve ser bloqueado).

| Categoria excluída | Exemplos |
|---|---|
| Scanners e investigação de Internet | Censys, Shodan, Shadowserver, Stretchoid, Palo Alto Xpanse, InfraWatch, BitSight, ONYPHE, Driftnet, Modat, FOFA, Quake, ZoomEye... (todas as listas `*-scanning`/`*-scanner`, descobertas automaticamente) |
| CDN / anycast | Cloudflare, Akamai, Fastly, CacheFly, CDN77, Bunny, Gcore, Imperva, Sucuri |
| DNS público | `public-dns-v4`, `public-dns-v6` |
| Serviços de vendors | Apple (incl. iCloud Private Relay), Gmail, Google VPN, Office 365, Salesforce, Telegram, Wikimedia, Zscaler |
| Infraestrutura / sinkholes | CRL/OCSP, sinkholes, páginas de bloqueio Umbrella, domínios "parking" |

**Cloud, hosting, VPN e Tor não são excluídos** (AWS, Azure, GCP, DigitalOcean, Linode, Hetzner, `datacenter-ipv4`, `vpn-ipv4`, `tor-exit-nodes`, GitHub Actions...): máquinas comprometidas ou alugadas por atacantes nesses ranges são ameaças reais. Fica apenas o relatório informativo da sobreposição em `stats.json` (`sobreposicao_informativa_nivel_por_omissao`). Se preferir excluí-los, mova a lista de `info` para `exclude` em [`sources.json`](sources.json).

**Efeito medido** (execução de 04/12/2026): dos 2 285 IPs que cumpriam as regras de evidência, **896 (39 %)** estavam em listas de infraestrutura benigna, quase todos scanners de investigação (InfraWatch 266, Censys 172, Palo Alto Xpanse 108, BitSight 87, Internet Census 87...). Aplicada à lista anterior de 7 769 IPs, a exclusão teria removido 3 799 (3 769 scanners, 27 Akamai, 3 resolvers DNS públicos). CDNs e DNS são raros nestes feeds, o ganho vem sobretudo dos scanners. Exemplos removidos: `66.132.159.17` (Censys), `64.62.197.2` (Shadowserver), `165.227.55.4` (Shodan), `2.57.17.88` (InfraWatch), `172.232.6.172` (Akamai).

Se uma lista de exclusão não puder ser descarregada (exceto 404, lista removida), a execução **aborta** e mantém o `ips.txt` anterior, para nunca publicar sem exclusões.

### 3. Exclusão por PTR (scanners que as warninglists não conhecem)

Depois da exclusão por CIDR, os IPs que sobram são resolvidos por **PTR** (DNS-over-HTTPS, Cloudflare). Se o nome inverso corresponde a um scanner/serviço conhecido (`shodan`, `censys`, `shadowserver`, `binaryedge`, `onyphe`, `leakix`, `stretchoid`, `alphastrike`, `qrator`, ou rótulos `scan`/`scanner`/`probe`/`crawl`/`census`...), o IP é excluído. O padrão está em [`sources.json`](sources.json) (`ptr_exclusion.pattern`). É **best-effort**: se o DNS falhar, o IP mantém-se e repete-se na execução seguinte; os resultados ficam em cache (`state/`), por isso só a primeira execução é demorada (~7 min para ~7 000 IPs). Os IPs *trusted* (blocklist.de strongips) não são consultados.

### 4. Frescura e persistência

- Só entram IPs que as fontes ainda listam **agora** (blocklist.de tem janela de 48 h; o IPsum é reconstruído diariamente, por volta das 02:00 UTC). Nenhuma fonte usada fornece datas por IP.
- **Persistência por nível, em execuções seguidas** (`min_runs` em [`sources.json`](sources.json)): *estrito* (`full`): um IP novo só entra depois de qualificar em **3** execuções consecutivas; só os trusted entram logo. *Equilibrado* (`lite`): **2** execuções, mas IPs confirmados por ≥ 2 feeds ao vivo (e trusted) entram logo. *Agressivo* (`none`): sem espera. Se o IP deixar de qualificar, o contador volta a zero. O estado (`state/state.json`) vive no branch `state` (ver [Estado duradouro](#estado-duradouro-branch-state)); sem estado, a execução arranca em modo "bootstrap" (sem exigir persistência).
- **Trade-off:** filtra picos transitórios mas atrasa a entrada de ameaças novas em 2–3 execuções (com 2–3 execuções por dia, isso pode ser cerca de um dia; medido em 04/12/2026: ~1–2 % dos IPs são novos de uma execução para outra com 4,5 h de intervalo, por isso o custo é pequeno).

## Eliminação contínua de falsos positivos

A cada execução, **todos os IPs já listados são revalidados** (não só os novos) contra a evidência atual, as listas de exclusão atuais e o ficheiro de falsos positivos:

| Situação do IP listado | O que acontece | Motivo em `removals.csv` |
|---|---|---|
| Passou a constar de uma lista de exclusão (scanner, CDN, DNS, vendor...) | **Removido de imediato** (todos os níveis) + cooldown de 72 h | `exclusao:<lista>` |
| O PTR identifica um scanner conhecido | **Removido de imediato** + cooldown de 7 dias | `ptr:<nome>` |
| Consta de [`falsos-positivos.txt`](falsos-positivos.txt) ou da `allowlist.txt` | **Removido de imediato e nunca mais entra** (ganha ao `manual.txt`, às fontes e a qualquer regra) | `falso-positivo-reportado` / `allowlist` |
| Deixou de cumprir a política (sem evidência atual) | **Tolerância** (histerese): continua listado até passarem **horas reais** sem evidência, contadas desde a última vez em que cumpriu a política (estrito 6 h, equilibrado e agressivo 12 h), **independentemente de quantas vezes o workflow corra** (o agendamento do GitHub pode espaçar as execuções várias horas). Depois **expira** + cooldown de 24 h | `expirou:sem-evidencia-12h` (ou `-6h` no estrito) |
| Voltou a qualificar durante a tolerância | O contador volta a zero (as listas não "piscam") | — |
| Vinha de uma fonte desligada (`retired`) e já não qualifica com as fontes restantes | **Removido de imediato**, sem tolerância e sem cooldown | `fonte-retirada:<fonte>` |

- **Anti-flap (cooldown):** um IP removido por exclusão, PTR ou expiração não pode reentrar durante o cooldown (24 h / 72 h / 7 dias), **exceto com evidência forte**: trusted ou IPsum ≥ 6 **e** ≥ 2 feeds ao vivo. Depois do cooldown tem de passar outra vez pela persistência. Os falsos positivos reportados são permanentes.
- **Registo:** cada remoção fica em [`removals.csv`](removals.csv) (`timestamp_utc,nivel,ip,motivo,horas_listado`; rotativo, últimas 5 000 linhas; o histórico completo está no git) e as da última execução em `stats.json` (`remocoes_desta_execucao`, `niveis.<nível>.remocoes_por_motivo`, `falsos_positivos.remocoes_por_motivo` com as contagens de 24 h e 7 dias). Assim a **frequência de FP é acompanhável**: remoções por exclusão/PTR/reportados a dividir pelo tamanho da lista; `history.csv` tem as colunas `*_removidos_validacao` e `*_expirados` por execução.
- **Imediato vs. tolerante:** o que é *sinal de benignidade* (exclusão, PTR, reporte) sai logo; o que é só *falta de evidência* (as fontes deixaram de listar) tem tolerância, porque feeds ao vivo oscilam e queremos listas coesas.

### Como reportar um falso positivo

1. **Por Issue (recomendado):** [Issues → New issue → *Reportar falso positivo*](https://github.com/nEcOLiNhOO/ioc-feeds/issues/new?template=falso-positivo.yml). Preencha «IP ou CIDR» (um por linha, até 20; só IPs públicos, IPv4 até /24, IPv6 até /48) e/ou «URL» (ver [Listas de URLs](#persistência-tolerância-e-falsos-positivos)) e o contexto. Se a issue for aberta pelo **dono do repositório** (ou se o dono lhe puser a etiqueta `false-positive`), o workflow [`falso-positivo.yml`](.github/workflows/falso-positivo.yml) valida o input, regista-o em `falsos-positivos.txt` (IPs) ou `falsos-positivos-urls.txt` (URLs), **remove já o IP ou o URL das respetivas 3 listas**, comenta, fecha a issue e dispara uma atualização. Issues de outras pessoas **não** são processadas automaticamente (revisão manual).
2. **Por ficheiro:** adicione uma linha a [`falsos-positivos.txt`](falsos-positivos.txt) (`IP-ou-CIDR  # comentário (data)`) ou a [`falsos-positivos-urls.txt`](falsos-positivos-urls.txt) (URL ou host) e faça commit; na execução seguinte sai das listas e fica registado em `removals.csv`.
3. **Só para a sua organização:** use [`allowlist.txt`](allowlist.txt), ou a função de exceções/allowlist do seu próprio equipamento.

Segurança do fluxo por issue: só o dono pode acioná-lo; o corpo da issue vai por variável de ambiente (nunca interpolado na shell); [`tools/report_fp.py`](tools/report_fp.py) só aceita linhas que sejam IPs/CIDRs válidos e públicos (rejeita blocos grandes, privados e qualquer texto) ou URLs `http`/`https` válidos até 255 caracteres; só os IPs e URLs validados, reformatados, são escritos nos ficheiros.

### Frequência e cortesia para com as fontes

- As listas de exclusão (MISP warninglists, GitHub meta) são **cacheadas 24 h** e revalidadas com `ETag`/`If-Modified-Since` (resposta 304); o IPsum, que só muda 1x/dia, é revalidado a cada 4 h; o Spamhaus DROP é descarregado no máximo 1x por dia (a Spamhaus pede no mínimo 1 h entre downloads e diz que 1x/dia chega); blocklist.de, CINS e ET são revalidados em cada execução com pedidos condicionais (a cache fica em `state/http/`). Se uma fonte falhar usa-se a cache antiga até 7 dias (com aviso); sem cache, a execução aborta e mantém as listas.
- O PTR (DNS-over-HTTPS) fica em cache 14 dias por IP, com no máximo 4 000 consultas por execução, e uma consulta falhada só se repete passadas 24 h. Em regime normal só se consultam os IPs novos.

### Estado duradouro (branch `state`)

O sistema precisa de memória entre execuções (há quanto tempo cada IP está listado, última evidência, persistência e cooldowns, cache PTR). Essa memória vive no branch órfão [`state`](../../tree/state), que só tem dados (`state.json`, `history.csv` e, para as listas de URLs, `urls-state.json`) e nenhum código:

- No início de cada execução o workflow lê o estado desse branch; no fim, **só se a execução passou todas as salvaguardas**, grava-o de volta. Uma execução abortada (fonte em falha, queda anormal, etc.) para antes desse passo, por isso nunca substitui o estado bom.
- Cada gravação é um único commit órfão que substitui o anterior (`--force-with-lease`, só se o branch ainda estiver no commit lido no início), para o branch não acumular ~1 MB de histórico por execução.
- Escrever no branch `state` não dispara nenhum workflow (não há gatilhos `push`, e os pushes feitos com o `GITHUB_TOKEN` nunca disparam workflows). As execuções nunca se sobrepõem (grupo de concorrência `update-ips`, partilhado com o workflow de falsos positivos).
- Antes, o estado vivia na cache do GitHub Actions, que [não é permanente](https://docs.github.com/en/actions/using-workflows/caching-dependencies-to-speed-up-workflows#usage-limits-and-eviction-policy) (apagada após 7 dias sem uso ou acima de 10 GB). A migração foi feita uma única vez: se o branch não existir, o estado é importado da última cache `ioc-state-*` e verificado (`tools/state_check.py --strict`: não vazio e com exatamente os IPs das listas publicadas); se não bater certo, a execução para e nada é gravado.
- A cache do Actions continua a ser usada **só** para a cache de downloads (`state/http/`, chave `ioc-http-*`). Perdê-la não muda as listas: a execução seguinte volta a descarregar tudo.
- Se o branch `state` for apagado, a execução seguinte tenta de novo a importação da cache antiga (enquanto existir); sem ela, arranca em modo "bootstrap" com um aviso no log (as salvaguardas de variação continuam a proteger as listas) e recria o branch.

### Monitorização contínua

Cada execução regista, por nível, em [`stats.json`](stats.json) e numa linha de [`history.csv`](history.csv):

| Métrica | Onde | Para que serve |
|---|---|---|
| `taxa_benignos_pre_exclusao_pct` | `niveis.<nível>` | % de IPs que cumpriam a política mas eram benignos (scanner/CDN/DNS...). Se subir muito, uma fonte piorou |
| `removidos_por_ptr` / `ptr.detetados` | `funil`, `ptr` | scanners apanhados por PTR depois da exclusão por CIDR (FP residual detetável) |
| `rotacao.adicionados` / `removidos` | `niveis.<nível>` | rotação entre execuções (alta = instável). `history.csv`: `*_adicionados`, `*_removidos` |
| `remocoes_por_motivo`, `em_tolerancia`, `em_cooldown` | `niveis.<nível>` | por que saem os IPs; quantos estão em tolerância/cooldown |
| `tempo_de_vida_h.media_atuais` / `media_removidos` | `niveis.<nível>` | idade média dos IPs na lista e tempo de permanência dos já removidos |
| `confirmados_pct` | `niveis.<nível>` | % de IPs com ≥ 2 feeds ao vivo ou trusted |

O `history.csv` guarda as últimas 2 160 execuções (o limite é de 24 × 90 linhas, pensado para uma execução por hora). Com as 2–3 execuções por dia que o GitHub faz na prática, isso corresponde a cerca de 2 anos; quando o limite é atingido, as linhas mais antigas são descartadas.

### Salvaguardas

As listas anteriores são mantidas e o workflow falha (o que gera notificação do GitHub) se:
- o IPsum falhar, estiver desatualizado ou for pequeno demais, ou houver menos de 4 fontes OK;
- não for possível obter uma lista de exclusão;
- o total de **qualquer nível** ficar abaixo de 300 IPs, cair mais de 40 % ou crescer mais de 3× face à versão anterior. As expirações por tolerância (falta de evidência durante `grace_hours`) são uma decisão da política, não um sintoma de falha, e não contam para a queda;
- a **evidência atual** de qualquer nível (IPs que cumprem a política nessa execução, `apos_exclusao`) cair mais de 40 % face à execução anterior: isto apanha falhas de fontes que a tolerância esconderia no tamanho da lista.

Uma fonte secundária indisponível é ignorada e o processo continua.

### Limites (leia isto)

**Nenhuma lista pública garante zero falsos positivos.** Esta pipeline reduz muito o risco, mas ainda pode incluir: IPs dinâmicos entretanto reatribuídos a utilizadores legítimos (antes da próxima atualização), máquinas legítimas em cloud que foram comprometidas, ou scanners de investigação sem PTR identificável. Responsabilidade final: valide em modo *Detect*, mantenha a [`allowlist.txt`](allowlist.txt) com os IPs dos seus clientes/parceiros e reveja os logs. Os proxies da calibração são indicadores, não medições de FP reais.

Opções futuras (não implementadas, exigiriam chave gratuita): consulta ao GreyNoise Community (classifica benigno/malicioso por IP) e ao AbuseIPDB (pontuação de confiança) para os IPs de fronteira.

## Listas de URLs

Além dos IPs, há **três listas de URLs maliciosos** (phishing e distribuição de malware), com o mesmo princípio: cabeçalho `#` e **um URL por linha**, em três níveis aninhados (estrito ⊂ equilibrado ⊂ agressivo, garantido pelo gerador). São geradas por [`aggregate_urls.py`](aggregate_urls.py), num **passo separado** do mesmo workflow.

> **Importante:** as listas de URLs são **bem mais pequenas e mais ruidosas** do que as de IPs. Há poucas fontes de URLs que sejam gratuitas, sem chave **e** com licença que permita republicar; as duas usadas quase não se sobrepõem, por isso não é possível exigir "várias fontes de acordo" como nos IPs. Os níveis baseiam-se na evidência de cada URL (confirmações externas, veredicto). Use-as primeiro em modo de deteção/log.

| Ficheiro | Nível | Regras (qualquer uma) | Persistência | URLs (aprox., 09/12/2026; valor atual em [`stats.json`](stats.json) → `urls`) |
|---|---|---|---|---|
| [`urls-strict.txt`](urls-strict.txt) | **estrito** | Phishunt com confirmação externa (Google Safe Browsing, PhishTank, urlscan ou TweetFeed) **e** veredicto ≥ médio · TweetFeed corroborado | 2 execuções seguidas | ~580 |
| [`urls.txt`](urls.txt) | **equilibrado** (recomendado) | Phishunt com confirmação externa · Phishunt com veredicto ≥ alto · TweetFeed corroborado | 2 execuções seguidas | ~770 |
| [`urls-aggressive.txt`](urls-aggressive.txt) | **agressivo** | todo o Phishunt (exceto veredicto `noise`) · todos os URLs do TweetFeed dos últimos 14 dias | nenhuma | ~1 800 |

```
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls.txt             (equilibrado, recomendado)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls-strict.txt      (estrito)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/urls-aggressive.txt   (agressivo)
```

As fontes das listas de URLs ([Phishunt](https://phishunt.io) e [TweetFeed](https://tweetfeed.live), ambas CC0 e sem chave) e as listas de apoio (Public Suffix List, MISP warninglists) estão na tabela [Fontes das listas de URLs](#fontes-das-listas-de-urls).

**OpenPhish nunca conta:** a licença do OpenPhish proíbe a redistribuição. O Phishunt indica, por URL, se esse URL está no feed do OpenPhish (`malicious_openphish`); um URL cuja **única** confirmação externa é o OpenPhish é descartado, e o peso do OpenPhish é retirado ao score do Phishunt antes de calcular o veredicto usado nos níveis. Ver [Fontes avaliadas e não incluídas](#fontes-avaliadas-e-não-incluídas) para as restantes fontes de URLs rejeitadas (URLhaus, PhishTank, Phishing.Database, ThreatView) e o motivo de cada uma.

### Formato: sem `http://` nem `https://`

Cada linha é `host[:porta][/caminho][?query]`, por exemplo `exemplo.com/login.php?id=1` ou `exemplo.net:8080/bins/x.sh`. A raiz de um host aparece só como o host (`exemplo.com`). Porquê sem esquema: é a **única forma aceite por todos os fabricantes sem erros**. A Palo Alto rejeita entradas com `http://`/`https://` (dão erros de commit ou são ignoradas) e a Fortinet ignora o esquema de qualquer forma. Para um filtro de URL, `http` e `https` são o mesmo URL.

**Só URLs com nome de domínio:** as listas de URLs nunca contêm entradas em que o host é um endereço IP (por exemplo `1.2.3.4/login`, `1.2.3.4:8080/x` ou `[2001:db8::1]/x`, nem formas decimal, hexadecimal ou octal como `3232235777` ou `0x7f000001`). Essas entradas são rejeitadas na normalização e, se já estivessem listadas, saem logo, sem esperar pela tolerância. Os IPs maliciosos estão nas [listas de IPs](#que-lista-usar); os que aparecem nas fontes de URLs não são passados para lá. A contagem destas rejeições fica em [`stats.json`](stats.json) (bloco `urls`, `host_ip` por fonte).

Normalização: só URLs `http`/`https`; host em minúsculas (domínios internacionalizados em punycode `xn--`); sem fragmento (`#...`), credenciais (`user:pass@`), espaços nem porta por omissão (`:80`/`:443`); caminho e query mantidos como vieram (maiúsculas incluídas); hosts que são IPs descartados; **máximo 255 caracteres** (limite da Palo Alto); sem duplicados.

### Segurança: sites populares e partilhados

Muito phishing está alojado em serviços legítimos (blogspot, vercel.app, github.io, Google Forms, Dropbox...). Por isso:

- Um URL num **host popular ou partilhado** (top 10 000 do Tranco, LOTS Project, encurtadores, link-in-bio, gateways IPFS e outras MISP warninglists) só entra **como URL exato**. Nunca se lista o domínio.
- A **raiz** desses hosts (ex.: `accounts.google.com`, `bit.ly`) e caminhos tipo **diretório** (ex.: `download-files.wixmp.com/ugd/`) são **descartados**, porque bloqueariam o site ou uma pasta inteira.
- O site de cada host é calculado com a [Public Suffix List](https://publicsuffix.org): `phish.vercel.app` ou `x.blogspot.com` são sites do atacante (podem entrar com a raiz), enquanto `accounts.google.com` pertence a `google.com`.
- Sites de referência de segurança (haveibeenpwned, VirusTotal, urlscan...) nunca entram (aparecem no TweetFeed como links de contexto).

### Persistência, tolerância e falsos positivos

- **Persistência:** no estrito e no equilibrado, um URL novo só entra depois de qualificar em **2 execuções seguidas**; no agressivo entra logo.
- **Tolerância:** um URL listado que deixa de ser reportado mantém-se **24 h reais** e depois expira.
- **Falsos positivos:** use a secção «URL» do mesmo modelo de issue [*Reportar falso positivo*](https://github.com/nEcOLiNhOO/ioc-feeds/issues/new?template=falso-positivo.yml), ou edite [`falsos-positivos-urls.txt`](falsos-positivos-urls.txt). Uma linha com caminho remove **esse URL exato**; só o host remove **todos os URLs desse host e subdomínios**. Sai de imediato das 3 listas e nunca mais entra; se a entrada for depois retirada do ficheiro, há um **cooldown de 72 h**.

### Salvaguardas (independentes das dos IPs)

- **Fonte obrigatória em falha:** Phishunt, TweetFeed, Public Suffix List e as warninglists. Se a rede falhar, usa-se a cache até **12 h**. Sem cache, as listas de URLs anteriores ficam intactas.
- **Mínimo por nível:** estrito 250, equilibrado 350, agressivo 1 000.
- **Variação máxima** face à lista publicada: queda > **50 %** ou crescimento > **3x**. As remoções decididas pela política não contam como queda: expirações por tolerância e URLs retirados por terem um IP no lugar do domínio. A evidência atual também não pode cair mais de 50 % face à execução anterior (descontando dessa execução anterior os URLs com IP no host).
- Uma falha nas listas de URLs **nunca impede** a publicação das listas de IPs. O motivo fica em `stats.json` (`urls.estado` e `urls.motivo`) e como aviso na execução do Actions. O estado das URLs (`urls-state.json`) vive no branch `state`, ao lado do dos IPs.

### Como usar as listas de URLs em cada fabricante

| Produto | Como | Notas |
|---|---|---|
| **Palo Alto Networks** (PAN-OS) | *Objects → External Dynamic Lists*, tipo **URL List**, a apontar para o URL raw; usar numa regra de segurança ou num perfil de URL Filtering | Sem esquema (como estas listas). Máximo 255 caracteres por entrada. Limite total de URLs por modelo: 50 000 a 250 000 |
| **Fortinet** (FortiGate) | *Security Fabric → External Connectors → Threat Feeds*, tipo **FortiGuard Category** (lista de URLs), e usar a categoria num perfil de Web Filter | O esquema é opcional (seria truncado). Limite global de 200 000 entradas / 16 MB |
| **Check Point** | *Custom Intelligence Feeds* (sk132193) | Não lê uma lista simples de texto: exige CSV no formato Check Point (ou STIX), ou o *Custom CSV* configurado com `--format`. É preciso converter. Para URLs em HTTPS é necessária a HTTPS Inspection |
| **pfSense / OPNsense** | — | Os aliases (URL Table) só aceitam IPs, redes e FQDN, **não URLs com caminho**. Use as listas de IPs |
| **SIEM / proxy** | Lookup/watchlist pelo campo de URL (host + caminho, sem esquema) | Compare sem o esquema e com o host em minúsculas |

## Fontes

Todas as fontes são **públicas, gratuitas e sem chave nem registo**. Os feeds exatos estão em [`sources.json`](sources.json).

### Fontes das listas de IPs

| Fonte (site oficial) | Feed usado | O que contribui | Papel | Licença / termos |
|---|---|---|---|---|
| [IPsum](https://github.com/stamparm/ipsum) | <https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt> | IPs com o número de listas públicas (30+) em que aparecem; é a base das regras de evidência | **consenso** (nível = n.º de listas); obrigatória | Unlicense (domínio público) |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `strongips` | <https://lists.blocklist.de/lists/strongips.txt> | IPs com mais de 5 000 ataques e com mais de 2 meses de historial | **trusted** (entra sempre, após exclusões) | Uso livre, "as is" (sem licença formal) |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `all` | <https://lists.blocklist.de/lists/all.txt> | Ataques das últimas 48 h | **ao vivo** (confirmação; não soma votos, já está no IPsum) | Uso livre, "as is" (sem licença formal) |
| [CINS Army](https://cinsscore.com/) | <https://cinsscore.com/list/ci-badguys.txt> | IPs com reputação de ameaça (máx. 15 000) | **ao vivo** (confirmação; não soma votos) | Disponibilizada à comunidade para uso em firewalls (sem licença formal) |
| [Emerging Threats (Proofpoint)](https://rules.emergingthreats.net/blockrules/) | <https://rules.emergingthreats.net/blockrules/compromised-ips.txt> | Hosts comprometidos | **ao vivo** (confirmação; não soma votos) | ET Open (BSD) |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | <https://www.spamhaus.org/drop/drop.txt> (inclui o antigo EDROP) | Blocos CIDR sequestrados ou entregues a operações criminosas (~1 750) | **confirmação** (blocos): conta como 1 feed ao vivo para IPs que o IPsum já vê; os blocos nunca são publicados | Gratuito ([DROP Terms of Use](https://www.spamhaus.org/drop/terms/)); © The Spamhaus Project SLU |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | <https://feodotracker.abuse.ch/downloads/ipblocklist.txt> | C2 de botnets | **retired** (retirado em 09/12/2026) | CC0, uso comercial e não comercial ([Terms of Use §3.4](https://abuse.ch/terms-of-use/)) |
| [MISP warninglists](https://github.com/MISP/misp-warninglists) | `https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/{nome}/list.json` | Infraestrutura benigna: scanners de investigação, CDNs, DNS público, serviços de vendors, sinkholes | **exclusão** | CC0 (algumas listas derivadas mantêm a licença de origem, p. ex. X4BNet/MIT, só usadas para relatório) |
| [GitHub meta API](https://api.github.com/meta) | <https://api.github.com/meta> | Núcleo da infraestrutura do GitHub | **exclusão** | API pública |
| [Cloudflare DNS-over-HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) | `https://cloudflare-dns.com/dns-query?name={name}&type=PTR` | PTR (reverse DNS) dos IPs, para detetar scanners conhecidos (Shodan, Censys...) | **exclusão** (PTR, best-effort) | Serviço público, sem chave |
| [Tranco](https://tranco-list.eu/) | <https://tranco-list.eu/top-1m.csv.zip> | Sites populares usados **só** na calibração ([`tools/calibrate.py`](tools/calibrate.py)) para estimar FP; não entra na geração das listas | **apoio** (calibração) | Lista de investigação, uso académico/livre |

O Feodo Tracker continua em [`sources.json`](sources.json) com `"enabled": false` e `"retired": true`: o ficheiro sem chave está parado desde 04/03/2026 e só tinha 5 IPs (2 deles da AWS). Para o reativar basta pôr `enabled` a `true` e retirar `retired`.

### Fontes das listas de URLs

| Fonte (site oficial) | Feed usado | O que contribui | Papel | Licença / termos |
|---|---|---|---|---|
| [Phishunt](https://phishunt.io) (Daniel López) | <https://phishunt.io/feed.json> | ~790 sites de phishing **ativos** (revisitados a cada 6 h), com veredicto e flags por fonte externa (Google Safe Browsing, PhishTank, urlscan, TweetFeed, OpenPhish) | **phishing ativo**: níveis estrito, equilibrado e agressivo (a flag OpenPhish nunca conta) | [CC0 1.0](https://phishunt.io/tos/) (secção 7). Obrigado ao phishunt.io |
| [TweetFeed](https://tweetfeed.live) (Daniel López) | <https://api.tweetfeed.live/v1/month> | URLs partilhados pela comunidade de segurança no X/Twitter; usam-se os últimos 14 dias | **comunidade**: só no nível agressivo | [CC0 1.0](https://github.com/0xDanielLopez/TweetFeed). Obrigado ao TweetFeed |
| [TweetFeed](https://tweetfeed.live) — corroborado | <https://api.tweetfeed.live/v1/blocklist/urls-corroborated.txt> | Subconjunto do TweetFeed também visto por URLhaus, ThreatFox, MalwareBazaar, USOM ou IPsum | **corroboração**: níveis estrito e equilibrado | [CC0 1.0](https://github.com/0xDanielLopez/TweetFeed) |
| [MISP warninglists](https://github.com/MISP/misp-warninglists) | `https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/{nome}/list.json` (`tranco10k`, `lots-project`, `url-shortener`, `link-in-bio`, `public-ipfs-gateways`, `google`, `microsoft`, `security-provider-blogpost`) | Hosts populares ou partilhados e encurtadores | **exclusão / segurança**: só URL exato; raiz e pastas desses hosts descartadas | CC0 |
| [Public Suffix List](https://publicsuffix.org) | <https://publicsuffix.org/list/public_suffix_list.dat> | Sufixos públicos e privados (p. ex. `vercel.app`, `blogspot.com`) para saber qual é o "site" de cada host | **apoio** (segurança) | Mozilla Public License 2.0 |

### Fontes avaliadas e não incluídas

| Fonte | Listas | Motivo |
|---|---|---|
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/) | URLs | Exige Auth-Key desde 21/10/2026 e uso "not-for-profit"; a cópia não oficial (mirror) também fica de fora |
| [abuse.ch ThreatFox](https://threatfox.abuse.ch/) | IPs | Exige chave (os exports antigos devolvem HTTP 410; a API devolve `Unauthorized` sem chave) |
| [PhishTank](https://phishtank.org/) | URLs | Exige chave de aplicação para downloads automáticos |
| [OpenPhish](https://openphish.com/) | URLs | A licença proíbe o uso comercial e a redistribuição; a flag do OpenPhish no Phishunt também nunca conta |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | URLs | Licença MIT, mas numa amostra de 09/12/2026 mais de metade dos URLs já não tinha domínio e só 7 % respondiam |
| [ThreatView.io](https://threatview.io/) | URLs | O site diz que os feeds são gratuitos, mas não há página de licença ou termos; maioria dos URLs são IP:porta |
| Spamhaus DROP como lista de bloqueio | IPs | São **CIDRs** (blocos inteiros) e os [termos](https://www.spamhaus.org/drop/terms/) não concedem licença de redistribuição; é usado só como confirmação |
| [FireHOL](https://iplists.firehol.org/) level1/level2 | IPs | Inclui bogons e Spamhaus DROP (CIDRs) e é redundante |
| [GreenSnow](https://www.greensnow.co/) | IPs | O site proíbe "reproduction or republication" |
| [Binary Defense banlist](https://binarydefense.com/banlist.txt) | IPs | Uso apenas "public/non-commercial" |
| [DShield block.txt](https://www.dshield.org/block.txt) | IPs | Blocos /24 e licença CC BY-NC-SA (não comercial) |
| Talos IP blacklist | IPs | HTTP 403 (acesso bloqueado) |
| Tor exit nodes (como fonte) | IPs | Não são necessariamente maliciosos (muitos falsos positivos) |

Nota: os ficheiros finais são uma compilação de dados de terceiros (o DROP é usado com crédito à Spamhaus, como os termos pedem: "Spamhaus DROP, © The Spamhaus Project SLU"); respeite os termos de cada fonte se os reutilizar. A licença MIT deste repositório ([`LICENSE`](LICENSE)) aplica-se apenas ao código. Como o IPsum e os feeds diretos se sobrepõem, os níveis e as regras em [`sources.json`](sources.json) (`tiers`) são configuráveis.

## Como usar (integração em qualquer fabricante)

O formato é **texto simples, um IP por linha**, precedido de um cabeçalho de comentários (linhas a começar por `#`). Serve qualquer firewall, SIEM, IDS/IPS ou outra ferramenta que consiga ler um URL HTTPS (ou um ficheiro) com IPs. Em todos os produtos o princípio é o mesmo: **URL raw da lista + ignorar as linhas `#` + tipo IP**.

```
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips.txt              (equilibrado, recomendado)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips-strict.txt       (estrito)
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips-aggressive.txt   (agressivo)
```

Escolha o nível (ver [Que lista usar](#que-lista-usar)), comece em modo de **deteção/log** quando o produto o permitir, valide e só depois passe a **bloquear**. O equipamento tem de conseguir aceder a `raw.githubusercontent.com` por HTTPS. O repositório é público, por isso não é preciso autenticação.

Exemplos (resumo; os nomes dos menus e as opções variam com a versão, confirme na documentação do fabricante):

| Produto | Onde configurar | Notas |
|---|---|---|
| **Fortinet FortiGate** | *Security Fabric → External Connectors → Threat Feeds*, tipo *IP Address*, com o URL da lista | Texto simples, um IP por linha; as linhas que começam por `#` são comentários ([documentação](https://docs.fortinet.com/document/fortigate/latest/administration-guide/9463/external-feeds)). Depois use o feed como origem/destino numa política. |
| **Palo Alto Networks** | *Objects → External Dynamic Lists*, tipo *IP List*, com o URL da lista | Um IP por linha. Antes de bloquear, veja na firewall se há entradas ignoradas ([guia de formato](https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists/formatting-guidelines-for-an-external-dynamic-list)). |
| **pfSense / OPNsense** | *Firewall → Aliases*, tipo *URL Table (IPs)*, com o URL da lista e um intervalo de atualização | Alias atualizado periodicamente, usado numa regra de bloqueio ([documentação pfSense](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-types.html)). |
| **Check Point** | *Threat Prevention → Indicators → New IoC Feed*; formato *Custom CSV* com `value:1`, `type:ip` e comentário `#` ([sk132193](https://support.checkpoint.com/results/sk/sk132193)) | Suportado a partir do R80.30. Os IoC Feeds de IP são aplicados de forma *stateless* (também no tráfego de retorno); se não for isso que quer, use objetos *Network Feed* na rulebase. |
| **SIEM** (Splunk, Elastic, Microsoft Sentinel, ...) | Importar o URL/ficheiro como *lookup* / *watchlist* de IPs, ignorando as linhas `#`, e cruzar com os logs | Para deteção e correlação, sem bloquear. O [`ioc-details.csv`](ioc-details.csv) dá o contexto de cada IP (nível, fontes, datas). |

Pontos a confirmar no seu equipamento:
- se as linhas de comentário `#` são ignoradas (se não forem, há ferramentas que as removem antes de servir a lista);
- se a lista é aplicada de forma *stateful* ou não (em alguns casos, bloquear um IP pode afetar também o tráfego de retorno de ligações iniciadas por dentro);
- o limite de entradas por lista (as listas têm hoje ~2 000 a ~9 000 IPs, muito abaixo dos limites habituais).

Exceções: use [`allowlist.txt`](allowlist.txt) neste repositório (o IP nunca chega ao equipamento) e/ou a função de exceções do próprio produto.

### Redes CIDR do Spamhaus DROP (`nets-drop.txt`)

As listas `ips*.txt` têm só IPs individuais e usam o Spamhaus DROP apenas como confirmação. O [`nets-drop.txt`](nets-drop.txt) publica os **próprios blocos DROP** (redes sequestradas ou entregues a operações criminosas, ~1 850 blocos, ~15 milhões de endereços IPv4, mais IPv6), para bloquear toda a rede e não só os IPs que já foram vistos a atacar. É uma das listas públicas com menos falsos positivos: a Spamhaus só lista blocos que não estão sob controlo de nenhuma rede legítima.

```
https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/nets-drop.txt
```

- **Mesmo formato** das outras listas (cabeçalho `#`, depois uma rede CIDR por linha). Use-a num **objeto separado** do `ips.txt`: Check Point *Network Feed* (R81.20+; o *IoC Feed* em Custom CSV não aceita CIDR), FortiGate *Threat Feed* tipo IP, Palo Alto *EDL* tipo IP.
- **Filtros:** só blocos públicos e não mais largos que /8 (IPv4) ou /19 (IPv6). Se um bloco intersetar a [`allowlist.txt`](allowlist.txt), o [`falsos-positivos.txt`](falsos-positivos.txt) ou uma lista de exclusão (as mesmas MISP warninglists das listas de IPs), o bloco é **recortado** e essa parte nunca é publicada. Em 17/12/2026 foram recortados 27 blocos (17 por DNS público, o resto por scanners), o que dá ~2 600 linhas.
- **Salvaguardas:** mínimo de 500 redes, queda máxima de 40 % e crescimento máximo de 3x face ao ficheiro anterior. Se falharem, o `nets-drop.txt` anterior fica intacto e o motivo vai para `stats.json` (`redes_drop`). Este passo nunca afeta as listas de IPs.
- Gerado por [`aggregate_nets.py`](aggregate_nets.py) no mesmo workflow, com a mesma cache HTTP (o DROP continua a ser descarregado no máximo 1x/dia). Configuração no bloco `nets` de [`sources.json`](sources.json).
- Crédito obrigatório: Spamhaus DROP (c) The Spamhaus Project SLU ([termos](https://www.spamhaus.org/drop/terms/)).

## Utilização local

```bash
python3 aggregate.py            # gera as 3 listas, ioc-details.csv, stats.json, history.csv, removals.csv (e state/)
python3 aggregate.py --dry-run  # só mostra contagens
python3 aggregate.py --force    # ignora as salvaguardas de tamanho
python3 -m unittest -v tests/test_aggregate.py
python3 aggregate_urls.py          # gera/atualiza as listas de URLs (--dry-run, --force)
python3 aggregate_nets.py          # gera/atualiza nets-drop.txt (--dry-run, --force)
python3 tools/calibrate.py --ptr  # recalcula a tabela de calibração (usa rede; demora)
```

Apenas biblioteca standard do Python 3.10+.

## Ficheiros

```
Listas de IPs
  ips.txt               nível equilibrado (recomendado): cabeçalho # + 1 IP por linha
  ips-strict.txt        nível estrito
  ips-aggressive.txt    nível agressivo
  ioc-details.csv       informativo: 1 linha por IP do nível agressivo (nível mais estrito, fontes, score IPsum, first_seen, last_evidence)
Redes CIDR
  nets-drop.txt         redes do Spamhaus DROP (cabeçalho # + 1 CIDR por linha), para um objeto de rede separado
Listas de URLs
  urls.txt              nível equilibrado (recomendado): cabeçalho # + 1 URL por linha, sem esquema
  urls-strict.txt       nível estrito
  urls-aggressive.txt   nível agressivo
Falsos positivos e exceções
  falsos-positivos.txt       FP de IPs reportados: saem de imediato e nunca mais entram
  falsos-positivos-urls.txt  FP de URLs (URL exato ou host inteiro)
  allowlist.txt              IPs/CIDRs a excluir sempre
  manual.txt                 IPs a incluir sempre
Monitorização
  stats.json            funil de validação (IPs; no bloco "urls", URLs; no bloco "redes_drop", nets-drop.txt), taxas de FP e rotação da última atualização
  history.csv           uma linha por execução (totais, rotação, remoções, % benignos, idade média)
  removals.csv          registo rotativo das remoções (IP, nível, motivo, horas listado)
Código e configuração
  sources.json          fontes, níveis (regras de evidência, persistência), PTR, listas de exclusão e bloco "urls"
  aggregate.py          agregador das listas de IPs
  aggregate_urls.py     agregador das listas de URLs (passo separado; nunca afeta os IPs)
  aggregate_nets.py     gera nets-drop.txt (passo separado; nunca afeta os IPs)
  tools/report_fp.py    validação e aplicação de falsos positivos (IPs e URLs) reportados por issue
  tools/calibrate.py    calibração das políticas de IPs com dados reais
  tools/state_check.py  verifica se o estado bate certo com as listas publicadas (usado na migração do estado)
  tests/                testes offline
  state/                estado local (não versionado no main)
Automação
  .github/workflows/update.yml          gera as listas de IPs e de URLs (cron horário; na prática 2–3 execuções/dia)
  .github/workflows/falso-positivo.yml  processa issues de falso positivo (só o dono)
  .github/ISSUE_TEMPLATE/               modelo «Reportar falso positivo» (campos «IP ou CIDR» e «URL»)

Branch `state` (só dados): state.json · urls-state.json · history.csv
```
