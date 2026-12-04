# ioc-feeds — lista de IPs maliciosos (IOCs)

## Objetivo

Este repositório disponibiliza uma lista **agregada, validada e atualizada automaticamente** de IPs maliciosos (IOCs), no formato mais simples possível: um **cabeçalho de comentários** (linhas a começar por `#`) e, a seguir, **um IP por linha**. Destina-se a ser integrada em firewalls, SIEM, IDS/IPS ou outras ferramentas que consigam consumir um URL ou um ficheiro de texto com IPs.

O intuito é ter **o mínimo de falsos positivos**: só entram IPs com forte consenso entre várias listas públicas (sem contar duas vezes a mesma origem), confirmados ao vivo, sem infraestrutura benigna (scanners de investigação, CDNs, DNS público...) e com persistência entre execuções. Ver [Validação e redução de falsos positivos](#validação-e-redução-de-falsos-positivos). Pode excluir endereços em [`allowlist.txt`](allowlist.txt) (já inclui resolvers DNS públicos; adicione os IPs da sua organização) e acrescentar IPs à mão em [`manual.txt`](manual.txt).

> **Aviso:** a lista é fornecida “como está”, sem garantias, e o seu uso é da responsabilidade de quem a aplicar. **Nenhuma lista pública garante zero falsos positivos.** Comece em modo de monitorização/deteção (quando o produto o permitir), valide os logs e só depois passe a bloquear. Revise a allowlist antes de aplicar em produção.

- Ficheiro final: [`ips.txt`](ips.txt)
- URL raw (para importar na ferramenta):

  ```
  https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips.txt
  ```

- Atualizado pelo GitHub Actions 4x por dia (03:17, 09:17, 15:17 e 21:17 UTC), ver [`.github/workflows/update.yml`](.github/workflows/update.yml). Só há commit quando os IPs mudam (a linha da data no cabeçalho é ignorada na comparação).
- [`stats.json`](stats.json) mostra o funil de validação da última atualização (contagens por etapa e por lista de exclusão, exemplos de IPs removidos).


## Validação e redução de falsos positivos

Objetivo de desenho: **só entra um IP quando há prova forte de que é malicioso** (qualidade acima de volume). A lista passou de ~7 800 IPs (regras iniciais) para ~1 400, porque quase metade eram scanners de investigação legítimos. Cada execução aplica este funil (as contagens abaixo são de uma execução real em 04/12/2026 e ficam em [`stats.json`](stats.json)):

| Etapa | O que faz | IPs |
|---|---|---|
| 0. Fonte de evidência | IPsum: IPs com o nº de listas públicas em que aparecem (só IPs públicos válidos) | 184 367 |
| 1. Política de evidência | O IP tem de cumprir **uma** destas regras: nível IPsum ≥ 6; **ou** nível ≥ 5 **e** presente agora em ≥ 1 feed direto "ao vivo"; **ou** nível ≥ 3 **e** presente agora em ≥ 2 feeds diretos | 2 114 |
| + Trusted | Feodo Tracker (C2 confirmado) e blocklist.de `strongips` (> 5 000 ataques, > 2 meses) entram sempre | +285 → 2 285 |
| 2. Exclusão de infraestrutura benigna | Remove IPs em listas de scanners de investigação, CDNs/anycast, DNS público, serviços de vendors, sinkholes e o núcleo do GitHub (matching CIDR) | −896 → **1 389** |
| 3. Persistência | Um IP **novo** só é publicado se também passou na execução anterior (≥ ~6 h). Trusted e `manual.txt` estão isentos | (ver abaixo) |
| 4. `allowlist.txt` / `manual.txt` | A allowlist tem sempre prioridade; o manual acrescenta | — |

### 1. Sem contar duas vezes a mesma origem

O IPsum **já agrega** o blocklist.de, o CINS Army, o Emerging Threats `compromised-ips` e o Feodo (feeds do [Maltrail](https://github.com/stamparm/maltrail/tree/master/trails/feeds)). Somar estes feeds ao IPsum seria contar a mesma origem duas vezes. Por isso:

- o **nível do IPsum** é a única medida de "quantas listas concordam";
- blocklist.de (48 h), CINS Army e ET são usados **apenas como confirmação ao vivo** (o IP está lá *agora*, não só num snapshot diário do IPsum) e **nunca somam votos**;
- o IPsum é rejeitado se o cabeçalho indicar mais de 72 h (lista desatualizada) ou tiver menos de 50 000 entradas.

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

**Cloud, hosting, VPN e Tor não são excluídos** (AWS, Azure, GCP, DigitalOcean, Linode, Hetzner, `datacenter-ipv4`, `vpn-ipv4`, `tor-exit-nodes`, GitHub Actions...): máquinas comprometidas ou alugadas por atacantes nesses ranges são ameaças reais. Fica apenas o relatório informativo da sobreposição em `stats.json` (`sobreposicao_informativa_final`). Se preferir excluí-los, mova a lista de `info` para `exclude` em [`sources.json`](sources.json).

**Efeito medido** (execução de 04/12/2026): dos 2 285 IPs que cumpriam as regras de evidência, **896 (39 %)** estavam em listas de infraestrutura benigna, quase todos scanners de investigação (InfraWatch 266, Censys 172, Palo Alto Xpanse 108, BitSight 87, Internet Census 87...). Aplicada à lista anterior de 7 769 IPs, a exclusão teria removido 3 799 (3 769 scanners, 27 Akamai, 3 resolvers DNS públicos). CDNs e DNS são raros nestes feeds, o ganho vem sobretudo dos scanners. Exemplos removidos: `66.132.159.17` (Censys), `64.62.197.2` (Shadowserver), `165.227.55.4` (Shodan), `2.57.17.88` (InfraWatch), `172.232.6.172` (Akamai).

Se uma lista de exclusão não puder ser descarregada (exceto 404, lista removida), a execução **aborta** e mantém o `ips.txt` anterior, para nunca publicar sem exclusões.

### 3. Frescura e persistência

- Só entram IPs que as fontes ainda listam **agora** (blocklist.de tem janela de 48 h; o IPsum é reconstruído diariamente). Nenhuma fonte usada fornece datas por IP, por isso não há "envelhecimento" por IP.
- **Persistência:** um IP novo só é publicado na 2.ª execução consecutiva em que passa todas as regras, ou seja, só após ≥ ~6 h (4 execuções por dia). Isto filtra picos e erros transitórios. O estado (`state/pending.txt`, não versionado) é guardado na cache do GitHub Actions; sem cache, a execução arranca em modo "bootstrap" (sem exigir persistência).
- **Trade-off:** o atraso de ~6 h atrasa a entrada de ameaças novas. Por isso o Feodo (C2 confirmado), o `strongips` e o `manual.txt` estão isentos. Pode desativar com `"require_previous_run": false` em `sources.json`.

### Salvaguardas

O `ips.txt` anterior é mantido e o workflow falha (o que gera notificação do GitHub) se:
- o IPsum falhar, estiver desatualizado ou for pequeno demais, ou houver menos de 4 fontes OK;
- não for possível obter uma lista de exclusão;
- o total ficar abaixo de 300 IPs, cair mais de 40 % ou crescer mais de 3× face à versão anterior.

Uma fonte secundária indisponível é ignorada e o processo continua.

### Limites (leia isto)

**Nenhuma lista pública garante zero falsos positivos.** Esta pipeline reduz muito o risco, mas ainda pode incluir: IPs dinâmicos entretanto reatribuídos a utilizadores legítimos (antes da próxima atualização), máquinas legítimas em cloud que foram comprometidas, ou scanners de investigação que ainda não estejam nas warninglists. Responsabilidade final: valide em modo *Detect*, mantenha a [`allowlist.txt`](allowlist.txt) com os IPs dos seus clientes/parceiros e reveja os logs.

Opções futuras (não implementadas, exigiriam chave gratuita): consulta ao GreyNoise Community (classifica benigno/malicioso por IP) e ao AbuseIPDB (pontuação de confiança) para os IPs de fronteira. Ideias avaliadas e descartadas: resolver os IPs dos domínios Tranco (pesado e instável; as CDNs já estão cobertas pelas warninglists).

## Fontes

| Fonte | Papel | Licença / termos | Frequência | Notas |
|---|---|---|---|---|
| [IPsum](https://github.com/stamparm/ipsum) — `ipsum.txt` | **evidência** (nível = nº de listas) | Unlicense (domínio público) | diária | Agrega 30+ listas públicas; obrigatória. |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) — `ipblocklist.txt` | trusted | CC0, uso comercial e não comercial ([Terms of Use §3.4](https://abuse.ch/terms-of-use/)) | 5 min | C2 de botnets (Dridex, Emotet, TrickBot, QakBot…). Muito pouco volume, praticamente zero falsos positivos. Atualmente quase vazia. |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `strongips.txt` | trusted | Uso livre, "as is" | 30 min | IPs com > 5000 ataques e com mais de 2 meses. |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `all.txt` | confirmação ao vivo | Uso livre, "as is" | 30 min | Janela de 48 h. Não soma votos (já está no IPsum). |
| [CINS Army](https://cinsscore.com/) — `ci-badguys.txt` | confirmação ao vivo | Disponibilizada à comunidade para uso em firewalls (sem licença formal) | ~1 h | Máx. 15 000 IPs. Não soma votos. |
| [Emerging Threats (Proofpoint)](https://rules.emergingthreats.net/blockrules/) — `compromised-ips.txt` | confirmação ao vivo | ET Open (BSD) | diária | Hosts comprometidos. Não soma votos. |
| [MISP warninglists](https://github.com/MISP/misp-warninglists) | exclusões | CC0 (algumas listas derivadas mantêm a licença de origem, p. ex. X4BNet/MIT, só usadas para relatório) | contínua | Infraestrutura benigna. |
| [GitHub meta API](https://api.github.com/meta) | exclusões | API pública | contínua | Núcleo do GitHub. |

Nota: o ficheiro final é uma compilação de dados de terceiros; respeite os termos de cada fonte se o reutilizar. A licença MIT deste repositório ([`LICENSE`](LICENSE)) aplica-se apenas ao código. Como o IPsum e os feeds diretos se sobrepõem, a política em [`sources.json`](sources.json) (`policy.rules`) é configurável.

### Fontes avaliadas e não incluídas

| Fonte | Motivo |
|---|---|
| Spamhaus DROP/EDROP | São **CIDRs** (blocos inteiros, não IPs) e os [termos](https://www.spamhaus.org/drop/terms/) não concedem licença de redistribuição. A Check Point suporta DROP diretamente — ver abaixo. |
| abuse.ch ThreatFox / URLhaus / SSLBL | Os exports antigos devolvem HTTP 410 desde 21/10/2026 (agora exigem Auth-Key e uso "not-for-profit"); SSLBL está descontinuada. |
| FireHOL level1/level2 | Inclui bogons e Spamhaus DROP (CIDRs, redistribuição não permitida) e é redundante com as fontes acima. |
| GreenSnow | O site proíbe "reproduction or republication". (Pode ser usada diretamente pela Check Point, não a partir deste repo.) |
| Binary Defense banlist | Uso apenas "public/non-commercial", sem revenda nem uso comercial. |
| DShield block.txt | Blocos /24 e licença CC BY-NC-SA (não comercial). |
| Talos IP blacklist | HTTP 403 (acesso bloqueado). |
| Tor exit nodes (como fonte) | Não são necessariamente maliciosos (muitos falsos positivos). |

## Como usar

O `ips.txt` pode ser apontado diretamente (URL HTTPS) ou descarregado periodicamente. As linhas que começam por `#` são comentários e devem ser ignoradas; o resto são IPs, um por linha. Muitos produtos aceitam este formato (listas de bloqueio, *external block lists*, feeds de inteligência, etc.). Confirme no seu equipamento se o comentário `#` é suportado e se a lista é aplicada de forma stateful ou não (em alguns casos, bloquear um IP pode afetar também o tráfego de retorno).

Abaixo está a configuração detalhada para Check Point; noutros produtos o princípio é o mesmo: URL raw + ignorar linhas `#` + tipo IP.

## Configurar na Check Point (SmartConsole)

Baseado na documentação oficial: [sk132193](https://support.checkpoint.com/results/sk/sk132193) e [Importing External Custom Intelligence Feeds in SmartConsole (R82.20)](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_ThreatPrevention_AdminGuide/Content/Topics-TPG/Importing-External-Custom-Intelligence-Feeds-in-SmartConsole.htm). Suportado a partir do R80.30; IPv6 a partir do R81.

1. **Perfil de Threat Prevention → Indicators → Activation** e confirmar **Enable indicator scanning**.
2. **Security Policies → Threat Prevention → Custom Policy → Custom Policy Tools → Indicators** (em Autonomous Threat Prevention: *Autonomous Policy → Autonomous Policy Tools → Indicators*).
3. **New → New IoC Feed**.
4. **Nome** do objeto (ex.: `ioc-feed-github`).
5. **Action**: começar por **Detect** (só log); depois **Prevent**.
6. **Feed URL**: `https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips.txt` (com `https://`).
7. **Feed Parsing → Format: Custom CSV** e configurar para um ficheiro de uma coluna:
   - **Value** = coluna **1** (`value:1`);
   - **Type** = **IP** (valor por defeito para todos os registos, `type:ip`);
   - **Ignore lines with prefix** / carácter de comentário = **`#`** (obrigatório: o ficheiro começa com um cabeçalho de comentários);
   - delimitador: `,` (o ficheiro tem uma só coluna, mas o campo existe na janela).

   Equivale ao comando oficial por CLI (a sk132193 descreve `--comment` para ignorar linhas com esse prefixo):
   ```
   ioc_feeds add --feed_name ioc_feed_github --transport https \
     --resource "https://raw.githubusercontent.com/nEcOLiNhOO/ioc-feeds/main/ips.txt" \
     --format [value:1,type:ip] --comment "#"
   ```
8. Expandir **Advanced** (sem autenticação nem proxy, a menos que o gateway precise de proxy → *Use gateway proxy for connection*).
9. **Test Feed** → escolher o gateway → deve carregar sem erro → **Close** → **OK**.
10. **Publish** e **Install Policy** (Threat Prevention) nos gateways.
11. O gateway volta a descarregar o feed por defeito de **5 em 5 minutos** (alterável em *Manage & Settings → Blades → Threat Prevention → Advanced Settings → External Feed*). Para verificar um IP carregado, no gateway: `ioc_search`.

O gateway tem de conseguir resolver e aceder a `raw.githubusercontent.com` por HTTPS (certificado válido). Recomenda-se repositório **público**: o feed é lido por HTTPS sem autenticação (a sk132193 refere suporte a utilizador/palavra-passe só a partir do R81.20 e não está validado com repositórios privados do GitHub).

### Spamhaus DROP (CIDRs) — feed separado, opcional

Como o DROP é uma lista de blocos e não pode ser redistribuído aqui, configure-o como segundo IoC Feed diretamente na fonte (exemplo oficial da sk132193):

```
ioc_feeds add --feed_name spamhaus_drop --transport https \
  --resource "https://www.spamhaus.org/drop/drop.txt" \
  --format [value:1,type:ip] --delimiter ";" --comment ";"
```

### Pontos de atenção (da documentação)

- Os IoC Feeds de IP são aplicados na camada SecureXL de forma **stateless**: um IP da lista é bloqueado também no **tráfego de retorno** de ligações iniciadas por dentro. Se não for isso que quer, não use IoC Feeds; use *Network Feed* objects na rulebase.
- Exceções: use `allowlist.txt` neste repo (o IP nunca chega ao gateway) e/ou *Threat Prevention → Exceptions → Global Exceptions* na Check Point.
- Capacidade: certificados até 2 milhões de IPs no R81.20; esta lista tem cerca de mil IPs.

## Utilização local

```bash
python3 aggregate.py            # gera ips.txt e stats.json (e state/pending.txt)
python3 aggregate.py --dry-run  # só mostra contagens
python3 aggregate.py --force    # ignora as salvaguardas de tamanho
python3 -m unittest -v tests/test_aggregate.py
```

Apenas biblioteca standard do Python 3.10+.

## Ficheiros

```
ips.txt            cabeçalho # + 1 IP por linha  <- consumida por firewalls/SIEM/etc.
stats.json         funil de validação da última atualização (contagens, exemplos removidos)
sources.json       fontes, papel, política de evidência (rules) e listas de exclusão
state/             estado local da persistência (não versionado; em CI vai para a cache)
allowlist.txt      IPs/CIDRs a excluir sempre
manual.txt         IPs a incluir sempre
aggregate.py       agregador
tests/             testes offline
.github/workflows/update.yml   automação
```
