# checkpoint-ioc-feed — lista de IPs maliciosos para a Check Point

## Objetivo

Este repositório disponibiliza uma lista **agregada, validada e atualizada automaticamente** de IPs maliciosos (IOCs), pronta a integrar **diretamente** num gateway Check Point como **IoC Feed** em Threat Prevention → Indicators, a partir do URL raw do GitHub.

O intuito é juntar várias fontes públicas de confiança, filtrar IPs inválidos ou reservados, reduzir falsos positivos (fontes “trusted” entram sempre; as restantes só entram se aparecerem em pelo menos duas listas) e gerar um ficheiro simples: um **cabeçalho de comentários** (linhas a começar por `#`) e, a seguir, **um IP por linha**. Pode excluir endereços em [`allowlist.txt`](allowlist.txt) (já inclui resolvers DNS públicos; adicione os IPs da sua organização) e acrescentar IPs à mão em [`manual.txt`](manual.txt).

> **Aviso:** a lista é fornecida “como está”, sem garantias, e o seu uso é da responsabilidade de quem a aplicar. Os feeds de reputação têm falsos positivos. Comece em modo **Detect**, valide nos logs e só depois passe a **Prevent**. Convém rever a allowlist: estes Indicators bloqueiam também o tráfego de retorno.

- Ficheiro final: [`ips.txt`](ips.txt)
- URL para a Check Point:

  ```
  https://raw.githubusercontent.com/nEcOLiNhOO/checkpoint-ioc-feed/main/ips.txt
  ```

- Atualizado pelo GitHub Actions 4x por dia (03:17, 09:17, 15:17 e 21:17 UTC), ver [`.github/workflows/update.yml`](.github/workflows/update.yml). Só há commit quando os IPs mudam (a linha da data no cabeçalho é ignorada na comparação).
- [`stats.json`](stats.json) mostra quantos IPs vieram de cada fonte na última execução.


## Como a lista é construída

Qualidade acima de volume. Cada fonte tem um papel em [`sources.json`](sources.json):

| Papel | Regra |
|---|---|
| `trusted` | O IP entra sempre (fontes curadas / já agregadas com pontuação). |
| `vote` | O IP só entra se aparecer em **pelo menos 2** fontes `vote` diferentes. |

Depois:

1. Só são aceites IPs individuais válidos (módulo `ipaddress`). Entradas CIDR/intervalo (≠ /32) são **ignoradas**.
2. Removem-se IPs privados, loopback, link-local, CGNAT (100.64/10), multicast, reservados, documentação e não especificados (só ficam IPs globalmente encaminháveis).
3. Remove-se tudo o que estiver em [`allowlist.txt`](allowlist.txt) (tem prioridade sobre tudo).
4. Acrescentam-se os IPs de [`manual.txt`](manual.txt).
5. Deduplica-se, ordena-se numericamente e escreve-se `ips.txt`: cabeçalho com `#` (descrição, fontes, data UTC e total) e, a seguir, 1 IP por linha.

**Salvaguardas** (o `ips.txt` anterior é mantido e o workflow falha, o que gera notificação do GitHub):
- fonte indisponível ou com menos entradas que o mínimo → é ignorada e o processo continua com as restantes;
- menos de 3 fontes OK, total < 1000 IPs, queda > 30 % ou crescimento > 3× face à versão anterior → não sobrescreve.

## Fontes

| Fonte | Papel | Licença / termos | Frequência | Notas |
|---|---|---|---|---|
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) — `ipblocklist.txt` | trusted | CC0, uso comercial e não comercial ([Terms of Use §3.4](https://abuse.ch/terms-of-use/)) | 5 min | C2 de botnets (Dridex, Emotet, TrickBot, QakBot…). Muito pouco volume, praticamente zero falsos positivos. Atualmente quase vazia. |
| [IPsum](https://github.com/stamparm/ipsum) — `levels/4.txt` | trusted | Unlicense (domínio público) | diária | Agrega 30+ listas públicas; nível 4 = IP presente em ≥ 4 listas. |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `strongips.txt` | trusted | Uso livre, "as is" | 30 min | IPs com > 5000 ataques e com mais de 2 meses. |
| [CINS Army](https://cinsscore.com/) — `ci-badguys.txt` | vote | Disponibilizada à comunidade para uso em firewalls (sem licença formal) | ~1 h | Máx. 15 000 IPs. |
| [Emerging Threats (Proofpoint)](https://rules.emergingthreats.net/blockrules/) — `compromised-ips.txt` | vote | ET Open (BSD) | diária | Hosts comprometidos. |
| [blocklist.de](https://www.blocklist.de/en/export.html) — `all.txt` | vote | Uso livre, "as is" | 30 min | Janela de 48 h; mais ruído, por isso só vale com 2.º voto. |

Nota: o ficheiro final é uma compilação de dados de terceiros; respeite os termos de cada fonte se o reutilizar. A licença MIT deste repositório ([`LICENSE`](LICENSE)) aplica-se apenas ao código.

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
| Tor exit nodes | Não são necessariamente maliciosos (muitos falsos positivos). |

## Configurar na Check Point (SmartConsole)

Baseado na documentação oficial: [sk132193](https://support.checkpoint.com/results/sk/sk132193) e [Importing External Custom Intelligence Feeds in SmartConsole (R82.20)](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_ThreatPrevention_AdminGuide/Content/Topics-TPG/Importing-External-Custom-Intelligence-Feeds-in-SmartConsole.htm). Suportado a partir do R80.30; IPv6 a partir do R81.

1. **Perfil de Threat Prevention → Indicators → Activation** e confirmar **Enable indicator scanning**.
2. **Security Policies → Threat Prevention → Custom Policy → Custom Policy Tools → Indicators** (em Autonomous Threat Prevention: *Autonomous Policy → Autonomous Policy Tools → Indicators*).
3. **New → New IoC Feed**.
4. **Nome** do objeto (ex.: `ioc-feed-github`).
5. **Action**: começar por **Detect** (só log); depois **Prevent**.
6. **Feed URL**: `https://raw.githubusercontent.com/nEcOLiNhOO/checkpoint-ioc-feed/main/ips.txt` (com `https://`).
7. **Feed Parsing → Format: Custom CSV** e configurar para um ficheiro de uma coluna:
   - **Value** = coluna **1** (`value:1`);
   - **Type** = **IP** (valor por defeito para todos os registos, `type:ip`);
   - **Ignore lines with prefix** / carácter de comentário = **`#`** (obrigatório: o ficheiro começa com um cabeçalho de comentários);
   - delimitador: `,` (o ficheiro tem uma só coluna, mas o campo existe na janela).

   Equivale ao comando oficial por CLI (a sk132193 descreve `--comment` para ignorar linhas com esse prefixo):
   ```
   ioc_feeds add --feed_name ioc_feed_github --transport https \
     --resource "https://raw.githubusercontent.com/nEcOLiNhOO/checkpoint-ioc-feed/main/ips.txt" \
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
- Capacidade: certificados até 2 milhões de IPs no R81.20; esta lista tem poucos milhares.

## Utilização local

```bash
python3 aggregate.py            # gera ips.txt e stats.json
python3 aggregate.py --dry-run  # só mostra contagens
python3 aggregate.py --force    # ignora as salvaguardas de tamanho
python3 -m unittest -v tests/test_aggregate.py
```

Apenas biblioteca standard do Python 3.10+.

## Ficheiros

```
ips.txt            cabeçalho # + 1 IP por linha  <- consumida pela Check Point
stats.json         contagens por fonte da última execução
sources.json       fontes, papel (trusted/vote) e mínimos
allowlist.txt      IPs/CIDRs a excluir sempre
manual.txt         IPs a incluir sempre
aggregate.py       agregador
tests/             testes offline
.github/workflows/update.yml   automação
```
