# Catálogo de fontes de dados

Toda fonte do Pan-Pan Zero passa por esta verificação **antes** de qualquer linha de código (veja a [ADR 0004](../adr/0004-politica-de-fontes.md)). A tabela mostra o que pode entrar, em que condições e por quê. Cada linha cita a página oficial que sustenta a decisão.

Legenda de status:

- **Aprovada:** pode ser coletada e exibida.
- **Aprovada com condições:** pode entrar, desde que as condições listadas estejam no código.
- **Pendente:** depende de uma ação externa (conta, chave de API ou autorização por escrito do dono da fonte).
- **Não verificada:** não conseguimos ler os termos. Nada entra até verificar.

Verificação feita em **19/12/2026** (CISA Vulnrichment em 21/12/2026). Termos mudam: quem mantém um coletor deve revisar a fonte quando os termos forem atualizados.

| Fonte | Status | Licença ou termos | Pode reexportar? | Admiralty |
|---|---|---|---|---|
| CISA KEV | Aprovada | CC0 1.0 | Sim | A1 |
| CISA Vulnrichment (SSVC) | Aprovada | CC0 1.0 | Sim | A2 |
| NVD (NIST) | Aprovada com condições | Termos de uso da API | Sim, com aviso | A2 |
| Lista CVE (Programa CVE) | Aprovada com condições | Licença da MITRE | Sim, com aviso de copyright | A2 |
| FIRST EPSS | Aprovada com condições | Uso livre, atribuição pedida | **Não**, até confirmação | B2 |
| CERT.br (RSS) | Aprovada com condições | CC BY-NC-ND 4.0 | Só título, data e link | A2 |
| Shodan InternetDB (consulta sob demanda) | Aprovada com condições | Grátis para uso não comercial | Não (só exibe a consulta) | B2 |
| VirusTotal (só modo pessoal) | Aprovada com condições | API pública: uso não comercial | Não (só o dono vê) | A2 |
| AbuseIPDB (só modo pessoal) | Aprovada com condições | Plano gratuito: projeto pessoal não comercial | Não (só o dono vê) | B2 |
| abuse.ch (URLhaus, ThreatFox, MalwareBazaar) | Pendente | Termos próprios; exige chave | Não | B2 |
| Ransomware.live | Pendente | Termos próprios; exige chave | Não | C3 |
| CTIR Gov | Não verificada | Site em manutenção | — | — |

A coluna **Admiralty** é uma avaliação do projeto, não da fonte. A letra mede a confiabilidade da fonte (A a F) e o número, a credibilidade da informação (1 a 6). Discorde abrindo uma issue com justificativa.

## Detalhes por fonte

### Shodan InternetDB

- **O que é:** portas abertas, CVEs, nomes e tags observados pelo Shodan em um IP. Usado na análise de indicadores, uma consulta por vez (não é coletado em massa).
- **Termos:** a página oficial diz que é grátis para uso não comercial e que quem lucra com ela precisa de licença enterprise. Não exige conta nem chave. Não informa limite de requisições; o projeto guarda cada resultado em cache por 1 hora.
- **Condições no código:** link para o Shodan em cada resultado; nenhum dado é guardado nem reexportado; uso não comercial.
- **Admiralty B2:** fonte geralmente confiável; dados atualizados uma vez por semana.
- **Fonte:** https://internetdb.shodan.io/

### VirusTotal (modo pessoal)

- **O que é:** resultado de dezenas de motores antivírus e de reputação para um hash, IP, domínio ou URL. Consulta sob demanda, só no modo pessoal (ADR 0010).
- **Termos (verificados em 21/12/2026):** a [API pública](https://docs.virustotal.com/reference/public-vs-premium-api) é gratuita, limitada a 4 requisições por minuto e 500 por dia, e "must not be used in commercial products or services". Também não pode ser usada em fluxos de empresa que não contribuem arquivos novos, nem com várias contas para somar cota.
- **Condições no código:** só o dono, logado com 2FA, vê o resultado, com a chave dele; o site público nunca consulta; nada é enviado (sem upload de arquivo nem nova varredura de URL); limite local de 4 por minuto e 500 por dia; resposta com `cache-control: no-store`.
- **Interpretação do projeto:** 3 ou mais motores com "malicious" = malicioso; 1 ou 2, ou algum "suspicious" = suspeito.
- **Admiralty A2:** agrega muitos motores conhecidos (A); detecções isoladas podem ser falso positivo (2).
- **Implementação:** [`backend/src/panpanzero/reputacao/virustotal.py`](../../backend/src/panpanzero/reputacao/virustotal.py).

### AbuseIPDB (modo pessoal)

- **O que é:** denúncias de abuso (varredura, força bruta, spam) feitas pela comunidade contra um IP, com uma confiança de 0 a 100. Consulta sob demanda, só no modo pessoal (ADR 0010).
- **Termos (verificados em 21/12/2026):** o [plano gratuito](https://www.abuseipdb.com/legal) é para "non-commercial personal projects", com uma conta por pessoa; os termos proíbem reproduzir ou republicar os dados. A [documentação](https://docs.abuseipdb.com/) dá 1.000 consultas CHECK por dia, zerando à meia-noite UTC.
- **Condições no código:** só o dono vê; janela de 90 dias; limite local de 1.000 por dia; resposta com `cache-control: no-store`.
- **Interpretação do projeto:** confiança a partir de 75% = malicioso; de 25% a 74% = suspeito.
- **Admiralty B2:** base comunitária grande e moderada (B); denúncias podem ser imprecisas (2).
- **Implementação:** [`backend/src/panpanzero/reputacao/abuseipdb.py`](../../backend/src/panpanzero/reputacao/abuseipdb.py).

### CISA KEV (Known Exploited Vulnerabilities)

- **Termos:** o arquivo de licença do catálogo diz que ele é distribuído sob **Creative Commons 0 1.0** e que os dados podem ser usados "in any legal manner". [license.txt](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)
- **Atribuição:** não exigida. Citamos a fonte mesmo assim, por transparência.
- **Condições:** não usar o logo da CISA nem o selo do DHS, e não sugerir endosso da CISA ou do DHS (mesmo arquivo de licença).
- **Coleta:** feed JSON público, sem chave: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, validado contra o [schema oficial](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json). A página não informa frequência de atualização; coletamos a cada 6 horas.
- **Admiralty A1:** fonte governamental com histórico consistente, que se apresenta como fonte "authoritative" de vulnerabilidades exploradas ([catálogo](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).
- **Implementação:** [`backend/src/panpanzero/fontes/cisa_kev.py`](../../backend/src/panpanzero/fontes/cisa_kev.py).

### CISA Vulnrichment (pontos SSVC)

- **O que é:** a CISA publica, para cada CVE analisada, os pontos de decisão SSVC Exploitation, Automatable e Technical Impact, num contêiner ADP "CISA ADP Vulnrichment" do registro CVE 5.
- **Termos:** o repositório [cisagov/vulnrichment](https://github.com/cisagov/vulnrichment) está sob **CC0 1.0** (verificado em 21/12/2026 pela API do GitHub).
- **Coleta:** só as CVEs do KEV, um arquivo por CVE em `raw.githubusercontent.com/cisagov/vulnrichment/develop/<ano>/<número ÷ 1000>xxx/<CVE>.json`. No máximo 400 por execução, a cada 6 horas; cada CVE é reconsultada após 7 dias (1 dia se ainda não tinha análise). A carga inicial do catálogo leva cerca de 5 execuções.
- **Admiralty A2:** a fonte é a própria CISA (A); os pontos são uma avaliação de analista, sujeita a revisão (2).
- **Decisão:** a tabela oficial de decisão vem do [guia SSVC da CISA](https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf) (nov/2022) e está em [`backend/src/panpanzero/ssvc.py`](../../backend/src/panpanzero/ssvc.py). Veja a [ADR 0007](../adr/0007-priorizacao-ssvc.md).
- **Implementação:** [`backend/src/panpanzero/fontes/cisa_vulnrichment.py`](../../backend/src/panpanzero/fontes/cisa_vulnrichment.py).

### NVD (National Vulnerability Database, NIST)

- **Termos:** a API serve para "search, display, analyze, retrieve, view" dados da NVD. [Terms of Use](https://nvd.nist.gov/developers/terms-of-use)
- **Aviso obrigatório:** exibir com destaque: *"This product uses the NVD API but is not endorsed or certified by the NVD."*
- **Condições:** não usar o nome NVD para sugerir endosso; se modificarmos o conteúdo, ele não pode ser atribuído à NVD.
- **Limites:** sem chave, 5 requisições a cada 30 segundos; com chave, 50. A NVD recomenda esperar 6 segundos entre requisições e, depois da carga inicial, buscar alterações no máximo a cada 2 horas. [Start Here](https://nvd.nist.gov/developers/start-here)
- **Chave:** gratuita, ligada a um e-mail e pedida pelo responsável do projeto. Nunca vai para o repositório.

### Lista CVE (Programa CVE / MITRE)

- **Termos:** a MITRE concede licença perpétua, mundial e gratuita para reproduzir, criar obras derivadas e distribuir o CVE, **desde que se reproduza o aviso de copyright da MITRE e a licença** em cada cópia. [Terms of Use](https://www.cve.org/Legal/TermsOfUse)
- **Pendência técnica:** a forma de coleta (repositório oficial da Lista CVE V5) ainda será verificada antes do coletor.

### FIRST EPSS

- **Termos:** "EPSS scores are published freely via CSV download and API with no registration required". A FIRST pede atribuição quando os dados forem usados em produtos. [FAQ](https://www.first.org/epss/faq)
- **Conflito:** o rodapé do site da FIRST diz "All Rights Reserved" e que reproduzir pode exigir permissão. [Copyright](https://www.first.org/copyright)
- **Decisão:** exibir a pontuação EPSS de cada CVE, com atribuição. **Não** reexportar a base EPSS completa pela nossa API ou por STIX até a FIRST confirmar por escrito (contato informado no FAQ: epss-chairs@first.org).
- **Coleta:** CSV diário (publicado por volta de 13h30 UTC), sem chave. A API da FIRST é para consultas pontuais e **não** deve ser usada para manter cópia local. [Get the Data](https://www.first.org/epss/data)

### CERT.br

- **Termos:** o rodapé do site declara a licença **Creative Commons BY-NC-ND 4.0**, e o feed RSS traz a mesma licença. [cert.br](https://www.cert.br/)
- **Decisão:** exibir somente título, data e link para o original, com crédito ao CERT.br e indicação da licença. Sem resumos, traduções ou trechos reescritos (a cláusula ND proíbe obras derivadas) e sem uso comercial (cláusula NC).
- **Coleta:** RSS 2.0 em `https://cert.br/rss/certbr-rss.xml`. O feed traz notícias e publicações do CERT.br, não alertas formais.

### abuse.ch (URLhaus, ThreatFox, MalwareBazaar)

- **Termos:** a API é gratuita "under the fair use principles", mas exige uma **Auth-Key** obtida com conta própria. Os termos proíbem obras derivadas sem consentimento do abuse.ch ou do Spamhaus e proíbem coleta automática em alto volume. O uso comercial pode exigir assinatura paga. [Terms of Use](https://abuse.ch/terms-of-use/)
- **Por que está pendente:** agregar e reexibir os dados pode ser lido como obra derivada. Só coletamos depois de autorização por escrito do abuse.ch.
- **Feodo Tracker:** os termos o colocam sob princípios CC0, mas os conjuntos de dados estão vazios desde a Operação Endgame. [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/)

### Ransomware.live

- **Termos:** uso não comercial liberado, inclusive em projetos open source, com atribuição *"Source: Ransomware.live"* e link em toda tela que mostre os dados. Proíbe publicar os dados brutos, redistribuí-los como API e copiar o visual do site. Pede no máximo uma consulta a cada 30 minutos e uma chave por organização. [Termos](https://www.ransomware.live/t&c)
- **Plano:** mostrar **apenas estatísticas agregadas** (por grupo, setor e país), nunca nomes de vítimas, que são alegações de criminosos e não incidentes confirmados ([Disclaimer](https://www.ransomware.live/disclaimer)).
- **Por que está pendente:** falta a chave gratuita da API PRO e a confirmação por escrito do mantenedor de que estatísticas agregadas não contam como "dados brutos".

### CTIR Gov

- As páginas do CTIR Gov estavam em manutenção na data da verificação. Nenhuma licença ou feed foi confirmado.
