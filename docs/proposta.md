# Pan-Pan Zero — Plataforma aberta de Threat Intelligence para apoio à decisão

> **Pan-Pan Zero** — o aviso de urgência antes do Mayday. Documento vivo — versão 0.2, 19/12/2026.

---

## 0. Decisões registradas (19/12/2026)

| Tema | Decisão |
|---|---|
| Melhorias | M1–M12 aprovadas, **exceto M10**, substituída (ver abaixo) |
| Licença | **AGPL-3.0** |
| Login | **E-mail + OAuth (Google e GitHub) já no MVP** (substitui M10). Coleta mínima de dados, política LGPD desde o início |
| E-mail transacional | **Amazon SES** por SMTP (troca de provedor só por configuração); alternativa gratuita: OCI Email Delivery |
| Responsável / DPO | **Yuri Moura** — `yuri.moura@outlook.com.br` |
| Stack | **Python (FastAPI + coletores) + SvelteKit** |
| Git | **GitHub**, `main` protegida, revisão obrigatória do mantenedor (CODEOWNERS) |
| Infra | Nada criado ainda: entrego IaC + passo a passo; conta OCI e domínio ficam com o mantenedor |
| Nome | **Pan-Pan Zero** (19/12/2026). Na aviação e na navegação, *Pan-Pan* é o sinal de urgência, um degrau abaixo do *Mayday*: há ameaça séria, mas ainda há tempo de agir. Lema: "aja antes do Mayday". Endereços sem hífen ou com hífen: `panpan-zero` / `pan-pan-zero` (livres no GitHub em 19/12/2026). INPI: nenhum registro ativo nas classes 9, 42 e 45 (seção 8) |

### M10 revisada — "Contas com coleta mínima"
- Dados guardados: e-mail, nome de exibição, hash de senha (Argon2id), preferências (setor, stack, watchlist). Nada além disso.
- 2FA TOTP desde o MVP; sessões com cookie `HttpOnly`/`Secure`/`SameSite`; limite de tentativas de login.
- **As visões públicas continuam acessíveis sem login**; a conta serve para personalizar e alertar.
- Exportação e exclusão da conta pelo próprio usuário (direitos LGPD).

---

## 1. O que estudei no minutodash

**Fonte:** páginas públicas `minutodash.com`, `/sobre`, `/relatorios`, `/privacidade` e a tela de login de `dash.minutocyber.com`.
**Limite:** o painel interno exige conta. **Não criei conta**, então não vi as telas por dentro. Tudo abaixo vem do que o próprio projeto declara publicamente.

### O que ele declara oferecer
| Grupo | Conteúdo |
|---|---|
| Postura Executiva | Risk Score global + "Risco BR", prontidão (SLA/MTTR), "Relógio do Defensor", watchlist pessoal |
| Exposição & Vulnerabilidades | CVEs críticas (NVD, KEV, EPSS, CVE List V5), índice por fabricante, auditoria de lockfile, senha vazada, reputação de IP, monitoramento de domínio e certificados |
| Auditoria de Segurança | Varredura não intrusiva (cabeçalhos, TLS, CORS, arquivos expostos, Shodan), nota A–F, laudo PDF; "Saúde das Detecções" (ATT&CK/Sigma) |
| Ameaças Ativas | Ransomware global/BR, DShield, famílias de malware, URLs maliciosas, C2 |
| Inteligência de Ameaças | Advisories, APT, geopolítica, OTX, campanhas inferidas, ATT&CK, Diamond Model, grafo de correlação, Telegram, Dark Web (via RansomLook) |
| Consultoria Virtual | Autoavaliações CIS IG1, NIST CSF 2.0, CISA ZTMM |
| Foco no Brasil | CERT.br, CISC/CTIR Gov, phishing .br, Cloudflare Radar BR, IODA |
| Operação | Status de serviços críticos (Gov.br, Serpro, Dataprev, PRODEs), saúde das fontes |
| Notícias | 95 feeds RSS/Atom |
| Extras | Assistente de IA (minutochat), servidor MCP, API paga, Modo TV, relatórios semanais públicos com recorte por setor, PWA/Android, PT/EN/ES |

**Fontes citadas:** NVD, CISA KEV, EPSS, CERT.br, CISC, CTIR Gov, CERT-EU, MITRE ATT&CK, AlienVault OTX, MalwareBazaar, ThreatFox, URLhaus, Feodo Tracker, DShield, Ransomware.live, HIBP, Cloudflare Radar, IODA, Shodan, AbuseIPDB, CVE.org, crt.sh, Cert Spotter, cve.now.

### Leitura de especialista
**Pontos fortes:** amplitude de fontes, foco Brasil, PT/EN/ES, citação de fonte por card, relatório semanal público por setor, gratuito.

**Lacunas que vejo (do ponto de vista de CTI e de decisão):**
1. **Não é open source.** Os "critérios de cálculo são abertos" segundo o site, mas não encontrei repositório público. A comunidade não pode auditar, reproduzir ou contribuir com código.
2. **Score agregado sem confiança explícita.** Um número 0–100 sem incerteza, sem frescor dos dados e sem decomposição clara induz a falsa precisão.
3. **Amplitude > foco.** 50+ painéis é muito para um executivo. Falta uma camada "o que mudou → por que importa → o que fazer".
4. **Sem tradecraft de CTI visível:** não vi classificação de confiabilidade da fonte (Admiralty), TLP, linguagem estimativa, nem requisitos de inteligência (PIRs).
5. **Interoperabilidade:** API e MCP existem, mas não vi exportação em padrões da área (STIX 2.1 / TAXII / MISP).
6. **Escopo de dados pessoais grande** (contas, watchlist, push, IA com histórico) → superfície LGPD e de ataque grande para um projeto comunitário.

---

## 2. Melhorias propostas (para sua aprovação)

| # | Melhoria | Por que importa para a decisão |
|---|---|---|
| **M1** | **100% open source**, metodologia de score como código (`scoring/*.yaml`) versionada e revisada por PR | Auditável, reproduzível, contribuível |
| **M2** | **Score explicável**: cada índice mostra decomposição por fator, **confiança** (alta/média/baixa) e **frescor** de cada fonte | Evita falsa precisão; o decisor sabe o quanto confiar |
| **M3** | **Decision Cards (BLUF)**: "O que mudou / Por que importa / O que fazer / Até quando" | Converte dado em decisão |
| **M4** | **Priorização de vulnerabilidade com SSVC (CISA)** combinando KEV + EPSS + CVSS + exploração pública → resultado *Track / Track\* / Attend / Act* | Método público e reconhecido em vez de score proprietário |
| **M5** | **Tradecraft CTI nativo**: Admiralty Code por fonte (A–F / 1–6), marcação **TLP 2.0**, termos estimativos padronizados | Rigor analítico, linguagem comum com CSIRTs |
| **M6** | **Perfis de interesse (PIRs) sem login**: o usuário escolhe setor e stack (fabricantes/produtos) e o perfil fica na URL ou no navegador | Filtra ruído sem coletar dado pessoal |
| **M7** | **Interoperabilidade**: export STIX 2.1, feed TAXII 2.1 somente leitura, CSV, JSON; compatível com MISP/OpenCTI | O dado sai do painel e entra no SOC |
| **M8** | **Painel de proveniência**: status, última coleta, licença e confiabilidade de cada fonte, público | Transparência e diagnóstico |
| **M9** | **Fontes como plugins**: cada coletor segue um contrato (interface + manifesto com licença, frequência, Admiralty) | A comunidade adiciona fontes sem tocar no núcleo |
| **M10** | **Privacy by design**: MVP **sem contas**; nada de dado pessoal armazenado | Reduz LGPD e superfície de ataque quase a zero |
| **M11** | **Relatórios congelados e versionados** (semanal/mensal) gerados como arquivos estáticos e assinados (hash) | Histórico confiável e comparável |
| **M12** | **Modo TV e briefing PDF** a partir das mesmas visões | Reuso para SOC e para comitê |

**Fora do MVP (fases futuras, se você quiser):** assistente de IA, contas/watchlist com alertas, varredura ativa de domínios (exige cuidado jurídico: só com prova de posse do domínio), app Android.

---

## 3. Duas visões, mesmos dados

### Visão Executiva (gestores, comitês, diretoria)
- **Índice de Ameaça** (global e Brasil) com faixa de confiança e tendência de 4 semanas
- **Top 3 Decision Cards** da semana
- **Exposição do meu setor**: ransomware no setor/BR, vulnerabilidades exploradas nos fabricantes do perfil
- **Linguagem de negócio**: sem CVE-ID na primeira dobra; impacto, prazo e dono sugerido
- **Comparativo semanal** e exportação em PDF de 1 página

### Visão Técnica (SOC, CTI, Vuln Mgmt, DFIR)
- **Fila SSVC** de CVEs com KEV/EPSS/CVSS, fabricante, produto, link do advisory e evidência de exploração
- **IoCs recentes** (ThreatFox, URLhaus, MalwareBazaar, Feodo) com export STIX/CSV
- **Ransomware**: vítimas por setor/país, grupos ativos, TTPs (ATT&CK)
- **ATT&CK**: técnicas em alta e links para regras Sigma públicas
- **Brasil**: alertas CERT.br / CTIR Gov, phishing .br, apagões (IODA)
- **Proveniência**: status de cada fonte

Alternância em um clique, com URL própria para cada visão (`/exec`, `/tech`), para poder mandar o link certo para a pessoa certa.

---

## 4. Arquitetura portável (proposta)

```
 ┌──────────────┐   ┌────────────────┐   ┌─────────────┐   ┌──────────────┐
 │  Coletores   │──▶│ Normalização + │──▶│ PostgreSQL  │──▶│  API (REST + │──▶ Frontend
 │  (plugins)   │   │ enriquecimento │   │             │   │  STIX/TAXII) │    (visões exec/tech)
 └──────────────┘   └────────────────┘   └─────────────┘   └──────────────┘
        ▲ agendador                                   Caddy (TLS automático) na frente
```

- **Tudo em contêineres** (Docker Compose); nenhuma dependência de serviço proprietário de nuvem.
- **Imagens multi-arquitetura (amd64 + arm64)** — necessário porque a VM gratuita mais forte da Oracle é ARM (Ampere A1).
- **Infraestrutura como código** com OpenTofu/Terraform para OCI; trocar de nuvem = trocar o módulo de infra, o Compose continua igual.
- **Backup** do banco para armazenamento de objetos compatível com S3 (a OCI oferece).
- **CI/CD no GitHub Actions**: lint, testes, varredura de segurança (dependências, segredos, imagem), build multi-arch, deploy após merge na `main`.

**Stack sugerida (a confirmar):** Python (coletores + FastAPI), PostgreSQL, frontend em SvelteKit ou Next.js. Python porque a maior parte do ecossistema CTI (pymisp, stix2, taxii2-client) é Python e facilita a contribuição da comunidade.

### Sobre a Oracle Cloud Free Tier — pontos a validar antes de provisionar
Conferido na documentação oficial da Oracle (Always Free Resources) em 19/12/2026. **Corrige a versão 0.1 deste documento, que citava 4 OCPU / 24 GB.**
- **Ampere A1 (ARM):** 1.500 OCPU-hora e 9.000 GB-hora por mês, o equivalente a **2 OCPU e 12 GB de RAM** no total (uma VM de 2 OCPU ou duas de 1 OCPU). Precisa ser criada na região inicial (home region) da conta.
- **AMD E2.1.Micro:** até 2 VMs de 1 GB de RAM cada.
- **Armazenamento em bloco:** 200 GB no total (boot + volumes).
- **Email Delivery:** 3.000 e-mails grátis por mês.
- **Falta de capacidade:** o erro "out of host capacity" indica falta temporária de máquinas Always Free na região inicial.
- **Recuperação de instâncias ociosas:** a Oracle pode recuperar uma instância Always Free se, em 7 dias, o percentil 95 de CPU, o uso de rede e (no A1) o uso de memória ficarem abaixo de 20%. Os coletores agendados e o banco devem manter a VM fora desse perfil, mas isso precisa ser monitorado.
- **Impacto no projeto:** 2 OCPU e 12 GB comportam o MVP (API, coletores, PostgreSQL e Caddy), mas exigem limites de memória por contêiner e coletores leves.
- A criação da conta, o cartão de verificação e as chaves de acesso ficam com você. Eu escrevo o código de infraestrutura e o passo a passo.

---

## 5. Governança open source e revisão

- **Branch `main` protegida**: merge só por Pull Request, com **sua aprovação obrigatória** (CODEOWNERS = você; depois é só adicionar outros revisores).
- CI obrigatório verde antes do merge; commits assinados opcionais.
- **Conventional Commits + versionamento semântico** com changelog automático (release-please).
- **ADRs** (`docs/adr/`) para decisões de arquitetura, para que a comunidade entenda o porquê.
- Arquivos padrão: `README`, `CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY.md` (divulgação responsável), `GOVERNANCE.md`, templates de issue/PR, modelo de **proposta de nova fonte** (com licença e Admiralty).
- **DCO** (Developer Certificate of Origin) nos commits: mais simples que CLA para comunidade.

---

## 6. Roadmap em fases

| Fase | Entrega |
|---|---|
| **0 — Fundação** | Repositório, governança, CI, ADRs, esqueleto Compose rodando localmente |
| **1 — MVP** | ~10 fontes abertas (NVD, KEV, EPSS, CVE List V5, ThreatFox, URLhaus, MalwareBazaar, Feodo, Ransomware.live, CERT.br/CTIR Gov RSS; situação de cada uma em [docs/fontes](fontes/README.md)), visões Exec/Tech, SSVC, proveniência, export CSV/JSON |
| **2 — Produção** | Deploy na OCI com IaC, TLS, backup, monitoramento, relatório semanal congelado |
| **3 — Interop** | STIX 2.1/TAXII, ATT&CK, Sigma, PDF executivo, Modo TV, i18n PT/EN/ES |
| **4 — Comunidade** | Plugins de fonte da comunidade, perfis de setor, fontes com chave (OTX, AbuseIPDB…) |
| **5 — Opcional** | Contas, alertas, assistente de IA |

---

## 7. Riscos e premissas

- **Licença das fontes:** cada fonte tem termos próprios (algumas exigem atribuição, outras proíbem redistribuição ou uso comercial, outras exigem chave). **Nenhuma fonte entra sem a licença verificada e registrada no manifesto do plugin.** Não vou assumir licença de memória.
- **Não copiar o minutodash:** reaproveitamos o *tipo* de conteúdo (que é público e comum na área), não código, textos, marca nem layout.
- **Varredura ativa** de terceiros fica fora até haver política e prova de posse do domínio.
- **Segurança do próprio projeto:** a plataforma será alvo; ela precisa de hardening, segredos fora do repositório e uma política de dependências.

---

## 8. Sugestões de nome

| Nome | Ideia |
|---|---|
| **Atalaia** | Torre de vigia de onde se avista o inimigo antes que chegue. Português, curto, sem jargão. *Minha recomendação.* |
| **Farol** | Não combate o perigo: mostra onde ele está para quem decide o rumo. Combina com o foco em decisão |
| **Vigília** | Atenção contínua, 24/7; boa para a ideia de "projeto vivo" |
| **Bússola CTI** | Orientação para decidir; mais explicativo, menos marcante |

**Primeira escolha (descartada): HARPYA Zero.** A expansão original (*Heuristic Automated Reconnaissance & Predictive Yield Analysis*) foi trocada porque "Reconnaissance" remete à fase de ataque (MITRE ATT&CK TA0043) e "Yield" tem sentido financeiro. O nome foi abandonado pelos conflitos no INPI abaixo. **Nome final: Pan-Pan Zero.**

**Verificação do nome (19/12/2026):**
- GitHub: `harpya` e `harpia` já ocupados (o `harpya` é uma organização inativa desde 2022). **Livres:** `harpya-zero`, `harpyazero`, `harpya-cti`, `harpya-intel`.
- Nomes próximos na área: *HarpyAndroid* (ferramenta de spoofing de rede para Android) e *Harpy Cyber* (empresa de serviços de cibersegurança, fora do Brasil).
- INPI (pePI, pesquisa por radical, 19/12/2026): harpia = 251 processos, harpya = 19, harpy = 70, harppia = 3. Conflitos relevantes nas classes de software, TI e segurança:

| Processo | Marca | Situação | Titular | Classe |
|---|---|---|---|---|
| 924731168 | SAFE harpia | **Registro em vigor** | CYBERSECURITY LTDA | NCL 45 |
| 945464878 | VISION HARPIA | Prazo de oposição | CYBERSECURITY LTDA | NCL 35 |
| 911822356 | HARPYA | **Registro em vigor** | Fundação Oswaldo Cruz (FIOCRUZ) | NCL 9 |
| 826260179 | HARPIA | **Registro em vigor** | Harpia Integração e Tecnologia | NCL 42 |
| 923951881 | HARPIA CONSULTORIA | **Registro em vigor** | S.R. Souza Informática | NCL 42 |
| 928935809 | HARPIA | **Registro em vigor** | Harpia Holding Brasil | NCL 42 |
| 917801709 | HHS – HARPIA HEALTH SOLUTIONS | **Registro em vigor** | Harpia Health Solutions | NCL 42 |
| 927884569 | Harpia Networks | **Registro em vigor** | pessoa física | NCL 9 |
| 944995683 | HARPIA GUARDIAN | Aguardando exame | COPEL Distribuição | NCL 42 |
| 941947599 | HARPIA INTELLIGENCE | Aguardando exame | pessoa física | NCL 35 |
| 945226187 | HARPIA | Aguardando exame | pessoa física | NCL 42 |
| 925351164 | HARPYA | **Indeferido** | YourCode Tecnologia | NCL 42 |

  **Novos candidatos (INPI por radical + GitHub, 19/12/2026):**

| Candidato | INPI (classes 9/35/38/41/42/45) | GitHub | Avaliação |
|---|---|---|---|
| **Uiraçu** (outro nome da harpia) | Só 4 processos no total, nenhum vivo em classe de TI/segurança (Instituto Uiraçu arquivado; "Uiraçu da Amazônia" na classe 40) | `uiracu` ocupado (organização vazia); `uiracu-cti` livre | **Mais limpo** |
| Urutau (ave camuflada, "vigia invisível") | Registro "Urutau" em vigor na classe 38 (Urutau Sistemas); "URUTAU" e "URUTAUPEC" na classe 42 aguardando exame | `urutau` ocupado | Risco médio/alto |
| Suindara (coruja, enxerga no escuro) | "Suindara Radar e Rede" em vigor (classe 35); "SUINDARA" na classe 42 aguardando exame | Projeto `govbr/suindara.govbr` existe | Risco médio/alto |
| Caburé (coruja pequena) | Vários registros em vigor na classe 35 | `cabure` ocupado | Risco médio |
| Acauã (falcão que caça serpentes) | 169 processos; "ACAUÃ" em vigor na classe 42 (construtora) | `acaua` ocupado | Risco alto |

  **Segunda rodada (folclore e vigilância, 19/12/2026):**

| Candidato | Significado | INPI: ativos nas classes 9/42/45 | GitHub | Risco |
|---|---|---|---|---|
| **Araponga** | Gíria brasileira para agente de inteligência | Nenhum relacionado (1 registro de entidade assistencial na 45). 27 ativos nas classes 35/41 | `araponga` ocupado; `araponga-cti` livre | **Baixo** (conotação de espionagem e grampo) |
| Panapaná | Revoada de borboletas (coletivo, comunidade) | "Casa Panapaná" registrada na 42 | `panapana-cti` livre | Baixo a médio |
| Boitatá | Serpente de fogo que protege a mata | "Boitatá" registrado na 42; outro pedido em análise na 9 | `boitata-cti` livre | Médio |
| Curupira | Guardião da floresta | "Curupira NFT" registrado na 42; "Curupira" em análise na 42 | `curupira-cti` livre | Médio |
| Atalaia | Torre de vigia | Saturado na 45 (monitoramento, rastreadores); "ATALAIA" em análise na 9 | `atalaia` ocupado | Alto |
| Mirante | Ponto de observação | "MIRANTE" e "MIRANTE TECNOLOGIA" registrados na 42 | — | Alto |
| Anhangá | Espírito protetor dos animais | (não pesquisado) | Já existe `sudo-flgr/anhanga`, uma **plataforma de CTI** | Descartado |

  **Terceira rodada (sugestões do mantenedor, 19/12/2026):**

| Candidato | INPI: ativos nas classes 9/42/45 | GitHub | Risco |
|---|---|---|---|
| Mayday | "MAYDAY" registrado pela **Amazon Technologies** (classe 42); "MayDay" registrado na 45 | `mayday` ocupado; `mayday-zero` livre | Alto |
| Aegis | 23 ativos (Hologic, Life Technologies, Microban, SEGA, "Aegis Labs" da AEGIS SOFTWARE LTDA, entre outros) | Já existe `aegis-threat-intelligence`, uma **plataforma CTI open source em português**, além de outras CTI chamadas Aegis | Alto, descartado |
| Égide (Aegis em português) | "ÉGIDE" registrado na classe 45 pela **Égide Segurança Digital**; outros na 42 e 45 | `egide-zero` livre | Alto |
| **Pan-Pan** (sinal de urgência da aviação, um degrau abaixo do Mayday) | **Nenhum** ativo nas classes 9, 42 e 45 (45 processos no total, de outros ramos) | `panpan` ocupado; `panpan-zero` e `pan-pan-zero` livres | **Baixo** |

  **Leitura dos conflitos do radical "harp":** o radical está saturado nas classes 9, 42 e 45, inclusive por uma empresa de cibersegurança. Um pedido de "HARPYA" para software (classe 42) já foi **indeferido** em 2022. Registrar "HARPYA Zero" tem chance baixa e há risco de oposição. A análise final cabe a um especialista em propriedade industrial.

## 9. Perguntas em aberto (necessárias para o login no MVP)

**Respondidas em 19/12/2026:**

1. **Provedores OAuth:** **Google e GitHub**.
2. **Envio de e-mail:** **Amazon SES** (escolha do mantenedor, aceitando custo pequeno), com a alternativa gratuita documentada abaixo.
3. **Responsável e encarregado (DPO):** **Yuri Moura**, `yuri.moura@outlook.com.br`.

### Amazon SES — o que a documentação oficial diz (lida em 19/12/2026)

**Preço** (página oficial de preços do SES):
- Contas novas no SES começam no plano **Essentials**: **US$ 0,16 por 1.000 e-mails**, sem taxa fixa mensal. A página diz que contas e regiões sem uso medido desde 1/6/2025 entram no Essentials a partir de 21/7/2026.
- Existe também a tabela "à la carte", a US$ 0,10 por 1.000 e-mails, sem mínimo. Vou confirmar no console qual das duas se aplica à conta criada.
- Anexos: US$ 0,12 por GB (não usaremos anexos).
- Planos Pro (US$ 105/mês) e Enterprise (US$ 500/mês), IP dedicado e Virtual Deliverability Manager são **opcionais e não serão usados**.
- Contas AWS novas recebem até **US$ 200 em créditos do Free Tier**, válidos para o SES. O plano gratuito dura 6 meses e os créditos expiram em 12 meses.
- **Estimativa para o projeto:** 3.000 e-mails/mês ≈ US$ 0,48; 10.000 ≈ US$ 1,60 (no plano Essentials, sem impostos).

**Requisitos (documentação do SES):**
- **Sandbox:** toda conta começa nele, por região. Só envia para endereços verificados, com no máximo 200 mensagens em 24 h e 1 por segundo.
- **Saída do sandbox:** pedido pelo console informando o tipo de e-mail (transacional), a URL do site, contatos e o compromisso de tratar bounces e reclamações. A AWS responde em até 96 horas.
- **Domínio próprio obrigatório na prática:** para enviar a qualquer pessoa, o remetente precisa ser um domínio verificado por DNS (DKIM, 3 registros CNAME). **Não dá para enviar como `@outlook.com.br`**, porque esse domínio não é nosso. O remetente será algo como `no-reply@<domínio-do-projeto>`. O e-mail do DPO continua sendo o contato público.
- A verificação vale por região: usar a mesma região em que o projeto rodar.
- O projeto precisará tratar bounces e reclamações (via SNS) para manter a reputação da conta.

### Decisão de arquitetura para e-mail
- O backend envia por **SMTP padrão**, configurado por variáveis de ambiente. Trocar de provedor é só trocar a configuração.
- **Primário:** Amazon SES. **Alternativa sem custo:** OCI Email Delivery (3.000 e-mails/mês no Always Free), que também oferece SMTP.

### Pré-requisito novo: domínio do projeto
Sem domínio não há e-mail transacional nem TLS público. A compra do domínio fica com o mantenedor, e o nome precisa ser decidido antes da Fase 2.

**Disponibilidade (consulta RDAP às bases oficiais, 19/12/2026):** todos estes estavam **sem registro**: `panpanzero.com.br`, `panpanzero.seg.br`, `panpanzero.dev.br`, `panpanzero.tec.br`, `panpanzero.app.br`, `panpanzero.net.br`, `panpanzero.org.br`, `panpanzero.com`, `panpan-zero.com`, `panpanzero.org`, `panpanzero.dev`, `panpanzero.app`, `panpanzero.net`, `panpanzero.tech`. O `.io` não pôde ser verificado (a base dele não responde a RDAP). Isso não reserva nada: o domínio só é seu depois do registro.

**Registro.br (páginas oficiais "Pagamento de domínio" e "Categorias .br"):**
- R$ 40,00 por 1 ano; R$ 184,00 por 5 anos; R$ 364,00 por 10 anos. Pagamento por Pix, cartão Visa/Mastercard ou boleto.
- Categorias que aceitam **CPF**: `com.br`, `net.br`, `seg.br` (Segurança), `dev.br`, `tec.br`, `app.br`, `api.br`, `ia.br`, entre outras.

**Domínios internacionais (.com, .org, .dev):** não encontrei tabela oficial de preços legível. A AWS só aponta para uma lista de 2014, e a Cloudflare mostra o preço apenas no checkout, dizendo que cobra o valor do registro sem margem. O preço precisa ser conferido no checkout antes de comprar.

**DNS e SES:** a configuração automática de DNS do SES funciona com Route 53, GoDaddy e Cloudflare. Em outro DNS (como o do Registro.br), basta criar à mão os 3 registros CNAME do DKIM. Route 53 custa US$ 0,50 por zona por mês.

### Aviso sobre o e-mail do DPO
O e-mail do responsável aparecerá em arquivos públicos (`SECURITY.md`, política de privacidade, CODEOWNERS/README). Robôs coletam e-mails de repositórios públicos, o que pode trazer spam. Quando houver domínio, dá para trocar por um alias como `dpo@<domínio>` encaminhando para a caixa pessoal.
