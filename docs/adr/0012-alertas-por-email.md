# ADR 0012: Alertas Mayday/Pan-Pan por e-mail

- **Status:** aceito
- **Data:** 2026-12-21
- **Responsáveis:** @YuriMoura33
- **Relacionadas:** [ADR 0007](0007-priorizacao-ssvc.md), [ADR 0008](0008-contas-por-convite.md), [ADR 0011](0011-email-por-smtp.md)

## Contexto

Os cartões de decisão da visão executiva só ajudam quem abre o site. O dono decidiu que as falhas mais urgentes também cheguem por e-mail, logo após cada coleta, e só para quem tem conta.

## Decisão

1. **Quem recebe:** só contas (o cadastro é por convite) que se inscrevem em Minha conta. Sem inscrição, nenhum alerta. Não há formulário público de inscrição.
2. **O que é alerta**, sobre falhas que entraram no catálogo CISA KEV nos últimos 7 dias:
   - **Mayday:** já usada por ransomware, segundo a CISA.
   - **Pan-Pan:** decisão SSVC Act na árvore da CISA, com o impacto na missão salvo no perfil da conta (ADR 0007).
   A pessoa escolhe "só Mayday" ou "Mayday e Pan-Pan".
3. **Quando:** logo após cada coleta (a cada 6 horas). Um e-mail por conta, juntando as falhas novas; no máximo 25 listadas, o resto fica na visão técnica.
4. **Sem repetição:** cada CVE é avisada uma vez por conta. O registro de "já avisado" é apagado depois de 30 dias. Se o envio falhar, nada é registrado e a próxima coleta tenta de novo.
5. **Descadastro em um clique (RFC 8058):** cabeçalhos `List-Unsubscribe` (HTTPS) e `List-Unsubscribe-Post: List-Unsubscribe=One-Click`. O provedor de e-mail faz um POST, sem login e sem redirecionamento, e a inscrição é cancelada.
6. **Link manual no texto:** leva a uma página que pede confirmação. Abrir o link não descadastra, porque antivírus e leitores de e-mail abrem links sozinhos.
7. **Token do link:** id da conta mais um HMAC-SHA256 com a chave do servidor (`PANPAN_CHAVE_SECRETA`) sobre a data da inscrição. Ele não expira, mas deixa de valer quando a pessoa sai ou se inscreve de novo. Um token inválido recebe a mesma resposta de um válido, para não revelar quem está inscrito.
8. **LGPD:** a inscrição entra na exportação de dados e é apagada com a conta. O e-mail é texto simples, sem rastreamento.

## Consequências

- **Proxy obrigatório na publicação:** o endereço de `List-Unsubscribe` é `{site}/v1/alertas/descadastro/{token}`. O Caddy precisa encaminhar `/v1/*` para a API. O SvelteKit não serve esse caminho e recusaria o POST do provedor (proteção contra CSRF).
- **DKIM:** a RFC 8058 exige que a assinatura DKIM cubra os dois cabeçalhos de descadastro. Não verifiquei na documentação da AWS quais cabeçalhos o Easy DKIM do SES assina. No primeiro alerta real, conferir na mensagem recebida se `List-Unsubscribe` aparece no `h=` do `DKIM-Signature`.
- Sem SMTP configurado, a inscrição fica salva e nada é enviado.
- Os alertas seguem o perfil de missão salvo; quem muda o perfil passa a receber pelo novo perfil a partir da próxima coleta.
