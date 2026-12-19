# ADR 0005: Análise de e-mails suspeitos, em memória e explicável

- **Status:** aceito
- **Data:** 2026-12-19
- **Responsáveis:** @YuriMoura33

## Contexto

Phishing continua sendo a principal porta de entrada de incidentes. Quem recebe um e-mail estranho precisa de uma resposta rápida: "isso parece malicioso, e por quê?". O requisito é simples: a pessoa carrega o e-mail na página e o sistema analisa.

Um e-mail carrega dados pessoais (nomes, endereços, conteúdo), então a LGPD se aplica. E o arquivo é conteúdo não confiável: pode ter HTML malicioso, anexos perigosos e links de phishing.

## Decisão

1. **Entrada:** um arquivo `.eml` (formato padrão RFC 5322), de até 10 MB. Arquivos `.msg` do Outlook não são aceitos; a página explica como salvar como `.eml`.
2. **Privacidade:** a mensagem é analisada **em memória e descartada**. Nada do conteúdo vai para o banco nem para os logs.
3. **Segurança:**
   - o HTML do e-mail nunca é renderizado nem devolvido;
   - anexos não são abertos nem descompactados: só nome, tipo, tamanho e SHA-256;
   - links são devolvidos "desarmados" (`hxxps://exemplo[.]com`), para ninguém clicar sem querer.
4. **Análise explicável:** o veredito vem de sinais com severidade e explicação em linguagem simples:
   - resultados de SPF, DKIM e DMARC gravados pelo servidor que recebeu a mensagem;
   - divergências entre remetente, `Reply-To` e `Return-Path`;
   - nome de exibição que imita outro endereço;
   - links cujo texto mostra um domínio e cujo destino é outro;
   - links para IP ou domínios em punycode;
   - formulários dentro do e-mail;
   - anexos de tipos perigosos.
5. **Sem serviços externos nesta versão.** A análise funciona sem chave de API. A consulta de links, domínios e hashes em bases de reputação entra depois, como plugins de fontes, com chaves criadas pelo responsável de cada instalação.
6. **Honestidade sobre os limites:** o resultado lista o que não foi possível verificar (por exemplo, quando o arquivo veio sem os cabeçalhos de autenticação). "Sem sinais fortes" nunca é apresentado como "seguro".

## Alternativas consideradas

| Alternativa | Prós | Contras |
|---|---|---|
| Guardar os e-mails analisados | Histórico e estatísticas | Dados pessoais armazenados (LGPD) e alvo atraente |
| Enviar anexos a sandboxes públicas | Análise dinâmica | Expõe documentos internos a terceiros sem controle |
| **Análise estática em memória** | Rápida, privada, sem custo e sem chave | Não detecta tudo; depende de enriquecimento futuro |

## Consequências

- A primeira versão funciona em qualquer instalação, sem configuração.
- As heurísticas ficam no código e mudam por PR, como qualquer regra de priorização.
- O domínio "base" é comparado por uma regra aproximada (sem a Public Suffix List); casos raros podem gerar divergências falsas, por isso esse sinal é de severidade média, não alta.
