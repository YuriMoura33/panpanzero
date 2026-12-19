# Como contribuir com o Pan-Pan Zero

Obrigado por querer ajudar! Este guia explica como propor mudanças de um jeito que facilite a revisão.

## Antes de começar

1. Leia o [Código de Conduta](CODE_OF_CONDUCT.md).
2. Para mudanças grandes (nova fonte, novo painel, mudança de arquitetura ou de metodologia), **abra uma issue antes** e descreva a proposta. Isso evita trabalho perdido.
3. Vulnerabilidades **não** vão em issue pública: siga o [SECURITY.md](SECURITY.md).

## Fluxo de trabalho

1. Faça um fork e crie uma branch a partir de `main`: `feat/nome-curto`, `fix/nome-curto` ou `docs/nome-curto`.
2. Faça commits pequenos, no padrão **Conventional Commits**:
   - `feat: adiciona coletor do CISA KEV`
   - `fix(api): corrige paginação de CVEs`
   - `docs: explica cálculo do SSVC`
   - Outros tipos: `refactor`, `test`, `chore`, `ci`, `perf`, `build`.
3. **Assine cada commit (DCO)** com `git commit -s`. Isso adiciona `Signed-off-by: Seu Nome <email>` e declara que você pode contribuir o código sob a licença do projeto (texto completo em [DCO](DCO)).
4. Rode os testes e o lint localmente (veja abaixo).
5. Abra o Pull Request preenchendo o modelo. A CI precisa passar.
6. **Todo PR é revisado pelo mantenedor** (veja [GOVERNANCE.md](GOVERNANCE.md)). Responda aos comentários com novos commits; não reescreva o histórico depois que a revisão começar.

## Verificações locais

```bash
# backend
cd backend
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest

# frontend
cd frontend
npm ci
npm run check
npm run lint
npm run build
```

## Propondo uma nova fonte de dados

Use o modelo de issue **"Nova fonte de dados"**. Uma fonte só entra se tiver:

- **Licença ou termos de uso verificados** que permitam o uso e a redistribuição que faremos, com link.
- **Classificação Admiralty** proposta para a confiabilidade da fonte (A–F), com justificativa.
- Frequência de atualização e limites de requisição (rate limit).
- Se exige chave de API, como ela será configurada (nunca no repositório).

Antes de abrir o PR, registre a verificação no [catálogo de fontes](docs/fontes/README.md) e declare o manifesto do coletor (veja a [ADR 0004](docs/adr/0004-politica-de-fontes.md)).

## Mudanças na metodologia de priorização

Pesos, regras e árvores de decisão (como o SSVC) são código e passam por PR como qualquer outra mudança. Explique no PR **por que** a mudança melhora a decisão e, se possível, mostre exemplos de antes e depois.

## O que não aceitamos

- Código copiado de projetos com licença incompatível com a AGPL-3.0.
- Segredos, chaves ou dados pessoais em qualquer arquivo.
- Funcionalidades de varredura ativa de sistemas de terceiros sem autorização.
- Conteúdo, marca ou layout copiados de outros produtos.
