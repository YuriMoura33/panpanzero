# Pan-Pan Zero — frontend

Interface web em SvelteKit, com as visões executiva (`/exec`) e técnica (`/tech`).

## Requisitos

- Node.js 22 ou superior

## Rodando

```bash
npm ci
npm run dev
```

Por padrão, o servidor do frontend procura a API em `http://localhost:8000`. Para mudar, defina `PANPAN_API_URL`. O navegador nunca acessa a API diretamente: as chamadas passam pelo servidor do frontend (`src/lib/server/`).

## Qualidade

```bash
npm run check   # tipos
npm run lint    # Prettier + ESLint
npm test        # Vitest
npm run build   # build de produção (adapter-node)
```

## Identidade visual

Sóbria e escura. O **âmbar** é a cor do sinal de urgência (Pan-Pan), o verde-azulado indica rotina e o **vermelho** fica reservado para o que já é Mayday. Os tokens de cor estão em `src/app.css`.
