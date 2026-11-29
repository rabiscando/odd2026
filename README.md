# Old Dragon Day 2026 (`odd2026`)

Aplicação web mobile-first com servidor Node.js HTTP + SSE (`server.mjs`) para sessões de mesa de **Old Dragon 2ª Edição** com suporte a múltiplas mesas isoladas (`?mesa=CODIGO`).

Este repositório contém **apenas os arquivos necessários para a execução da aplicação** (arquivos de referência, PDFs, fontes Markdown brutas, scripts internos de geração e dados de runtime ficam fora do versionamento via `.gitignore`).

## Recursos principais

- **Multi-mesas isoladas (`?mesa=CODIGO`):** cada Mestre cria uma mesa com senha própria e recebe um código único de 6 caracteres e link de convite para os jogadores.
- **Apresentação & Hub do Grupo (`index.html`, `personagens/`):** seleção e posse exclusiva de personagens em tempo real, rolador integrado (`d4` a `d20`), magias completas, condições/buffs, entrega de itens e divisão de moedas entre personagens.
- **Escudo do Mestre (`escudo-mestre/`, protegido por senha):** controle de combate e iniciativa, pedidos instantâneos de rolagem, rastreador de encontros, premiação de tesouros/XP, dano/cura em grupo e quadro público de descobertas sem spoilers.
- **Livro I Completo (`livro-regras/`):** leitor web pesquisável com capítulos, tabelas, Grimório e Glossário.

## Executar localmente

Requer Node.js `>= 18` (zero dependências externas):

```bash
npm start
```

O servidor inicia por padrão em `http://localhost:3040` (configurável via variável de ambiente `PORT`). Na primeira execução, cria automaticamente `.od/runtime/` para armazenar o segredo de sessão e o estado isolado de cada mesa.

## Arquivos incluídos no projeto

```text
.
├── index.html                        # Página inicial e entrada por Código da Mesa
├── package.json                      # Manifesto Node.js (script start)
├── server.mjs                        # Servidor HTTP + SSE, autenticação por mesa e proteção de rotas
├── escudo-mestre/
│   └── index.html                    # Portal de login e criação de mesas (sem spoilers)
├── livro-regras/
│   └── index.html                    # Livro I compilado para leitura e busca no navegador
├── personagens/
│   ├── index.html                    # Hub de seleção e posse exclusiva de personagens
│   └── dorgauth|eledriel|evendur|isiscarus|melina|veltan.html
└── .od/
    ├── data/personagens.json         # Dados base das fichas carregados pelo server.mjs
    └── private/escudo-app.html       # Escudo do Mestre servido apenas após autenticação
```
