# Catálogo de elementos: DFD AS-IS: linkding v1.46.2

_Gerado por `docs/dfd/gen_dfd.py` a partir do modelo YAML. Não editar à mão._

> Levantado do código da v1.46.2.

## Trust boundaries

| ID | Estado | Nome | Descrição |
|---|---|---|---|
| TB1 | existente | Servidor linkding (container Docker) | Fronteira Internet/rede do utilizador -> aplicação (HTTP de entrada) |
| TB4 | existente | Zona de administração (só superuser) | Fronteira de privilégio dentro da aplicação |
| TB2 | existente | Armazenamento local (volume data/ + BD) | Fronteira processo -> armazenamento persistente |
| TB3 | existente | Serviços externos na Internet | Fronteira aplicação -> Internet (pedidos de saída) |
| TB5 | existente | Identidade externa (opcional) | OIDC e auth proxy, só se LD_ENABLE_OIDC / LD_ENABLE_AUTH_PROXY |

## Elementos

| ID | Tipo | Estado | Nome | Detalhe | Zona | Alteração |
|---|---|---|---|---|---|---|
| EE1 | Entidade externa | existente | Utilizador | browser | fora (utilizadores) |  |
| EE2 | Entidade externa | existente | Administrador | superuser | fora (utilizadores) |  |
| EE3 | Entidade externa | existente | Cliente da REST API | extensão, apps, scripts | fora (utilizadores) |  |
| EE4 | Entidade externa | existente | Websites dos bookmarks | páginas e imagens og:image | TB3 |  |
| EE5 | Entidade externa | existente | Fornecedor de favicons | LD_FAVICON_PROVIDER (Google) | TB3 |  |
| EE6 | Entidade externa | existente | Internet Archive | Wayback Machine | TB3 |  |
| EE7 | Entidade externa | existente | Fornecedor OIDC | opcional | TB5 |  |
| EE8 | Entidade externa | existente | Auth proxy | header REMOTE_USER, opcional | TB5 |  |
| P1 | Processo | existente | Interface web | views + templates Django | TB1 |  |
| P2 | Processo | existente | REST API | Django REST Framework | TB1 |  |
| P3 | Processo | existente | Autenticação | sessão, token, OIDC, proxy | TB1 |  |
| P4 | Processo | existente | Settings globais e Django Admin | is_superuser | TB4 |  |
| P5 | Processo | existente | Worker de tarefas | Huey: favicons, previews, snapshots | TB1 |  |
| P6 | Processo | existente | Carregador de metadados | website_loader | TB1 |  |
| DS1 | Data store | existente | Base de dados | SQLite/PostgreSQL: users, bookmarks, tags, tokens, settings | TB2 |  |
| DS2 | Data store | existente | data/favicons |  | TB2 |  |
| DS3 | Data store | existente | data/previews |  | TB2 |  |
| DS4 | Data store | existente | data/assets | snapshots HTML, uploads | TB2 |  |
| DS5 | Data store | existente | Fila de tarefas | data/tasks.sqlite3 | TB2 |  |
| DS6 | Data store | existente | Configuração | variáveis LD_*, secretkey.txt | TB2 |  |

## Fluxos de dados

| ID | De | Para | Dados | Estado | Notas |
|---|---|---|---|---|---|
| DF1 | EE1 | P3 | credenciais / cookie de sessão | existente |  |
| DF2 | EE1 | P1 | pedidos HTTP (criar, editar, pesquisar) | existente |  |
| DF3 | P1 | EE1 | páginas HTML (bookmarks, títulos, descrições, imagens) | existente |  |
| DF4 | EE3 | P2 | pedidos REST + token | existente |  |
| DF5 | P2 | EE3 | JSON de bookmarks | existente |  |
| DF6 | P1 | DS1 | ler/escrever bookmarks | existente | bidirecional |
| DF7 | P2 | DS1 | ler/escrever bookmarks | existente | bidirecional |
| DF8 | P3 | DS1 | utilizadores, sessões, tokens | existente | bidirecional |
| DF9 | EE2 | P4 | alterar settings globais / utilizadores | existente |  |
| DF10 | P4 | DS1 | GlobalSettings, utilizadores | existente | bidirecional |
| DF11 | P1 | DS5 | enfileirar tarefas | existente |  |
| DF12 | P2 | DS5 | enfileirar tarefas | existente |  |
| DF13 | DS5 | P5 | tarefas | existente |  |
| DF14 | P5 | EE5 | domínio do bookmark | existente |  |
| DF15 | EE5 | P5 | ícone | existente |  |
| DF16 | P5 | EE6 | URL a arquivar | existente |  |
| DF17 | EE6 | P5 | URL do snapshot | existente |  |
| DF18 | P6 | EE4 | GET ao URL do bookmark | existente |  |
| DF19 | EE4 | P6 | HTML (title, description, og:image) | existente |  |
| DF20 | P5 | EE4 | GET ao og:image | existente |  |
| DF21 | EE4 | P5 | imagem de preview | existente |  |
| DF22 | P5 | DS2 | favicon | existente |  |
| DF23 | P5 | DS3 | imagem de preview | existente |  |
| DF24 | P5 | DS1 | favicon_file, preview_image_file, snapshot | existente |  |
| DF25 | DS2 | P1 | favicons (estáticos) | existente |  |
| DF26 | DS3 | P1 | previews (estáticos) | existente |  |
| DF27 | P1 | P6 | URL -> título/descrição (formulário) | existente | bidirecional |
| DF28 | P2 | P6 | URL -> metadados (/api/bookmarks/check) | existente | bidirecional |
| DF29 | P5 | P6 | URL -> og:image | existente | bidirecional |
| DF30 | P5 | DS4 | snapshots HTML | existente |  |
| DF31 | EE7 | P3 | authorization code / ID token | existente | bidirecional |
| DF32 | EE8 | P3 | header com o utilizador | existente |  |
| DF33 | DS6 | P3 | SECRET_KEY, LD_* | existente |  |
