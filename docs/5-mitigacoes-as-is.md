<!-- Gerado por docs/threats/gen_threats.py a partir de docs/threats/as-is.yaml. Não editar à mão. -->


# 5. Prevenção e contenção: mitigações da arquitetura AS-IS

Cada mitigação aponta para as ameaças que trata (3.1) e diz como se verifica. Tipos: prevenção, contenção (limita
o impacto) e deteção. As mitigações do CR-04 estão em `5-mitigacoes-cr.md`; a M-AS-07 e a M-CR-06 são a mesma
proteção SSRF e devem ser implementadas uma vez, num cliente HTTP comum.

## Resumo

| ID | Tipo | Mitigação | Ameaças | Verificação |
|---|---|---|---|---|
| M-AS-01 | Prevenção / Deteção | Limitar tentativas de login | T-AS-01 | Teste: 10 logins falhados seguidos devolvem 429/bloqueio; ZAP ativo não faz parte do baseline. |
| M-AS-02 | Prevenção | MFA para o superuser via OIDC | T-AS-01 | Revisão de configuração do deployment. |
| M-AS-03 | Prevenção | Auth proxy como único caminho até ao linkding | T-AS-02 | Teste: pedido direto ao container com Remote-User: admin tem de falhar (porta inacessível). |
| M-AS-04 | Prevenção | Associar contas OIDC pelo sub, não pelo email | T-AS-03 | Revisão de configuração; teste com uma conta de IdP com email igual ao do admin. |
| M-AS-05 | Prevenção | TLS obrigatório e cookies Secure | T-AS-04 | ZAP baseline (alertas de cookies sem Secure e de HSTS em falta, com o alvo em HTTPS). |
| M-AS-06 | Prevenção / Contenção | Expiração, âmbito e hash dos tokens | T-AS-05 | Testes unitários dos modelos; revisão de código. |
| M-AS-07 | Prevenção | Filtro de destinos nos pedidos de saída | T-AS-06, T-AS-07, T-AS-09 | Regra Semgrep cr04-ssrf-url-de-terceiro; teste com URLs para 127.0.0.1 e 169.254.169.254. |
| M-AS-08 | Contenção | Isolar o tráfego de saída do worker e do browser headless | T-AS-06, T-AS-07 | Teste de rede no deployment; não é verificável por análise estática. |
| M-AS-09 | Contenção | Content-Security-Policy e cabeçalhos de segurança | T-AS-08 | ZAP baseline: alertas 10038, 10021 e 10063 desaparecem. |
| M-AS-10 | Prevenção | Atualização contínua das dependências | T-AS-08, T-AS-13 | pip-audit, npm audit e Security Gates do pipeline (Parte II). |
| M-AS-11 | Prevenção / Contenção | Rate limiting e prazo total nos pedidos de metadados | T-AS-09, T-AS-10 | Teste de carga simples; regra Semgrep cr04-requests-sem-timeout. |
| M-AS-12 | Prevenção | Limites de tamanho e quotas | T-AS-10 | Teste: upload acima do limite devolve 413. |
| M-AS-13 | Deteção | Registo de eventos de segurança | T-AS-01, T-AS-11 | Teste: um login falhado gera uma linha de log com o IP. |
| M-AS-14 | Prevenção / Contenção | Proteger o volume data/ e os backups | T-AS-05, T-AS-12 | Revisão de configuração do deployment. |
| M-AS-15 | Prevenção | Reconstruir a imagem sobre uma base atualizada | T-AS-13 | Trivy image e Security Gates do pipeline (os 44 FAIL do build #15). |
| M-AS-16 | Contenção | Hardening do container | T-AS-14 | Trivy config (DS002) e Hadolint no pipeline. |
| M-AS-17 | Prevenção | Partilha e ficheiros estáticos com controlo de acesso | T-AS-15, T-AS-16 | Testes de vistas (acesso anónimo a /bookmarks/shared e às previews). |

## Matriz ameaça × mitigação

| Ameaça | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T-AS-01 | ● | ● |  |  |  |  |  |  |  |  |  |  | ● |  |  |  |  |
| T-AS-02 |  |  | ● |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| T-AS-03 |  |  |  | ● |  |  |  |  |  |  |  |  |  |  |  |  |  |
| T-AS-04 |  |  |  |  | ● |  |  |  |  |  |  |  |  |  |  |  |  |
| T-AS-05 |  |  |  |  |  | ● |  |  |  |  |  |  |  | ● |  |  |  |
| T-AS-06 |  |  |  |  |  |  | ● | ● |  |  |  |  |  |  |  |  |  |
| T-AS-07 |  |  |  |  |  |  | ● | ● |  |  |  |  |  |  |  |  |  |
| T-AS-08 |  |  |  |  |  |  |  |  | ● | ● |  |  |  |  |  |  |  |
| T-AS-09 |  |  |  |  |  |  | ● |  |  |  | ● |  |  |  |  |  |  |
| T-AS-10 |  |  |  |  |  |  |  |  |  |  | ● | ● |  |  |  |  |  |
| T-AS-11 |  |  |  |  |  |  |  |  |  |  |  |  | ● |  |  |  |  |
| T-AS-12 |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |  |  |  |
| T-AS-13 |  |  |  |  |  |  |  |  |  | ● |  |  |  |  | ● |  |  |
| T-AS-14 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |  |
| T-AS-15 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |
| T-AS-16 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |

_(colunas = M-AS-xx)_

## Detalhe

### M-AS-01 · Limitar tentativas de login

* **Tipo:** Prevenção / Deteção
* **Trata:** T-AS-01
* **O que fazer:** django-axes (ou rate limiting no reverse proxy) no /login/ e na autenticação por token: bloqueio progressivo por utilizador e por IP, com registo de cada bloqueio (M-AS-13).
* **Como verificar:** Teste: 10 logins falhados seguidos devolvem 429/bloqueio; ZAP ativo não faz parte do baseline.

### M-AS-02 · MFA para o superuser via OIDC

* **Tipo:** Prevenção
* **Trata:** T-AS-01
* **O que fazer:** Usar LD_ENABLE_OIDC com um IdP que exija MFA e LD_DISABLE_LOGIN_FORM=True para retirar o login por password.
* **Como verificar:** Revisão de configuração do deployment.

### M-AS-03 · Auth proxy como único caminho até ao linkding

* **Tipo:** Prevenção
* **Trata:** T-AS-02
* **O que fazer:** Não publicar a porta 9090; ligar o linkding só à rede do proxy; o proxy apaga o header Remote-User recebido do cliente e só o escreve depois de autenticar; HOST_NAME definido para fixar ALLOWED_HOSTS.
* **Como verificar:** Teste: pedido direto ao container com Remote-User: admin tem de falhar (porta inacessível).

### M-AS-04 · Associar contas OIDC pelo sub, não pelo email

* **Tipo:** Prevenção
* **Trata:** T-AS-03
* **O que fazer:** OIDC_USERNAME_CLAIM=sub (ou exigir email_verified=true no IdP); criar o superuser local com um username que o IdP não consiga emitir.
* **Como verificar:** Revisão de configuração; teste com uma conta de IdP com email igual ao do admin.

### M-AS-05 · TLS obrigatório e cookies Secure

* **Tipo:** Prevenção
* **Trata:** T-AS-04
* **O que fazer:** Reverse proxy com TLS à frente do linkding; nos settings, SESSION_COOKIE_SECURE, CSRF_COOKIE_SECURE, SECURE_HSTS_SECONDS e SECURE_PROXY_SSL_HEADER; LD_SESSION_COOKIE_AGE mais curto.
* **Como verificar:** ZAP baseline (alertas de cookies sem Secure e de HSTS em falta, com o alvo em HTTPS).

### M-AS-06 · Expiração, âmbito e hash dos tokens

* **Tipo:** Prevenção / Contenção
* **Trata:** T-AS-05
* **O que fazer:** Data de expiração e de último uso nos ApiToken; tokens só de leitura para clientes que só leem; guardar o hash do token (como as passwords); token do RSS rotável e com âmbito só de leitura.
* **Como verificar:** Testes unitários dos modelos; revisão de código.

### M-AS-07 · Filtro de destinos nos pedidos de saída

* **Tipo:** Prevenção
* **Trata:** T-AS-06, T-AS-07, T-AS-09
* **O que fazer:** Um único cliente HTTP para website_loader, preview_image_loader, favicon_loader e single-file: só http/https, resolver o DNS e recusar IPs privados, loopback, link-local e de metadados, fixar o IP resolvido, seguir no máximo 3 redirects revalidando cada um. É a mesma proteção da M-CR-06 do CR-04.
* **Como verificar:** Regra Semgrep cr04-ssrf-url-de-terceiro; teste com URLs para 127.0.0.1 e 169.254.169.254.

### M-AS-08 · Isolar o tráfego de saída do worker e do browser headless

* **Tipo:** Contenção
* **Trata:** T-AS-06, T-AS-07
* **O que fazer:** Rede Docker do linkding sem rota para redes internas e para o endpoint de metadados da cloud (egress só para a Internet, via proxy de saída com allowlist se possível).
* **Como verificar:** Teste de rede no deployment; não é verificável por análise estática.

### M-AS-09 · Content-Security-Policy e cabeçalhos de segurança

* **Tipo:** Contenção
* **Trata:** T-AS-08
* **O que fazer:** CSP com script-src 'self' (sem inline), object-src 'none', frame-ancestors 'none', mais X-Content-Type-Options e Permissions-Policy, via django-csp ou reverse proxy. Substituir o bleach pelo nh3 na sanitização do Markdown.
* **Como verificar:** ZAP baseline: alertas 10038, 10021 e 10063 desaparecem.

### M-AS-10 · Atualização contínua das dependências

* **Tipo:** Prevenção
* **Trata:** T-AS-08, T-AS-13
* **O que fazer:** Acompanhar as releases do linkding e atualizar o uv.lock e o package-lock.json; SCA em cada build com gate em Critical/High com correção.
* **Como verificar:** pip-audit, npm audit e Security Gates do pipeline (Parte II).

### M-AS-11 · Rate limiting e prazo total nos pedidos de metadados

* **Tipo:** Prevenção / Contenção
* **Trata:** T-AS-09, T-AS-10
* **O que fazer:** Throttling do DRF por utilizador em /api/bookmarks/check e na criação; prazo total por pedido (não só timeout de leitura); carregamento de metadados em tarefa assíncrona; limite de tarefas por importação.
* **Como verificar:** Teste de carga simples; regra Semgrep cr04-requests-sem-timeout.

### M-AS-12 · Limites de tamanho e quotas

* **Tipo:** Prevenção
* **Trata:** T-AS-10
* **O que fazer:** Tamanho máximo por upload (DATA_UPLOAD_MAX_MEMORY_SIZE/FILE_UPLOAD_MAX_MEMORY_SIZE e client_max_body_size no proxy), quota de assets por utilizador e de bookmarks por importação; LD_DISABLE_ASSET_UPLOAD onde não for preciso.
* **Como verificar:** Teste: upload acima do limite devolve 413.

### M-AS-13 · Registo de eventos de segurança

* **Tipo:** Deteção
* **Trata:** T-AS-01, T-AS-11
* **O que fazer:** Registar login com sucesso e falhado (sinais user_logged_in/user_login_failed), alterações às settings globais, criação e remoção de tokens e ativação da partilha pública, com utilizador, IP e data, enviados para fora do container (syslog ou ficheiro em volume próprio).
* **Como verificar:** Teste: um login falhado gera uma linha de log com o IP.

### M-AS-14 · Proteger o volume data/ e os backups

* **Tipo:** Prevenção / Contenção
* **Trata:** T-AS-05, T-AS-12
* **O que fazer:** Cifrar os backups do volume; permissões 0600 para db.sqlite3 e secretkey.txt; SECRET_KEY fornecida por secret do orquestrador e rodada se houver suspeita (invalida todas as sessões); tokens guardados como hash (M-AS-06).
* **Como verificar:** Revisão de configuração do deployment.

### M-AS-15 · Reconstruir a imagem sobre uma base atualizada

* **Tipo:** Prevenção
* **Trata:** T-AS-13
* **O que fazer:** Reconstruir a imagem em cada release com a base Debian atualizada (apt-get upgrade ou nova tag da python:slim) e fixar a base por digest; Trivy image com gate em Critical/High com correção.
* **Como verificar:** Trivy image e Security Gates do pipeline (os 44 FAIL do build #15).

### M-AS-16 · Hardening do container

* **Tipo:** Contenção
* **Trata:** T-AS-14
* **O que fazer:** USER não-root no Dockerfile (o supervisord pode correr como www-data), read_only com tmpfs para /tmp, cap_drop: [ALL] e no-new-privileges no compose.
* **Como verificar:** Trivy config (DS002) e Hadolint no pipeline.

### M-AS-17 · Partilha e ficheiros estáticos com controlo de acesso

* **Tipo:** Prevenção
* **Trata:** T-AS-15, T-AS-16
* **O que fazer:** Aviso explícito ao ativar a partilha pública e ao partilhar URLs com parâmetros; landing page de login por omissão; servir previews e favicons de bookmarks privados por uma view com controlo de acesso em vez de /static/.
* **Como verificar:** Testes de vistas (acesso anónimo a /bookmarks/shared e às previews).
