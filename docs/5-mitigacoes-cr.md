<!-- Gerado por docs/threats/gen_threats.py a partir de docs/threats/cr04.yaml. Não editar à mão. -->


# 5. Mitigações do CR-04

Cada mitigação aponta para as ameaças que trata (3.2) e diz como se verifica (ligação à Parte II em 6.4).
Tipos: prevenção, contenção (limita o impacto) e deteção.

## Resumo

| ID | Tipo | Mitigação | Ameaças | Verificação |
|---|---|---|---|---|
| M-CR-01 | Prevenção | Chamada assíncrona e fallback para os mecanismos atuais | T-CR-08, T-CR-15 | Teste unitário: com o fornecedor a dar timeout, POST /api/bookmarks/ devolve 201 em < 1 s. |
| M-CR-02 | Prevenção / Contenção | Timeouts, circuit breaker e retries limitados | T-CR-08, T-CR-10, T-CR-15 | Regra Semgrep cr04-requests-sem-timeout; teste com um mock lento. |
| M-CR-03 | Prevenção | Validação estrita da resposta do fornecedor | T-CR-03, T-CR-09, T-CR-14 | Testes com o mock malicioso (payloads XSS, campos gigantes, tipos errados). |
| M-CR-04 | Prevenção | Output encoding em todos os contextos | T-CR-03 | Regras Semgrep cr04-mark-safe-dados-do-fornecedor e cr04-template-preview-safe; ZAP; revisão manual do frontend. |
| M-CR-05 | Prevenção | Allowlist de esquemas para o URL da imagem | T-CR-04 | Testes unitários do validador; mock malicioso. |
| M-CR-06 | Prevenção | Opção B com proteção SSRF: o servidor descarrega e serve a imagem | T-CR-04, T-CR-05, T-CR-06, T-CR-09 | Regra Semgrep cr04-ssrf-url-de-terceiro (sanitizador *safe_url*); testes com 127.0.0.1, 169.254.169.254, redirect 302 para interno. |
| M-CR-07 | Contenção | Content-Security-Policy e Referrer-Policy | T-CR-03, T-CR-04, T-CR-05 | ZAP baseline do pipeline (regra 10038): hoje dá Medium no linkding original e deve desaparecer quando a CSP existir. |
| M-CR-08 | Prevenção | TLS obrigatório e controlo de egress | T-CR-06, T-CR-07 | Regra Semgrep cr04-requests-verify-false; revisão da configuração do compose. |
| M-CR-09 | Prevenção | Gestão da API key como segredo | T-CR-02 | Regra Gitleaks linkding-preview-api-key; regras Semgrep cr04-segredo-em-logs e cr04-api-key-no-codigo. |
| M-CR-10 | Prevenção | Autorização da configuração só para superuser | T-CR-02, T-CR-11 | Testes de autorização no pipeline (estágio de testes). |
| M-CR-11 | Prevenção / Contenção | Rate limiting, quota e cache por URL normalizado | T-CR-10, T-CR-12 | Teste com 1 000 criações seguidas: número de chamadas ao mock <= limite. |
| M-CR-12 | Prevenção | Opt-in global e por utilizador | T-CR-01, T-CR-05, T-CR-10 | Teste: com o opt-in desligado, não há pedidos ao mock. |
| M-CR-13 | Prevenção | Não enviar URLs privados ou internos | T-CR-01 | Testes unitários do filtro de URLs. |
| M-CR-14 | Prevenção | Isolamento dos dados de preview por dono | T-CR-12 | Teste de autorização com dois utilizadores. |
| M-CR-15 | Deteção | Registo de auditoria | T-CR-01, T-CR-11, T-CR-13 | Revisão manual; teste que verifica a entrada de log ao alterar a configuração. |
| M-CR-16 | Prevenção | Não sobrescrever dados do utilizador | T-CR-14 | Teste: editar um bookmark com título próprio não muda o título. |
| M-CR-17 | Prevenção | Sem SDK do fornecedor; supply chain coberta pelo pipeline | T-CR-16 | Estágio SCA + SBOM do pipeline (Parte II). |

## Matriz ameaça × mitigação

| Ameaça | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T-CR-01 |  |  |  |  |  |  |  |  |  |  |  | ● | ● |  | ● |  |  |
| T-CR-02 |  |  |  |  |  |  |  |  | ● | ● |  |  |  |  |  |  |  |
| T-CR-03 |  |  | ● | ● |  |  | ● |  |  |  |  |  |  |  |  |  |  |
| T-CR-04 |  |  |  |  | ● | ● | ● |  |  |  |  |  |  |  |  |  |  |
| T-CR-05 |  |  |  |  |  | ● | ● |  |  |  |  | ● |  |  |  |  |  |
| T-CR-06 |  |  |  |  |  | ● |  | ● |  |  |  |  |  |  |  |  |  |
| T-CR-07 |  |  |  |  |  |  |  | ● |  |  |  |  |  |  |  |  |  |
| T-CR-08 | ● | ● |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| T-CR-09 |  |  | ● |  |  | ● |  |  |  |  |  |  |  |  |  |  |  |
| T-CR-10 |  | ● |  |  |  |  |  |  |  |  | ● | ● |  |  |  |  |  |
| T-CR-11 |  |  |  |  |  |  |  |  |  | ● |  |  |  |  | ● |  |  |
| T-CR-12 |  |  |  |  |  |  |  |  |  |  | ● |  |  | ● |  |  |  |
| T-CR-13 |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |  |  |
| T-CR-14 |  |  | ● |  |  |  |  |  |  |  |  |  |  |  |  | ● |  |
| T-CR-15 | ● | ● |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |
| T-CR-16 |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  |  | ● |

_(colunas = M-CR-xx)_

## Detalhe

### M-CR-01 · Chamada assíncrona e fallback para os mecanismos atuais

* **Tipo:** Prevenção
* **Trata:** T-CR-08, T-CR-15
* **O que fazer:** O pedido ao fornecedor corre só numa tarefa Huey. create_bookmark()/update_bookmark() nunca esperam por ela. Se falhar, preview_status = failed e o bookmark fica com os dados do website_loader e do og:image (CR04-R5).
* **Como verificar:** Teste unitário: com o fornecedor a dar timeout, POST /api/bookmarks/ devolve 201 em < 1 s.

### M-CR-02 · Timeouts, circuit breaker e retries limitados

* **Tipo:** Prevenção / Contenção
* **Trata:** T-CR-08, T-CR-10, T-CR-15
* **O que fazer:** timeout=(3, 5) em todos os pedidos (fornecedor e imagem) e prazo total por tarefa. Circuit breaker: após 5 falhas seguidas, deixa de chamar durante 10 min e marca as previews como "indisponível" sem retry. No máximo 2 retries, só para erros transitórios (timeout, 502/503); 4xx nunca tem retry. Aplicar também a favicon_loader e preview_image_loader.
* **Como verificar:** Regra Semgrep cr04-requests-sem-timeout; teste com um mock lento.

### M-CR-03 · Validação estrita da resposta do fornecedor

* **Tipo:** Prevenção
* **Trata:** T-CR-03, T-CR-09, T-CR-14
* **O que fazer:** Exigir Content-Type application/json e ler a resposta em stream com limite (ex.: 64 KiB); rejeitar Content-Encoding inesperado. Validar o schema: tipos, comprimentos (título <= 512 como Bookmark.title, descrição <= 2000, categoria <= 64 de [\w -]), sem caracteres de controlo; remover HTML (texto simples). Uma resposta inválida é descartada por inteiro.
* **Como verificar:** Testes com o mock malicioso (payloads XSS, campos gigantes, tipos errados).

### M-CR-04 · Output encoding em todos os contextos

* **Tipo:** Prevenção
* **Trata:** T-CR-03
* **O que fazer:** Os campos de preview passam sempre pelo autoescape do Django; proibido usar |safe, mark_safe ou autoescape off com eles e, no frontend JS, innerHTML/unsafeHTML (usar textContent / binding do Lit). A REST API documenta que os campos são texto não confiável.
* **Como verificar:** Regras Semgrep cr04-mark-safe-dados-do-fornecedor e cr04-template-preview-safe; ZAP; revisão manual do frontend.

### M-CR-05 · Allowlist de esquemas para o URL da imagem

* **Tipo:** Prevenção
* **Trata:** T-CR-04
* **O que fazer:** Só se aceita image_url com esquema https e host válido. javascript:, data:, file:, http: e URLs relativos são descartados. A validação é feita ao gravar (P7) e também ao mostrar (filtro de template), para cobrir dados antigos.
* **Como verificar:** Testes unitários do validador; mock malicioso.

### M-CR-06 · Opção B com proteção SSRF: o servidor descarrega e serve a imagem

* **Tipo:** Prevenção
* **Trata:** T-CR-04, T-CR-05, T-CR-06, T-CR-09
* **O que fazer:** A imagem é descarregada pelo P7 e servida de data/previews (mesma origem). Antes do pedido: resolver o DNS e recusar IPs privados, loopback, link-local (169.254.0.0/16), CGNAT, multicast e ULA IPv6; ligar ao IP validado (contra DNS rebinding); sem redirects (ou revalidar cada salto); só porta 443; Content-Type image/* da allowlist do linkding e verificação dos magic bytes; tamanho máximo LD_PREVIEW_MAX_SIZE lido em stream. Aplicar o mesmo ao preview_image_loader do AS-IS.
* **Como verificar:** Regra Semgrep cr04-ssrf-url-de-terceiro (sanitizador *safe_url*); testes com 127.0.0.1, 169.254.169.254, redirect 302 para interno.

### M-CR-07 · Content-Security-Policy e Referrer-Policy

* **Tipo:** Contenção
* **Trata:** T-CR-03, T-CR-04, T-CR-05
* **O que fazer:** CSP nas páginas do linkding com img-src 'self' data: (possível com a opção B) e script-src sem 'unsafe-inline', o que limita o impacto de um XSS. Se a opção A for mantida: Referrer-Policy no-referrer e loading=lazy nas imagens externas.
* **Como verificar:** ZAP baseline do pipeline (regra 10038): hoje dá Medium no linkding original e deve desaparecer quando a CSP existir.

### M-CR-08 · TLS obrigatório e controlo de egress

* **Tipo:** Prevenção
* **Trata:** T-CR-06, T-CR-07
* **O que fazer:** O formulário só aceita um URL da API https://; verify=True sempre; o host do fornecedor fica fixo na configuração e P7 recusa pedidos a outro host. Ao nível da rede (Docker/firewall), o container só pode sair para os destinos necessários.
* **Como verificar:** Regra Semgrep cr04-requests-verify-false; revisão da configuração do compose.

### M-CR-09 · Gestão da API key como segredo

* **Tipo:** Prevenção
* **Trata:** T-CR-02
* **O que fazer:** Por preferência: LD_PREVIEW_API_KEY ou LD_PREVIEW_API_KEY_FILE (Docker secret), fora da BD. Se for introduzida na UI: campo só de escrita (nunca é re-renderizado, mostra-se só ****1234), cifrada em repouso, enviada em cabeçalho Authorization (nunca na query string), e um filtro de logging remove-a de logs e de mensagens de erro. Procedimento de rotação documentado.
* **Como verificar:** Regra Gitleaks linkding-preview-api-key; regras Semgrep cr04-segredo-em-logs e cr04-api-key-no-codigo.

### M-CR-10 · Autorização da configuração só para superuser

* **Tipo:** Prevenção
* **Trata:** T-CR-02, T-CR-11
* **O que fazer:** A configuração do fornecedor reutiliza update_global_settings (is_superuser + CSRF). A key nunca aparece em serializers da REST API nem em respostas para não-admins. Testes de autorização: um utilizador normal recebe 403 no POST e não vê o campo.
* **Como verificar:** Testes de autorização no pipeline (estágio de testes).

### M-CR-11 · Rate limiting, quota e cache por URL normalizado

* **Tipo:** Prevenção / Contenção
* **Trata:** T-CR-10, T-CR-12
* **O que fazer:** Limite por utilizador (ex.: 100 previews/hora) e quota global diária configurável; ao chegar ao limite, a preview fica "adiada" e não há erro. Cache por url_normalized (o campo já existe) para não repetir chamadas, só para URLs públicos (ver M-CR-14). Importações e "refresh" em massa não chamam o fornecedor, ou fazem-no com prioridade baixa.
* **Como verificar:** Teste com 1 000 criações seguidas: número de chamadas ao mock <= limite.

### M-CR-12 · Opt-in global e por utilizador

* **Tipo:** Prevenção
* **Trata:** T-CR-01, T-CR-05, T-CR-10
* **O que fazer:** Serviço desligado por omissão. O admin ativa-o a nível global e cada utilizador ativa-o no seu perfil (como enable_preview_images), com um aviso claro de que os URLs são enviados a um terceiro.
* **Como verificar:** Teste: com o opt-in desligado, não há pedidos ao mock.

### M-CR-13 · Não enviar URLs privados ou internos

* **Tipo:** Prevenção
* **Trata:** T-CR-01
* **O que fazer:** Antes de DF45: não enviar se o host for um IP, localhost, *.local, *.internal ou um domínio configurado como interno, ou se resolver para um IP privado; remover credenciais (user:pass@), fragmento e query string (ou não enviar se tiver parâmetros como token, key, sig, auth, code); permitir excluir bookmarks por tag (ex.: "privado").
* **Como verificar:** Testes unitários do filtro de URLs.

### M-CR-14 · Isolamento dos dados de preview por dono

* **Tipo:** Prevenção
* **Trata:** T-CR-12
* **O que fazer:** Os campos de preview ficam no próprio Bookmark (por utilizador); todas as queries novas filtram por owner. Uma cache partilhada só guarda respostas de URLs públicos sem query string, e nunca guarda dados de bookmarks marcados como privados.
* **Como verificar:** Teste de autorização com dois utilizadores.

### M-CR-15 · Registo de auditoria

* **Tipo:** Deteção
* **Trata:** T-CR-01, T-CR-11, T-CR-13
* **O que fazer:** Log estruturado de cada envio (id do bookmark, utilizador, hash do URL, data, estado, duração) e de cada alteração à configuração do fornecedor (quem, quando, que campo; nunca o valor da key). Retenção definida e acesso só para o admin.
* **Como verificar:** Revisão manual; teste que verifica a entrada de log ao alterar a configuração.

### M-CR-16 · Não sobrescrever dados do utilizador

* **Tipo:** Prevenção
* **Trata:** T-CR-14
* **O que fazer:** Os dados do fornecedor só vão para os campos preview_* e só são mostrados quando os campos do utilizador estão vazios (o padrão de website_title). A categoria é apresentada como etiqueta só de leitura e nunca é convertida em tag.
* **Como verificar:** Teste: editar um bookmark com título próprio não muda o título.

### M-CR-17 · Sem SDK do fornecedor; supply chain coberta pelo pipeline

* **Tipo:** Prevenção
* **Trata:** T-CR-16
* **O que fazer:** O cliente usa o requests (já é dependência). Qualquer dependência nova entra no uv.lock e passa pelo pip-audit/OSV-Scanner e pelo SBOM (Syft) no pipeline, com o gate a falhar se tiver vulnerabilidades Critical/High com correção.
* **Como verificar:** Estágio SCA + SBOM do pipeline (Parte II).

## Decisão de desenho recomendada

A combinação **M-CR-06 + M-CR-07** (opção B: o servidor descarrega a imagem com proteção SSRF e o linkding serve-a na mesma origem,
com CSP `img-src 'self'`) elimina T-CR-05, reduz T-CR-04 e transforma o risco da imagem num único ponto de controlo (P7), que se
testa no pipeline. A opção A só deve ser escolhida se não for possível manter a proteção SSRF; nesse caso, M-CR-05 e M-CR-07
(Referrer-Policy no-referrer) passam a ser obrigatórias.
