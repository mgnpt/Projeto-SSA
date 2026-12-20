# 6. Avaliação e conclusões

A secção 6.4 (implicações para a Parte II) está em `6.4-implicacoes-parte-ii.md`.

## 6.1 Principais resultados

Foram identificadas 32 ameaças: 16 na arquitetura AS-IS do linkding v1.46.2 (3.1) e 16 introduzidas pelo CR-04 (3.2).
Com a escala Probabilidade × Impacto (4.1), o risco inerente fica assim:

| Nível | AS-IS | CR-04 |
|---|---|---|
| Crítico | 0 | 2 |
| Alto | 9 | 5 |
| Médio | 6 | 9 |
| Baixo | 1 | 0 |

No AS-IS, os riscos mais altos vêm de três lados. O primeiro é a autenticação: o login não limita tentativas
(T-AS-01) e a aplicação serve HTTP sem cookies Secure, por isso depende de quem a instala pôr TLS à frente (T-AS-04).
O segundo são os pedidos de saída: qualquer utilizador autenticado faz o servidor pedir um URL interno através de
`/api/bookmarks/check` (T-AS-06) e pode ocupar os 4 workers do uWSGI com páginas lentas (T-AS-09). O terceiro são as
dependências: o pipeline da Parte II encontrou 49 vulnerabilidades com correção em pacotes Python do `uv.lock` e 44
Critical/High com correção na base Debian da imagem (T-AS-13). As opções que vêm desligadas (auth proxy, OIDC,
snapshots da imagem plus) têm probabilidade baixa, mas quando estão ligadas e mal configuradas dão a conta de
administrador ou credenciais da cloud (T-AS-02, T-AS-03, T-AS-07).

No CR-04, os dois riscos críticos são a fuga dos URLs dos utilizadores para o fornecedor (T-CR-01) e o SSRF quando o
servidor descarrega a imagem indicada pelo fornecedor (T-CR-06). Seguem-se o XSS armazenado a partir da resposta
(T-CR-03), os workers bloqueados por respostas lentas (T-CR-08) e o consumo da quota paga (T-CR-10).

O mesmo problema aparece nas duas partes. O linkding já faz pedidos a URLs escolhidos por utilizadores e por páginas de
terceiros, sem filtro de destino, e o CR acrescenta mais um destes pedidos. Uma única mitigação, um cliente HTTP comum
com filtro de IPs internos, timeouts e prazo total (M-AS-07, M-CR-06 e M-CR-02), reduz T-AS-06, T-AS-07, T-AS-09,
T-CR-06 e T-CR-08 de uma vez.

Com as mitigações da secção 5, nenhuma ameaça fica em Alto ou Crítico. Seis ficam em Médio e são aceites com
justificação: T-AS-13 (há sempre CVEs novos entre atualizações), T-AS-05 (um token roubado continua válido até expirar),
T-CR-01 (o fornecedor continua a receber os URLs públicos que o utilizador aceitou enviar), T-AS-02, T-AS-03 e T-CR-11
(o impacto continua a ser a conta de administrador, mesmo com probabilidade mínima).

## 6.2 Impacto do Change Request na superfície de ataque

O CR-04 acrescenta ao DFD um sistema externo (o fornecedor, EE9), um host de imagem arbitrário (EE10), uma trust
boundary nova (TB6), um processo (P7, o cliente da API), um data store (DS7, a configuração com a API key) e os fluxos
DF40 a DF51. Altera o modelo `Bookmark`, os templates, a REST API, as settings globais e a fila de tarefas (2.7).

Na prática, a superfície muda em quatro pontos:

* **Saída de dados.** No AS-IS, os terceiros só recebem dados se o utilizador ligar a opção respetiva (as duas vêm
  desligadas): o fornecedor de favicons recebe o domínio de cada bookmark e o Internet Archive recebe o URL. Com o CR, o fornecedor recebe o URL completo de
  todos os bookmarks, incluindo os privados e os que levam tokens na query string, sem o utilizador escolher.
* **Entrada de dados não confiáveis.** A resposta do fornecedor chega à BD e ao HTML sem passar por nenhum utilizador.
  O título e a descrição já existiam no AS-IS (vindos da página); o CR junta a categoria e o URL da imagem, que vai para
  atributos `src`/`href`, um contexto de output novo.
* **Segredo novo.** A API key é o primeiro segredo de aplicação guardado na BD e gerido pela interface. Hoje os segredos
  da instância (`secretkey.txt`, `LD_DB_PASSWORD`) ficam fora da BD.
* **Disponibilidade e custo.** A instância passa a depender de um serviço externo com quota paga, ligado à mesma fila de
  tarefas que os favicons e os snapshots.

Das 16 ameaças do CR, 7 ficam em Alto ou Crítico, contra 9 em 16 no AS-IS. O CR não piora a média, mas traz os dois
únicos riscos críticos do trabalho e um tipo de exposição (dados de todos os utilizadores enviados a um terceiro) que o
AS-IS não tem. Por isso o CR só deve avançar com o envio opt-in e filtrado (M-CR-12, M-CR-13) e com a opção B da imagem
protegida contra SSRF (M-CR-06, M-CR-07).

## 6.3 Limitações do threat modelling

* **Análise conceptual do CR.** O CR-04 não foi implementado. As ameaças e os riscos partem do desenho descrito em 2.5;
  uma implementação concreta pode criar problemas que este desenho não mostra, ou evitar alguns dos que aqui estão.
* **DFD levantado do código.** O DFD AS-IS foi construído a partir do código e da documentação da v1.46.2, sem validação
  dos maintainers. Comportamentos dinâmicos (ordem das tarefas Huey, retries, caches) podem ter ficado simplificados.
* **Subjetividade da escala.** A probabilidade e o impacto de cada ameaça são estimativas. Os critérios escritos (4.1)
  reduzem a variação, mas duas pessoas podem dar notas diferentes à mesma ameaça; as notas mais discutíveis estão
  justificadas em 4.1.
* **Cenário de instalação.** O risco depende muito de como a instância é instalada: atrás de um proxy com TLS, numa rede
  doméstica ou exposta à Internet. Assumiu-se uma instância self-hosted acessível pela Internet, com as opções por
  omissão; as opções desligadas foram avaliadas no caso em que alguém as liga.
* **Sem testes intrusivos.** As ameaças não foram exploradas. A validação ficou pela leitura do código e pelas ferramentas
  da Parte II, que são estáticas ou passivas (o ZAP baseline não injeta payloads). Uma ameaça avaliada como provável pode
  não ser explorável na prática, e vice-versa.
* **Cobertura do STRIDE.** O STRIDE cobre mal a privacidade (por exemplo, o tracking da imagem na opção A) e as falhas de
  lógica de negócio. Uma análise com LINDDUN acrescentaria ameaças de privacidade ao CR.
* **Frontend e terceiros.** O código JavaScript do frontend e o fornecedor de previews (que é hipotético) foram analisados
  com menos profundidade. A segurança do fornecedor foi tratada como desconhecida.
* **Fotografia no tempo.** As vulnerabilidades das dependências (T-AS-13) são as do build de 2026-12-20; o número muda a
  cada release e a cada atualização da base de dados de CVEs.

## Responsible disclosure

Não foi feito nenhum reporte aos maintainers do linkding. Nenhum dos achados foi validado como vulnerabilidade nova:

* o `shell=True` em `bookmarks/services/monolith.py` é um padrão perigoso, mas a função só é chamada pelos testes (código morto);
* as vulnerabilidades das dependências e da imagem são CVEs públicos, já conhecidos, que se resolvem atualizando;
* o pedido a URLs internos através de `/api/bookmarks/check` (T-AS-06) foi identificado pela leitura do código e não foi
  testado. Antes de o reportar seria preciso confirmá-lo num ambiente próprio, verificar se é comportamento assumido
  pelo projeto e procurar reportes equivalentes. O canal indicado no `SECURITY.md` do repositório é um endereço de
  email do maintainer.
