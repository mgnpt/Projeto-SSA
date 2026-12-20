# Resumo executivo

Este trabalho analisa a segurança do linkding v1.46.2, um gestor de bookmarks self-hosted em Django, e de uma alteração
hipotética atribuída pela docente: o CR-04, que integra um serviço externo de previews para preencher o título, a
descrição, a categoria e a imagem de cada bookmark.

Na Parte I levantou-se a arquitetura a partir do código, desenharam-se os DFD AS-IS e TO-BE e identificaram-se, com
STRIDE, 16 ameaças na aplicação atual e 16 introduzidas pelo CR. O risco foi avaliado com uma escala Probabilidade ×
Impacto de 1 a 5. Na aplicação atual, os riscos mais altos são a falta de limite de tentativas no login, a dependência
de TLS configurado por quem instala, os pedidos do servidor a URLs internos indicados por qualquer utilizador
autenticado e as vulnerabilidades conhecidas nas dependências e na imagem. O CR traz os dois únicos riscos críticos: o
envio dos URLs dos utilizadores, incluindo os privados, ao fornecedor, e o SSRF quando o servidor descarrega a imagem
indicada por ele. Foram propostas 34 mitigações (17 para cada parte); com elas, nenhuma ameaça fica acima de Médio. A
recomendação é que o CR só avance com o envio opt-in e filtrado e com um cliente HTTP comum que bloqueie destinos
internos, que resolve ao mesmo tempo o problema equivalente que já existe no AS-IS.

Na Parte II montou-se um pipeline Jenkins reproduzível em Docker Compose, com testes, Gitleaks, Semgrep (com regras
próprias para o CR), Bandit, pip-audit, npm audit, SBOM com Syft, Hadolint, Trivy (configuração e imagem) e ZAP baseline.
Os Security Gates decidem FAIL, UNSTABLE ou PASS a partir dos relatórios de todas as ferramentas, com exceções
versionadas que têm justificação, responsável e data de expiração. Sobre o linkding v1.46.2, o gate dá FAIL por 44
vulnerabilidades Critical/High corrigíveis na base Debian da imagem; as duas demonstrações (um secret e uma dependência
vulnerável injetados) acrescentam o seu próprio FAIL.

Não foi feito nenhum reporte de responsible disclosure: nenhum achado foi validado como vulnerabilidade nova.
