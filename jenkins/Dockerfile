# Imagem do Jenkins com o cliente Docker e os plugins pré-instalados
FROM jenkins/jenkins:2.580.3-lts-jdk21

# Só o cliente Docker (CLI + plugins compose/buildx), copiado da imagem oficial.
# O daemon é o serviço "docker" (dind) do docker-compose.yml.
COPY --from=docker:28-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:28-cli /usr/local/libexec/docker/cli-plugins/ /usr/local/libexec/docker/cli-plugins/

# Plugins do Jenkins definidos em plugins.txt (instalados no build, não à mão)
COPY --chown=jenkins:jenkins plugins.txt /usr/share/jenkins/ref/plugins.txt
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt
