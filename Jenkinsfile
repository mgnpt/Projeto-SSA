// Pipeline DevSecOps do linkding v1.46.2 (SSA, LTDSI)
// Estágios: checkout, testes, Hadolint, Trivy (config + imagem), build e ZAP baseline.
// Todos os relatórios ficam em reports/ (JSON) e são arquivados como artefactos do build.
// Os Security Gates (último estágio) leem estes JSON e decidem PASS / UNSTABLE / FAIL.
// Também: Demo, Secrets/SAST/SCA/SBOM e Security Gates.
//
// Todos os "docker run" correm no daemon do serviço "docker" (dind). Os "-v $WORKSPACE:..."
// funcionam porque o volume jenkins-home está montado no mesmo caminho nos dois containers.

pipeline {
    agent any

    parameters {
        choice(name: 'DEMO_FAIL', choices: ['none', 'secret', 'vulnerable-dep', 'both'],
               description: 'Demonstração: injeta um secret ou uma dependência vulnerável no checkout do linkding para o gate falhar')
    }

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '10'))
        timeout(time: 60, unit: 'MINUTES')
    }

    environment {
        LINKDING_REPO  = 'https://github.com/sissbruecker/linkding.git'
        LINKDING_TAG   = 'v1.46.2'

        APP_IMAGE      = "linkding-ci:${BUILD_NUMBER}"
        APP_CONTAINER  = "linkding-ci-${BUILD_NUMBER}"
        CI_NETWORK     = "linkding-net-${BUILD_NUMBER}"

        // Versões fixas das ferramentas (as mesmas das aulas sempre que possível)
        PYTHON_IMAGE   = 'python:3.13-slim'
        UV_VERSION     = '0.11.32'
        HADOLINT_IMAGE = 'hadolint/hadolint:v2.12.0'
        TRIVY_IMAGE    = 'aquasec/trivy:0.58.2'
        ZAP_IMAGE      = 'ghcr.io/zaproxy/zaproxy:stable'
        SCANNERS_IMAGE = 'ssa-scanners:1'          // tools/Dockerfile.scanners
    }

    stages {

        stage('Checkout') {
            // O repositório do projeto (Jenkinsfile, configs) já foi obtido pelo "Declarative: Checkout SCM".
            // Aqui obtém-se o linkding na tag fixa, para analisar sempre o mesmo código.
            steps {
                sh '''
                    rm -rf linkding
                    git clone --depth 1 --branch "$LINKDING_TAG" "$LINKDING_REPO" linkding
                    echo "linkding $LINKDING_TAG @ $(git -C linkding rev-parse HEAD)"
                '''
            }
        }

        stage('Preparar ambiente') {
            steps {
                sh '''
                    rm -rf reports
                    mkdir -p reports/zap
                    chmod 777 reports/zap            # o ZAP corre como utilizador "zap" (uid 1000)
                    git -C linkding rev-parse HEAD > reports/linkding-commit.txt
                    docker version
                    for img in "$PYTHON_IMAGE" "$HADOLINT_IMAGE" "$TRIVY_IMAGE" "$ZAP_IMAGE"; do
                        docker pull -q "$img"
                    done
                    # Job local (sem Checkout SCM) -> recopiar em cada build as pastas do bind mount.
                    # Se um container (root) deixou ficheiros que o Jenkins não pode apagar, limpa-se com um container.
                    if [ ! -f Jenkinsfile ] && [ -d /var/jenkins_conf/repo/gates ]; then
                        rm -rf gates tools docs 2>/dev/null ||
                            docker run --rm -v "$WORKSPACE:/ws" "$PYTHON_IMAGE" rm -rf /ws/gates /ws/tools /ws/docs
                        cp -r /var/jenkins_conf/repo/gates /var/jenkins_conf/repo/tools /var/jenkins_conf/repo/docs .
                    fi
                    docker build -q -t "$SCANNERS_IMAGE" -f tools/Dockerfile.scanners tools
                '''
            }
        }

        stage('Demo: injetar falha') {
            // Parâmetro DEMO_FAIL ou, num branch de demonstração, o ficheiro tools/demo/DEMO_FAIL
            steps {
                sh '''
                    MODE="$DEMO_FAIL"
                    if [ "${MODE:-none}" = "none" ] && [ -f tools/demo/DEMO_FAIL ]; then
                        MODE="$(tr -d '[:space:]' < tools/demo/DEMO_FAIL)"
                    fi
                    echo "DEMO_FAIL efetivo: ${MODE:-none}"
                    bash tools/demo/inject_failure.sh "${MODE:-none}" linkding
                '''
            }
        }

        stage('Testes') {
            // Corre os ~1300 testes do projeto (pytest) num container Python descartável.
            // O uwsgi não é instalado: precisa de compilador e os testes não o usam.
            // No fim devolve a posse dos ficheiros ao utilizador do Jenkins (o container corre como root).
            steps {
                sh '''
                    docker run --rm \
                        -v "$WORKSPACE:/ws" -w /ws/linkding \
                        -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e UV_VERSION="$UV_VERSION" \
                        -e UV_PROJECT_ENVIRONMENT=/tmp/venv -e UV_LINK_MODE=copy \
                        -e PYTHONDONTWRITEBYTECODE=1 \
                        "$PYTHON_IMAGE" sh -c '
                            trap "chown -R $HOST_UID:$HOST_GID /ws/linkding /ws/reports" EXIT
                            pip install -q --root-user-action=ignore "uv==$UV_VERSION" &&
                            mkdir -p data &&
                            uv sync --frozen -q --no-install-package uwsgi &&
                            uv run --no-sync pytest -n auto -q -p no:cacheprovider \
                                --junitxml=/ws/reports/junit-tests.xml bookmarks/tests
                        '
                '''
            }
            post {
                always { junit testResults: 'reports/junit-tests.xml', allowEmptyResults: true }
            }
        }

        stage('Secrets, SAST, SCA, SBOM') {
            // Gitleaks, Semgrep, Bandit, pip-audit, npm audit e Syft -> reports/*.json
            steps {
                sh '''
                    docker run --rm -v "$WORKSPACE:/ws" -w /ws \
                        -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e PYTHONDONTWRITEBYTECODE=1 \
                        "$SCANNERS_IMAGE" bash -c '
                            trap "chown -R $HOST_UID:$HOST_GID /ws/reports /ws/linkding" EXIT
                            bash tools/run_code_scans.sh --target linkding --reports reports --self .
                        '
                '''
            }
        }

        stage('Hadolint') {
            // Boas práticas nos Dockerfiles: o do linkding e o do nosso Jenkins
            steps {
                sh '''
                    docker run --rm -i "$HADOLINT_IMAGE" hadolint --no-fail -f json - \
                        < linkding/docker/default.Dockerfile > reports/hadolint-linkding.json
                    if [ -f jenkins/Dockerfile ]; then   # só existe no job ligado ao GitHub
                        docker run --rm -i "$HADOLINT_IMAGE" hadolint --no-fail -f json - \
                            < jenkins/Dockerfile > reports/hadolint-jenkins.json
                    fi
                '''
            }
        }

        stage('Trivy config') {
            // Misconfigurações (IaC) nos Dockerfiles. O Trivy não analisa docker-compose.yml.
            steps {
                sh '''
                    docker run --rm -v trivy-cache:/root/.cache/ -v "$WORKSPACE:/src" -w /src \
                        "$TRIVY_IMAGE" config -q --format json linkding/docker > reports/trivy-config-linkding.json
                    if [ -d jenkins ]; then
                        docker run --rm -v trivy-cache:/root/.cache/ -v "$WORKSPACE:/src" -w /src \
                            "$TRIVY_IMAGE" config -q --format json jenkins > reports/trivy-config-jenkins.json
                    fi
                '''
            }
        }

        stage('Build da imagem') {
            // Mesmo Dockerfile que o projeto usa para publicar a imagem oficial (alvo "linkding")
            steps {
                sh 'docker build -f linkding/docker/default.Dockerfile --target linkding -t "$APP_IMAGE" linkding'
            }
        }

        stage('Trivy image') {
            // Vulnerabilidades conhecidas (CVE) nos pacotes do SO e nas dependências da imagem construída
            steps {
                sh '''
                    docker save "$APP_IMAGE" -o app-image.tar
                    docker run --rm -v trivy-cache:/root/.cache/ -v "$WORKSPACE:/src" -w /src \
                        "$TRIVY_IMAGE" image -q --input app-image.tar --scanners vuln --format json \
                        > reports/trivy-image.json
                    docker run --rm -v trivy-cache:/root/.cache/ -v "$WORKSPACE:/src" -w /src \
                        "$TRIVY_IMAGE" convert --format table reports/trivy-image.json | grep '^Total' || true
                    # SBOM da imagem construída
                    docker run --rm -v "$WORKSPACE:/src" -w /src "$SCANNERS_IMAGE" \
                        syft docker-archive:app-image.tar -q -o cyclonedx-json=reports/sbom-image.cdx.json
                '''
            }
            post {
                always { sh 'rm -f app-image.tar' }
            }
        }

        stage('DAST - ZAP baseline') {
            // Arranca a imagem construída numa rede própria do build e corre o ZAP em modo passivo.
            steps {
                sh '''
                    docker network create "$CI_NETWORK"
                    docker run -d --name "$APP_CONTAINER" --network "$CI_NETWORK" \
                        -e LD_SERVER_HOST=0.0.0.0 "$APP_IMAGE"
                    ready=0
                    for attempt in $(seq 1 45); do
                        if docker exec "$APP_CONTAINER" curl -fsS http://localhost:9090/health; then
                            ready=1; break
                        fi
                        sleep 2
                    done
                    if [ "$ready" -ne 1 ]; then docker logs "$APP_CONTAINER"; exit 1; fi
                '''
                script {
                    // Códigos de saída do zap-baseline: 0 = sem alertas, 1 = FAIL, 2 = WARN, >2 = erro do ZAP
                    int status = sh(returnStatus: true, script: '''
                        docker run --rm --network "$CI_NETWORK" \
                            -v "$WORKSPACE/reports/zap:/zap/wrk:rw" \
                            "$ZAP_IMAGE" zap-baseline.py \
                            -t "http://$APP_CONTAINER:9090" -m 2 \
                            -J zap.json -r zap.html
                    ''')
                    if (status < 0 || status > 2) {
                        error("ZAP terminou com erro (código ${status})")
                    }
                    echo "ZAP baseline terminou com código ${status} (0 = limpo, 1 = FAIL, 2 = WARN)"
                    sh 'test -s reports/zap/zap.json'
                }
            }
        }

        stage('Security Gates') {
            // Lê TODOS os JSON de reports/ e decide PASS / UNSTABLE / FAIL
            steps {
                script {
                    int rc = sh(returnStatus: true, script: '''
                        docker run --rm -v "$WORKSPACE:/ws" -w /ws \
                            -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" -e PYTHONDONTWRITEBYTECODE=1 \
                            "$SCANNERS_IMAGE" bash -c '
                                trap "chown -R $HOST_UID:$HOST_GID /ws/reports /ws/gates" EXIT
                                python3 -m unittest discover -s gates/tests -q &&
                                python3 gates/gates.py --reports reports
                            '
                    ''')
                    if (rc == 2) {
                        unstable('Security Gates: UNSTABLE (achados Medium ou sem correção para analisar, ver reports/gate-summary.md)')
                    } else if (rc != 0) {
                        error('Security Gates: FAIL (ver reports/gate-summary.md)')
                    }
                }
            }
        }
    }

    post {
        always {
            sh '''
                mkdir -p reports
                docker logs "$APP_CONTAINER" > reports/linkding-container.log 2>&1 || true
                docker rm -f "$APP_CONTAINER" 2>/dev/null || true
                docker network rm "$CI_NETWORK" 2>/dev/null || true
                docker image rm "$APP_IMAGE" 2>/dev/null || true
            '''
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            publishHTML(target: [reportName: 'ZAP baseline', reportDir: 'reports/zap', reportFiles: 'zap.html',
                                 keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
        }
    }
}
