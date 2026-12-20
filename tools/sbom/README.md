# SBOM

Gerado com Syft em formato CycloneDX JSON 1.6:

    syft dir:<checkout do linkding> -o cyclonedx-json=reports/sbom-linkding.cdx.json

Cobre os pacotes Python (`uv.lock`) e npm (`package-lock.json`) do código-fonte.

O SBOM da imagem construída (inclui os pacotes do sistema operativo) é gerado no estágio "Trivy image"
do Jenkinsfile, enquanto o `app-image.tar` existe:

    syft docker-archive:app-image.tar -o cyclonedx-json=reports/sbom-image.cdx.json

Fora do Jenkins, com a imagem num daemon Docker: `SBOM_IMAGE=<imagem:tag> bash tools/run_code_scans.sh ...`.

O SBOM não entra na decisão do gate; é arquivado como artefacto (`archiveArtifacts`). O gate só avisa
se não existir nenhum `sbom*.cdx.json` em `reports/`.
