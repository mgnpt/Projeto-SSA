# Security Gates: **FAIL** (exit 1)

Data: 2026-12-20  
Relatórios: gitleaks (3), semgrep (2), bandit (1), pip-audit (1), npm-audit (1), trivy-image (1), trivy-config (1), hadolint (1), zap (1)

## Resumo por ferramenta

| Ferramenta | FAIL | UNSTABLE | Informativo | Aceites |
|---|---|---|---|---|
| gitleaks | 1 | 0 | 0 | 4 |
| semgrep | 1 | 9 | 0 | 2 |
| bandit | 0 | 3 | 7 | 3 |
| pip-audit | 0 | 0 | 0 | 49 |
| npm-audit | 0 | 5 | 1 | 5 |
| trivy-image | 44 | 568 | 321 | 48 |
| trivy-config | 0 | 5 | 1 | 4 |
| hadolint | 0 | 0 | 17 | 0 |
| zap | 0 | 1 | 10 | 0 |

## Achados que decidem o gate

| Nível | Ferramenta | Regra | Severidade | Local | Nota |
|---|---|---|---|---|---|
| FAIL | gitleaks | linkding-preview-api-key | SECRET | bookmarks/settings/preview_provider_local.py:3 | secret detetado |
| FAIL | semgrep | cr04-api-key-no-codigo | ERROR | bookmarks/settings/preview_provider_local.py:3 | API key do fornecedor de previews escrita no código |
| FAIL | trivy-image | CVE-2026-109518 | HIGH | app-image.tar (debian 13.1):apt | apt 3.0.3 -> 3.0.4 |
| FAIL | trivy-image | CVE-2026-109518 | HIGH | app-image.tar (debian 13.1):libapt-pkg7.0 | libapt-pkg7.0 3.0.3 -> 3.0.4 |
| FAIL | trivy-image | CVE-2026-11822 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> 3.46.1-7+deb13u2 |
| FAIL | trivy-image | CVE-2026-11824 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> 3.46.1-7+deb13u2 |
| FAIL | trivy-image | CVE-2026-124851 | HIGH | app-image.tar (debian 13.1):libzstd1 | libzstd1 1.5.7+dfsg-1 -> 1.5.7+dfsg-1+deb13u1 |
| FAIL | trivy-image | CVE-2026-13221 | CRITICAL | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-150246 | HIGH | app-image.tar (debian 13.1):login.defs | login.defs 1:4.17.4-2 -> 1:4.17.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-150246 | HIGH | app-image.tar (debian 13.1):passwd | passwd 1:4.17.4-2 -> 1:4.17.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-41992 | HIGH | app-image.tar (debian 13.1):gzip | gzip 1.13-1 -> 1.13-1+deb13u1 |
| FAIL | trivy-image | CVE-2026-42496 | CRITICAL | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-42497 | HIGH | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-4878 | HIGH | app-image.tar (debian 13.1):libcap2 | libcap2 1:2.75-10+b1 -> 1:2.75-10+deb13u1 |
| FAIL | trivy-image | CVE-2026-48962 | HIGH | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53612 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53613 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-53614 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> 2.41.5-0+deb13u1 |
| FAIL | trivy-image | CVE-2026-57432 | HIGH | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-57433 | HIGH | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-8376 | CRITICAL | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| FAIL | trivy-image | CVE-2026-85091 | HIGH | app-image.tar (debian 13.1):zlib1g | zlib1g 1:1.3.dfsg+really1.3.1-1+b1 -> 1:1.3.dfsg+really1.3.1-1+deb13u1 |
| UNSTABLE | bandit | B703 | MEDIUM/HIGH | bookmarks/templatetags/shared.py:119 | Potential XSS on mark_safe function. |
| UNSTABLE | bandit | B703 | MEDIUM/HIGH | bookmarks/templatetags/shared.py:132 | Potential XSS on mark_safe function. |
| UNSTABLE | bandit | B703 | MEDIUM/HIGH | bookmarks/widgets.py:83 | Potential XSS on mark_safe function. |
| UNSTABLE | npm-audit | colord | MEDIUM | colord | Colord: Slow rejection of oversized malformed color strings |
| UNSTABLE | npm-audit | css-select | MEDIUM | css-select | via css-what |
| UNSTABLE | npm-audit | css-what | MEDIUM | css-what | css-what accepts and re-emits raw CSS structural delimiters in selectors (scope-escape / CSS injecti |
| UNSTABLE | npm-audit | postcss-selector-parser | MEDIUM | postcss-selector-parser | postcss-selector-parser allows denial of service through uncontrolled AST recursion |
| UNSTABLE | npm-audit | terser | MEDIUM | terser | Terser: Input sourcemap sourcesContent leaks, revealing input source code |
| UNSTABLE | semgrep | cr04-requests-sem-timeout | WARNING | bookmarks/services/favicon_loader.py:73 | Pedido HTTP sem timeout |
| UNSTABLE | semgrep | cr04-requests-sem-timeout | WARNING | bookmarks/services/preview_image_loader.py:38 | Pedido HTTP sem timeout |
| UNSTABLE | semgrep | django-no-csrf-token | WARNING | bookmarks/templates/bookmarks/edit.html:12 | Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks |
| UNSTABLE | semgrep | django-no-csrf-token | WARNING | bookmarks/templates/bookmarks/new.html:12 | Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks |
| UNSTABLE | semgrep | django-no-csrf-token | WARNING | bookmarks/templates/registration/login.html:12 | Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks |
| UNSTABLE | semgrep | django-no-csrf-token | WARNING | bookmarks/templates/tags/edit.html:2 | Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks |
| UNSTABLE | semgrep | django-no-csrf-token | WARNING | bookmarks/templates/tags/new.html:2 | Manually-created forms in django templates should specify a csrf_token to prevent CSRF attacks |
| UNSTABLE | semgrep | insecure-hash-algorithm-md5 | WARNING | bookmarks/models.py:466 | Detected MD5 hash algorithm which is considered insecure |
| UNSTABLE | semgrep | insecure-hash-algorithm-md5 | WARNING | bookmarks/services/preview_image_loader.py:20 | Detected MD5 hash algorithm which is considered insecure |
| UNSTABLE | trivy-config | DS002 | HIGH | linkding/docker/default.Dockerfile | Image user should not be 'root' |
| UNSTABLE | trivy-config | DS029 | HIGH | linkding/docker/default.Dockerfile:100 | 'apt-get' missing '--no-install-recommends' |
| UNSTABLE | trivy-config | DS029 | HIGH | linkding/docker/default.Dockerfile:20 | 'apt-get' missing '--no-install-recommends' |
| UNSTABLE | trivy-config | DS029 | HIGH | linkding/docker/default.Dockerfile:97 | 'apt-get' missing '--no-install-recommends' |
| UNSTABLE | trivy-config | DS029 | HIGH | linkding/docker/default.Dockerfile:54 | 'apt-get' missing '--no-install-recommends' |
| UNSTABLE | trivy-image | CVE-2013-7445 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2019-15213 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2019-16089 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2019-19449 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2019-19814 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2019-20794 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2020-14304 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2020-36694 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2021-3847 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2021-3864 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2023-31082 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2023-3397 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2023-37454 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2023-6238 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2023-6240 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-21803 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-2193 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-21963 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-24864 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-25740 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2024-58015 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-15649 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2025-21752 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-21949 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-37880 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-38036 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-38311 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-39762 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-39822 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-40146 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-40217 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-40247 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-68304 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-69720 | HIGH | app-image.tar (debian 13.1):libncursesw6 | libncursesw6 6.5+20250216-2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-69720 | HIGH | app-image.tar (debian 13.1):libtinfo6 | libtinfo6 6.5+20250216-2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-69720 | HIGH | app-image.tar (debian 13.1):ncurses-base | ncurses-base 6.5+20250216-2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-69720 | HIGH | app-image.tar (debian 13.1):ncurses-bin | ncurses-bin 6.5+20250216-2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-71188 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-71202 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-71302 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-71315 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2025-7709 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> 3.46.1-7+deb13u1 |
| UNSTABLE | trivy-image | CVE-2025-8869 | MEDIUM | Python:pip | pip 25.2 -> 25.3 |
| UNSTABLE | trivy-image | CVE-2026-0004 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-100053 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-100085 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-102010 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-102010 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-102010 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-10536 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-10536 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107161 | MEDIUM | app-image.tar (debian 13.1):libsasl2-2 | libsasl2-2 2.1.28+dfsg1-9 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107161 | MEDIUM | app-image.tar (debian 13.1):libsasl2-modules | libsasl2-modules 2.1.28+dfsg1-9 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107161 | MEDIUM | app-image.tar (debian 13.1):libsasl2-modules-db | libsasl2-modules-db 2.1.28+dfsg1-9 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107708 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107708 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107708 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107708 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107708 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107778 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107778 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107778 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107778 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-107778 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111480 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111480 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111481 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111481 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111482 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111482 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111878 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111878 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111950 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111950 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111951 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111951 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111952 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111952 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111954 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-111954 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114690 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114690 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114690 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114691 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114691 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-114691 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-115455 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-115455 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-115455 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-11856 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-11856 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119371 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119372 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119373 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119374 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119375 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119376 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119378 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119379 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119586 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-119591 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-12064 | HIGH | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-12064 | HIGH | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-12087 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-125700 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-125700 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-125709 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-125709 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-125709 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-127039 | MEDIUM | app-image.tar (debian 13.1):libgnutls30t64 | libgnutls30t64 3.8.9-3+deb13u4 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-127040 | MEDIUM | app-image.tar (debian 13.1):libgnutls30t64 | libgnutls30t64 3.8.9-3+deb13u4 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-127231 | MEDIUM | app-image.tar (debian 13.1):libgnutls30t64 | libgnutls30t64 3.8.9-3+deb13u4 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131917 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131917 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131917 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131917 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131917 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131918 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131918 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131918 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131918 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-131918 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-13346 | MEDIUM | Python:pip | pip 25.2 -> 26.2.0 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):mount | mount 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13595 | MEDIUM | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-13757 | MEDIUM | app-image.tar (debian 13.1):libp11-kit0 | libp11-kit0 0.25.5-3 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-137717 | HIGH | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-137717 | HIGH | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-137717 | HIGH | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-137717 | HIGH | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-137717 | HIGH | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138338 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138338 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138338 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138338 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138338 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138833 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138922 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-138944 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139055 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139080 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139082 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139085 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139120 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139138 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139165 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139188 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139204 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139226 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139235 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139237 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139239 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139296 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139299 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139304 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139310 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139311 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139321 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139325 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139402 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139403 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139452 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139453 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139454 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139455 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139550 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139555 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139565 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139566 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139606 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139615 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139636 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139706 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139738 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139795 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139841 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139842 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139843 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-139845 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-142814 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-142898 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-142928 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-142930 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-142947 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143060 | CRITICAL | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143085 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143109 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143220 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143233 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143279 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143299 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143400 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143574 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-143655 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144713 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144713 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144713 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144713 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144713 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144714 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144714 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144714 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144714 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144714 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144716 | MEDIUM | app-image.tar (debian 13.1):krb5-locales | krb5-locales 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144716 | MEDIUM | app-image.tar (debian 13.1):libgssapi-krb5-2 | libgssapi-krb5-2 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144716 | MEDIUM | app-image.tar (debian 13.1):libk5crypto3 | libk5crypto3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144716 | MEDIUM | app-image.tar (debian 13.1):libkrb5-3 | libkrb5-3 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-144716 | MEDIUM | app-image.tar (debian 13.1):libkrb5support0 | libkrb5support0 1.21.3-5+deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145112 | MEDIUM | app-image.tar (debian 13.1):libc-bin | libc-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145112 | MEDIUM | app-image.tar (debian 13.1):libc-dev-bin | libc-dev-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145112 | MEDIUM | app-image.tar (debian 13.1):libc6 | libc6 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145112 | MEDIUM | app-image.tar (debian 13.1):libc6-dev | libc6-dev 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145576 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145577 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145909 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145929 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145952 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145970 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-145989 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146005 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146019 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146023 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146025 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146029 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146030 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146036 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146038 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146041 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146042 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146043 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146052 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146061 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146063 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146078 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146083 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146085 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146101 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146115 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146116 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146120 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146128 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146144 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146151 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146163 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146167 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146168 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146178 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146180 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146181 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146189 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146191 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146192 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146193 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146208 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146212 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146214 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146219 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146837 | MEDIUM | app-image.tar (debian 13.1):libc-bin | libc-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146837 | MEDIUM | app-image.tar (debian 13.1):libc-dev-bin | libc-dev-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146837 | MEDIUM | app-image.tar (debian 13.1):libc6 | libc6 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146837 | MEDIUM | app-image.tar (debian 13.1):libc6-dev | libc6-dev 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146838 | MEDIUM | app-image.tar (debian 13.1):libc-bin | libc-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146838 | MEDIUM | app-image.tar (debian 13.1):libc-dev-bin | libc-dev-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146838 | MEDIUM | app-image.tar (debian 13.1):libc6 | libc6 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-146838 | MEDIUM | app-image.tar (debian 13.1):libc6-dev | libc6-dev 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-148636 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-148716 | MEDIUM | app-image.tar (debian 13.1):libc-bin | libc-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-148716 | MEDIUM | app-image.tar (debian 13.1):libc-dev-bin | libc-dev-bin 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-148716 | MEDIUM | app-image.tar (debian 13.1):libc6 | libc6 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-148716 | MEDIUM | app-image.tar (debian 13.1):libc6-dev | libc6-dev 2.41-12+deb13u6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-15059 | MEDIUM | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-15059 | MEDIUM | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-151128 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-151129 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-154739 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-154740 | HIGH | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-154741 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-154742 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-15534 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-16742 | HIGH | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-16742 | HIGH | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-18477 | MEDIUM | app-image.tar (debian 13.1):tar | tar 1.35+dfsg-3.1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-18508 | MEDIUM | app-image.tar (debian 13.1):tar | tar 1.35+dfsg-3.1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-18938 | MEDIUM | app-image.tar (debian 13.1):libp11-kit0 | libp11-kit0 0.25.5-3 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-19487 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-19931 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-19931 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-2219 | MEDIUM | app-image.tar (debian 13.1):dpkg | dpkg 1.22.21 -> 1.22.22 |
| UNSTABLE | trivy-image | CVE-2026-23102 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-23152 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-23265 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-23348 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-27171 | MEDIUM | app-image.tar (debian 13.1):zlib1g | zlib1g 1:1.3.dfsg+really1.3.1-1+b1 -> 1:1.3.dfsg+really1.3.1-1+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):mount | mount 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-27456 | MEDIUM | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> 2.41.5-0+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-29111 | MEDIUM | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-29111 | MEDIUM | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-31435 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-31537 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-31568 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-31591 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-31692 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-31777 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):mount | mount 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3184 | MEDIUM | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-3219 | MEDIUM | Python:pip | pip 25.2 -> 26.1 |
| UNSTABLE | trivy-image | CVE-2026-34743 | MEDIUM | app-image.tar (debian 13.1):liblzma5 | liblzma5 5.8.1-1 -> 5.8.1-1+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-40225 | MEDIUM | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-40225 | MEDIUM | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-40226 | MEDIUM | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-40226 | MEDIUM | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-40558 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-4105 | MEDIUM | app-image.tar (debian 13.1):libsystemd0 | libsystemd0 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-4105 | MEDIUM | app-image.tar (debian 13.1):libudev1 | libudev1 257.8-1~deb13u2 -> 257.13-1~deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-41991 | MEDIUM | app-image.tar (debian 13.1):gzip | gzip 1.13-1 -> 1.13-1+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-42250 | MEDIUM | app-image.tar (debian 13.1):libbz2-1.0 | libbz2-1.0 1.0.8-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-43029 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-43115 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-43301 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-43326 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-43416 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46017 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46096 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46147 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46153 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46279 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46314 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-46317 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-48959 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-48961 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-50812 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-50813 | MEDIUM | app-image.tar (debian 13.1):libsqlite3-0 | libsqlite3-0 3.46.1-7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-52953 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-52994 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-53106 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-53107 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54369 | HIGH | app-image.tar (debian 13.1):libacl1 | libacl1 2.3.2-2+b1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54370 | MEDIUM | app-image.tar (debian 13.1):libacl1 | libacl1 2.3.2-2+b1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54371 | MEDIUM | app-image.tar (debian 13.1):libattr1 | libattr1 1:2.5.2-3 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54411 | MEDIUM | app-image.tar (debian 13.1):libpam-modules | libpam-modules 1.7.0-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54411 | MEDIUM | app-image.tar (debian 13.1):libpam-modules-bin | libpam-modules-bin 1.7.0-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54411 | MEDIUM | app-image.tar (debian 13.1):libpam-runtime | libpam-runtime 1.7.0-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-54411 | MEDIUM | app-image.tar (debian 13.1):libpam0g | libpam0g 1.7.0-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-5704 | MEDIUM | app-image.tar (debian 13.1):tar | tar 1.35+dfsg-3.1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-5958 | MEDIUM | app-image.tar (debian 13.1):sed | sed 4.9-2 -> 4.9-2+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-6357 | MEDIUM | Python:pip | pip 25.2 -> 26.1 |
| UNSTABLE | trivy-image | CVE-2026-63819 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-63858 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-63941 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64066 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64067 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64078 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64160 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64212 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64255 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-64520 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-68086 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-68382 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-7010 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-7017 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> 5.40.1-6+deb13u1 |
| UNSTABLE | trivy-image | CVE-2026-72042 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-72355 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-72365 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-72454 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74314 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74324 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74337 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74342 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74354 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-74638 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-76642 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78408 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78409 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):bsdutils | bsdutils 1:2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):libblkid1 | libblkid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):liblastlog2-2 | liblastlog2-2 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):libmount1 | libmount1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):libsmartcols1 | libsmartcols1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):libuuid1 | libuuid1 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):login | login 1:4.16.0-2+really2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):mount | mount 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-78410 | HIGH | app-image.tar (debian 13.1):util-linux | util-linux 2.41-5 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80579 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80580 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80670 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80721 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80785 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80872 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-80899 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-82560 | MEDIUM | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8458 | HIGH | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8458 | HIGH | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8643 | MEDIUM | Python:pip | pip 25.2 -> 26.1.2 |
| UNSTABLE | trivy-image | CVE-2026-8926 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8926 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8932 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-8932 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89610 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89611 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89632 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89637 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89639 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89675 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89722 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-89826 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90040 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90098 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90315 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90317 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90379 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-90401 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9079 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9079 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9080 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9080 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-91094 | HIGH | app-image.tar (debian 13.1):dpkg | dpkg 1.22.21 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-92388 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-92388 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-92500 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-92518 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-93047 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-93099 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-93154 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-93237 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-93276 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9538 | HIGH | app-image.tar (debian 13.1):perl-base | perl-base 5.40.1-6 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9545 | MEDIUM | app-image.tar (debian 13.1):curl | curl 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-9545 | MEDIUM | app-image.tar (debian 13.1):libcurl4t64 | libcurl4t64 8.14.1-2+deb13u7 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95619 | MEDIUM | app-image.tar (debian 13.1):gcc-14-base | gcc-14-base 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95619 | MEDIUM | app-image.tar (debian 13.1):libgcc-s1 | libgcc-s1 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95619 | MEDIUM | app-image.tar (debian 13.1):libstdc++6 | libstdc++6 14.2.0-19 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95690 | MEDIUM | app-image.tar (debian 13.1):libssl-dev | libssl-dev 3.5.10-1~deb13u1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95690 | MEDIUM | app-image.tar (debian 13.1):libssl3t64 | libssl3t64 3.5.10-1~deb13u1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95690 | MEDIUM | app-image.tar (debian 13.1):openssl | openssl 3.5.10-1~deb13u1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-95690 | MEDIUM | app-image.tar (debian 13.1):openssl-provider-legacy | openssl-provider-legacy 3.5.10-1~deb13u1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-97499 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-97526 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-97563 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-97565 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98087 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98115 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98118 | HIGH | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98119 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98125 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98162 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98273 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98277 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98279 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98284 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98286 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98288 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98292 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98294 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98296 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98313 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98330 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98333 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98341 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98355 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98376 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98420 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98444 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98471 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98556 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98558 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98589 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98599 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98616 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98652 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98740 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98747 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98789 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98795 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98799 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98800 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98803 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98810 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98813 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98814 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98815 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98816 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98820 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98824 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98829 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98839 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98843 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98875 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98878 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98883 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98894 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98897 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98914 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98917 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98924 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98926 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98932 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98942 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98946 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98954 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98958 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98972 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98983 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-98999 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99125 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99189 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99208 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99209 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99215 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99369 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99380 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99447 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99472 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99493 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99586 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99652 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99664 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99792 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99860 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99873 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99906 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99934 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | trivy-image | CVE-2026-99975 | MEDIUM | app-image.tar (debian 13.1):linux-libc-dev | linux-libc-dev 6.12.122-1 -> sem correção |
| UNSTABLE | zap | 10038 | MEDIUM | http://linkding-ci-16:9090 | Content Security Policy (CSP) Header Not Set |

## Riscos aceites (gates/exceptions.yaml)

| Exceção | Ferramenta | Regra | Local | Responsável | Expira |
|---|---|---|---|---|---|
| EX-001 | gitleaks | private-key | scripts/test-environments/authelia-oidc/authelia/configuration.yml:66 | Tomás | 2027-01-31 |
| EX-001 | gitleaks | generic-api-key | scripts/test-environments/authelia-oidc/authelia/configuration.yml:60 | Tomás | 2027-01-31 |
| EX-001 | gitleaks | generic-api-key | scripts/unsecure-test-setups/authelia-oidc/authelia/configuration.yml:60 | Tomás | 2027-01-31 |
| EX-001 | gitleaks | private-key | scripts/unsecure-test-setups/authelia-oidc/authelia/configuration.yml:66 | Tomás | 2027-01-31 |
| EX-005 | semgrep | subprocess-shell-true | bookmarks/services/monolith.py:23 | Tomás | 2027-01-31 |
| EX-002 | semgrep | cr04-ssrf-url-de-terceiro | bookmarks/services/preview_image_loader.py:38 | Tomás | 2027-01-31 |
| EX-003 | bandit | B324 | bookmarks/models.py:466 | Tomás | 2027-01-31 |
| EX-004 | bandit | B602 | bookmarks/services/monolith.py:23 | Tomás | 2027-01-31 |
| EX-003 | bandit | B324 | bookmarks/services/preview_image_loader.py:20 | Tomás | 2027-01-31 |
| EX-015 | pip-audit | PYSEC-2026-4320 | certifi==2025.11.12 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | PYSEC-2026-3717 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | PYSEC-2026-4035 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-15337 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-111211 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-111362 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-132092 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-132809 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-115868 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-127929 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-124827 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-119642 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-125673 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-77050 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-87975 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-114582 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-113593 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-84429 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-87890 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-010 | pip-audit | CVE-2026-15920 | django==6.0.7 | Tomás | 2027-01-31 |
| EX-011 | pip-audit | PYSEC-2026-3827 | djangorestframework==3.16.1 | Tomás | 2027-01-31 |
| EX-011 | pip-audit | PYSEC-2026-3828 | djangorestframework==3.16.1 | Tomás | 2027-01-31 |
| EX-011 | pip-audit | CVE-2026-114138 | djangorestframework==3.16.1 | Tomás | 2027-01-31 |
| EX-011 | pip-audit | CVE-2026-114136 | djangorestframework==3.16.1 | Tomás | 2027-01-31 |
| EX-011 | pip-audit | CVE-2026-114137 | djangorestframework==3.16.1 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4145 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4146 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4149 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4152 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4144 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4143 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4148 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4140 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4141 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4147 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4151 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4150 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4142 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | PYSEC-2026-4183 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-012 | pip-audit | GHSA-pxh4-856f-4h89 | pyjwt==2.13.0 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | PYSEC-2026-4170 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | PYSEC-2026-4171 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | CVE-2026-126192 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | CVE-2026-126190 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | CVE-2026-126193 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-014 | pip-audit | CVE-2026-126191 | soupsieve==2.8.4 | Tomás | 2027-01-31 |
| EX-013 | pip-audit | PYSEC-2026-4177 | urllib3==2.7.0 | Tomás | 2027-01-31 |
| EX-013 | pip-audit | PYSEC-2026-4176 | urllib3==2.7.0 | Tomás | 2027-01-31 |
| EX-013 | pip-audit | PYSEC-2026-4175 | urllib3==2.7.0 | Tomás | 2027-01-31 |
| EX-020 | npm-audit | browserslist | browserslist | Tomás | 2027-01-31 |
| EX-021 | npm-audit | nanoid | nanoid | Tomás | 2027-01-31 |
| EX-022 | npm-audit | picomatch | picomatch | Tomás | 2027-01-31 |
| EX-023 | npm-audit | source-map-js | source-map-js | Tomás | 2027-01-31 |
| EX-024 | npm-audit | svgo | svgo | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-132092 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-124827 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-15307 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-111211 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-111362 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-114582 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-115868 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-119642 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-125673 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-127929 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-132809 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-15337 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-15830 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-15920 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-77050 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-84429 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-87890 | Python:Django | Tomás | 2027-01-31 |
| EX-040 | trivy-image | CVE-2026-87975 | Python:Django | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102268 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102266 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102267 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102271 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102272 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102273 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | GHSA-pxh4-856f-4h89 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-101917 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-101918 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102265 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102269 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102270 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102274 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-102275 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-042 | trivy-image | CVE-2026-103001 | Python:PyJWT | Tomás | 2027-01-31 |
| EX-045 | trivy-image | CVE-2026-144304 | Python:certifi | Tomás | 2027-01-31 |
| EX-041 | trivy-image | CVE-2026-114136 | Python:djangorestframework | Tomás | 2027-01-31 |
| EX-041 | trivy-image | CVE-2026-114137 | Python:djangorestframework | Tomás | 2027-01-31 |
| EX-041 | trivy-image | CVE-2026-114138 | Python:djangorestframework | Tomás | 2027-01-31 |
| EX-041 | trivy-image | CVE-2026-73228 | Python:djangorestframework | Tomás | 2027-01-31 |
| EX-041 | trivy-image | CVE-2026-73229 | Python:djangorestframework | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-126190 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-126191 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-126192 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-126193 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-85999 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-044 | trivy-image | CVE-2026-86000 | Python:soupsieve | Tomás | 2027-01-31 |
| EX-043 | trivy-image | CVE-2026-97687 | Python:urllib3 | Tomás | 2027-01-31 |
| EX-043 | trivy-image | CVE-2026-97689 | Python:urllib3 | Tomás | 2027-01-31 |
| EX-043 | trivy-image | CVE-2026-97688 | Python:urllib3 | Tomás | 2027-01-31 |
| EX-030 | trivy-config | DS002 | linkding/docker/alpine.Dockerfile | Tomás | 2027-01-31 |
| EX-030 | trivy-config | DS025 | linkding/docker/alpine.Dockerfile:21 | Tomás | 2027-01-31 |
| EX-030 | trivy-config | DS025 | linkding/docker/alpine.Dockerfile:55 | Tomás | 2027-01-31 |
| EX-030 | trivy-config | DS025 | linkding/docker/alpine.Dockerfile:102 | Tomás | 2027-01-31 |
