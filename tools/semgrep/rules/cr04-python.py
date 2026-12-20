# Casos de teste das regras de cr04-python.yaml (semgrep --test tools/semgrep/rules/).
# Não é código da aplicação: serve só para provar que cada regra apanha o que deve e não mais.
import json
import logging
import urllib.request

import requests
from django.utils.safestring import SafeString, mark_safe

logger = logging.getLogger(__name__)
PROVIDER = "https://api.previews.example/v1/preview"


# ---------- cr04-requests-sem-timeout ----------
def fetch_preview_no_timeout(url):
    # ruleid: cr04-requests-sem-timeout
    return requests.post(PROVIDER, json={"url": url})


def fetch_image_no_timeout(image_url):
    # ruleid: cr04-requests-sem-timeout
    with requests.get(image_url, stream=True) as r:
        return r.content


def fetch_with_session(url):
    s = requests.Session()
    # ruleid: cr04-requests-sem-timeout
    return s.get(url)


def fetch_preview_ok(url):
    # ok: cr04-requests-sem-timeout
    return requests.post(PROVIDER, json={"url": url}, timeout=(3, 5))


def fetch_with_session_ok(url):
    s = requests.Session()
    # ok: cr04-requests-sem-timeout
    return s.get(url, timeout=5)


# ---------- cr04-requests-verify-false ----------
def insecure(url):
    # ruleid: cr04-requests-verify-false
    return requests.get(url, timeout=5, verify=False)


def secure(url):
    # ok: cr04-requests-verify-false
    return requests.get(url, timeout=5, verify=True)


# ---------- cr04-ssrf-url-de-terceiro ----------
def download_image_from_provider_response(url):
    resp = requests.post(PROVIDER, json={"url": url}, timeout=5)
    data = resp.json()
    image_url = data["image_url"]
    # ruleid: cr04-ssrf-url-de-terceiro
    return requests.get(image_url, timeout=5)


def download_og_image(metadata):
    image_url = metadata.preview_image
    # ruleid: cr04-ssrf-url-de-terceiro
    return urllib.request.urlopen(image_url, timeout=5)


def download_image_validated(url):
    resp = requests.post(PROVIDER, json={"url": url}, timeout=5)
    image_url = validate_external_url(resp.json()["image_url"])
    # ok: cr04-ssrf-url-de-terceiro
    return requests.get(image_url, timeout=5)


def validate_external_url(u):
    return u


# ---------- cr04-mark-safe-dados-do-fornecedor ----------
def render_title(bookmark):
    # ruleid: cr04-mark-safe-dados-do-fornecedor
    return mark_safe(f"<b>{bookmark.preview_title}</b>")


def render_category(bookmark):
    # ruleid: cr04-mark-safe-dados-do-fornecedor
    return SafeString(bookmark.category)


def render_raw_response(resp):
    # ruleid: cr04-mark-safe-dados-do-fornecedor
    return mark_safe(resp.json()["description"])


def render_static():
    # ok: cr04-mark-safe-dados-do-fornecedor
    return mark_safe("<span class='badge'>preview</span>")


# ---------- cr04-segredo-em-logs ----------
def configure(preview_api_key):
    # ruleid: cr04-segredo-em-logs
    logger.info(f"Preview provider configured with key {preview_api_key}")
    # ruleid: cr04-segredo-em-logs
    print("key:", preview_api_key)
    # ok: cr04-segredo-em-logs
    logger.info("Preview provider configured (key ...%s)", mask(preview_api_key))
    # ok: cr04-segredo-em-logs
    logger.info("Preview provider configured")


def mask(value):
    return "****" + value[-4:]


# ---------- cr04-api-key-no-codigo ----------
# ruleid: cr04-api-key-no-codigo
LD_PREVIEW_API_KEY = "pk_test_0000000000000000"
# ok: cr04-api-key-no-codigo
LD_PREVIEW_API_URL = "https://api.previews.example/v1/preview"


def headers():
    # ruleid: cr04-api-key-no-codigo
    return {"preview_api_key": "pk_test_0000000000000000"}


def ok_json():
    return json.dumps({})
