"""Check a GitHub release and install its verified standalone asset on request."""

import hashlib
import json
import os
import re
import sys
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __STANDALONE__, __version__
from .credential import Problem
from .store import atomic_write

RELEASE_API = "https://api.github.com/repos/AfonsoZhang/agy-sw/releases/latest"
LOCAL_HOSTS = {"127.0.0.1", "localhost"}


def version_tuple(tag):
    match = isinstance(tag, str) and re.fullmatch(
        r"v?([0-9]+)\.([0-9]+)\.([0-9]+)", tag
    )
    if not match:
        raise Problem("Invalid release version.")
    return tuple(int(part) for part in match.groups())


class ReleaseRedirects(HTTPRedirectHandler):
    def __init__(self, api):
        parts = urlsplit(api)
        self.local_http = parts.scheme == "http" and parts.hostname in LOCAL_HOSTS

    def validate(self, url):
        parts = urlsplit(url)
        local = self.local_http and parts.hostname in LOCAL_HOSTS
        if (
            not parts.hostname
            or parts.username is not None
            or any(c.isspace() or not c.isprintable() for c in url)
            or not (parts.scheme == "https" or (parts.scheme == "http" and local))
        ):
            raise Problem(
                "Release URLs must use HTTPS (local HTTP test servers are allowed)."
            )

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.validate(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def asset_url(release, name):
    assets = release.get("assets")
    if isinstance(assets, list):
        for asset in assets:
            if isinstance(asset, dict) and asset.get("name") == name:
                url = asset.get("browser_download_url")
                if isinstance(url, str) and url:
                    return url
    raise Problem(f"Missing release asset: {name}.")


def verify_script(script, checksums):
    hashes = [
        match[1].lower()
        for line in checksums.splitlines()
        if (match := re.fullmatch(rb"([a-fA-F0-9]{64}) [ *]agy-sw", line))
    ]
    if len(hashes) != 1:
        raise Problem("Expected one checksum for agy-sw in SHA256SUMS.txt.")
    if hashes[0] != hashlib.sha256(script).hexdigest().encode("ascii"):
        raise Problem("SHA256 mismatch for agy-sw.")
    if not script.startswith(b"#!/usr/bin/env python3"):
        raise Problem("The verified asset does not look like a Python script.")


def update(check=False):
    api = os.getenv("AGY_SW_RELEASE_API_URL") or RELEASE_API
    try:
        redirects = ReleaseRedirects(api)
        opener = build_opener(redirects)

        def fetch(url):
            redirects.validate(url)
            request = Request(url, headers={"User-Agent": f"agy-sw/{__version__}"})
            with opener.open(request, timeout=10) as response:
                return response.read()

        release = json.loads(fetch(api))
        if not isinstance(release, dict):
            raise Problem("Invalid release metadata.")
        tag = release.get("tag_name")
        latest = version_tuple(tag)
        url = release.get(
            "html_url", f"https://github.com/AfonsoZhang/agy-sw/releases/tag/{tag}"
        )
        if not isinstance(url, str):
            raise Problem("Invalid release URL.")
        redirects.validate(url)
        result = {
            "current": __version__,
            "latest": tag.removeprefix("v"),
            "release_url": url,
        }
        if latest <= version_tuple(__version__):
            return dict(result, status="up_to_date")
        if check:
            return dict(result, status="available")
        if not __STANDALONE__:
            return dict(
                result,
                status="manual",
                commands=[
                    "uv tool upgrade agy-sw",
                    "pipx upgrade agy-sw",
                    "python -m pip install --upgrade git+https://github.com/AfonsoZhang/agy-sw.git",
                ],
            )
        script_url = asset_url(release, "agy-sw")
        sums_url = asset_url(release, "SHA256SUMS.txt")
        script = fetch(script_url)
        verify_script(script, fetch(sums_url))
    except (OSError, HTTPException, ValueError, RecursionError):
        raise Problem(
            "Could not read the release. Check the network and release metadata."
        ) from None

    try:
        target = Path(os.getenv("AGY_SW_SELF_PATH") or sys.argv[0]).resolve()
        atomic_write(target, script, mode=0o755)
    except (OSError, RuntimeError):
        raise Problem(
            "Could not replace the standalone agy-sw file. Check permissions."
        ) from None
    return dict(result, status="updated")
