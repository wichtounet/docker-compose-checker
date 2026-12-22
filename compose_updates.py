#!/usr/bin/env python3
"""Check a docker-compose file for newer upstream image tags.

For every service image, the tool lists the tags in its registry and reports
newer tags that follow the same pattern as the one in use (same prefix, same
suffix such as "-alpine", same number of version parts).

To stay on a version line, add a constraint to the service in the compose file:

    services:
      influxdb:
        image: influxdb:1.8.10
        x-update-constraint: "1.x"      # or ">=1.8,<2", "1.11.x", "ignore"

A label `update-checker.constraint: "1.x"` works too, if you prefer labels.

For a service built from a Dockerfile (`build:`), the image checked is the one
in the FROM line of its last stage, with ARG defaults and the build's args
filled in, and the drift check tells when the local build is not on the
registry's current image of that tag. --no-build-base turns this off.

Each image is also scanned for known vulnerabilities with Trivy
(https://trivy.dev), and the suggested update is scanned too, so you can see
whether upgrading fixes them. --no-security turns this off.

The running containers are compared with the compose file too (the drift
check): services that are missing or stopped, containers on another image or
on an older pull of their tag than the file says, tags that changed on the
registry since they were pulled, and containers of services no longer in the
file. --no-drift turns this off.

For each image with an update, the releases since the tag in use are listed
with links, from the GitHub repository named by the image's
org.opencontainers.image.source label or by `x-release-notes: <URL>` on the
service (set GITHUB_TOKEN for a higher API rate limit). --no-release-notes
turns this off.

For PostgreSQL and PHP images (including images whose tag names their PHP
version, such as wordpress:php8.5-fpm-alpine), the report gives the end of life
of the version in use (from https://endoflife.date), and alerts when it is less
than a year away (--eol-warning-days), so a constraint doesn't hold an image on
a version that is about to lose support. --no-eol turns this off.

With --email, the report is also sent by email through an SMTP server (such as
Mailgun's) when there is something to act on: see "Email reports" in the README.

Usage:
    python compose_updates.py [docker-compose.yml ...] [--json] [--all]
                              [--no-security] [--trivy-container NAME | --no-trivy-container]
                              [--severity HIGH,CRITICAL] [--no-drift] [--no-registry-digest]
                              [--no-release-notes] [--release-notes-excerpt [LINES]]
                              [--no-eol] [--eol-warning-days DAYS] [--no-build-base]
                              [--no-color] [--email | --email-always] [--hostname NAME]

With no file, it uses a compose file in the current directory, else
~/docker-compose.yml.

Exit codes: 0 = everything up to date, 1 = updates available, 2 = errors only,
3 = known vulnerabilities found, 4 = the running containers differ from the file,
5 = the email report could not be sent, 6 = a version is at or near its end of life.
Requires PyYAML (pip install pyyaml). The security scan runs Trivy inside the
running container named "trivy" (a compose service, see the README). With
--no-trivy-container, it uses Trivy if it is installed, else runs it with
Docker, and is skipped with a warning when neither is available. Everything
else is standard library.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import os
import re
import shutil
import smtplib
import socket
import ssl
import subprocess
import sys
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")

DOCKER_HUB = "docker.io"
DOCKER_HUB_API = "registry-1.docker.io"
USER_AGENT = "compose-updates/1.0"
TIMEOUT = 20

# Used when no file is given: the first one found in the current directory,
# else the compose file in the home directory.
DEFAULT_FILES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")
HOME_DEFAULT = Path("~/docker-compose.yml")

# ---------------------------------------------------------------- compose file

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def load_env(compose_path: Path) -> dict[str, str]:
    """Environment used for ${VAR} interpolation: .env next to the file, then the shell."""
    env: dict[str, str] = {}
    dotenv = compose_path.parent / ".env"
    if dotenv.is_file():
        for line in dotenv.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            env[key.strip()] = val.strip().strip("'\"")
    env.update(os.environ)
    return env


def interpolate(value: str, env: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        name = m.group(1) or m.group(4)
        op, default = m.group(2), m.group(3) or ""
        val = env.get(name)
        if op == ":-" and not val:
            return default
        if op == "-" and val is None:
            return default
        return val or ""
    return _VAR.sub(repl, value.replace("$$", "\0")).replace("\0", "$")


CONSTRAINT_KEY = "x-update-constraint"
CONSTRAINT_LABEL = "update-checker.constraint"


def service_constraint(svc: dict) -> str | None:
    """Constraint from the `x-update-constraint` key, or from the label of the same idea."""
    if svc.get(CONSTRAINT_KEY) is not None:
        return str(svc[CONSTRAINT_KEY])
    value = service_labels(svc).get(CONSTRAINT_LABEL)
    return str(value) if value is not None else None


NOTES_KEY = "x-release-notes"
NOTES_LABEL = "update-checker.release-notes"


def service_labels(svc: dict) -> dict:
    labels = svc.get("labels") or {}
    if isinstance(labels, list):  # ["key=value", ...] form
        labels = dict(item.split("=", 1) for item in labels if "=" in item)
    return labels


def service_notes(svc: dict) -> str | None:
    """Where the release notes are, from `x-release-notes` or its label: a URL, or "none"."""
    value = svc.get(NOTES_KEY)
    if value is None:
        value = service_labels(svc).get(NOTES_LABEL)
    return str(value).strip() if value is not None else None


@dataclass
class ServiceImage:
    service: str
    image: str
    constraint: str | None = None
    notes: str | None = None  # release notes override
    dockerfile: str | None = None   # for a service with `build:`, the Dockerfile `image` comes from
    built_image: str | None = None  # and the `image:` its build is tagged with, if any
    error: str | None = None        # why the base image of a build could not be found


def images_from_compose(path: Path, build_base: bool = True) -> list[ServiceImage]:
    """The image of each service; for a service built from a Dockerfile, the image it builds on."""
    data = yaml.safe_load(path.read_text()) or {}
    env = load_env(path)
    out = []
    for name, svc in (data.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        image = interpolate(svc["image"], env) if isinstance(svc.get("image"), str) else None
        if build_base and svc.get("build") is not None:
            si = ServiceImage(name, "", service_constraint(svc), service_notes(svc), built_image=image)
            try:
                si.image, si.dockerfile = build_base_image(path, svc["build"], env)
            except BuildError as e:
                si.error, si.dockerfile = str(e), e.dockerfile
            out.append(si)
        elif image:
            out.append(ServiceImage(name, image, service_constraint(svc), service_notes(svc)))
    return out

# ---------------------------------------------------------------- base images of builds
#
# A service with `build:` runs an image built from a Dockerfile, which has no
# upstream tags of its own. What can go out of date is the image it builds on:
# the `FROM` of the Dockerfile's last stage, followed through the names of
# earlier stages, with `ARG` defaults and the build's `args` filled in. That
# base image gets the same checks as any other: newer tags, end of life and
# vulnerabilities, and the drift check tells when the registry has a newer
# image under its tag than the one the local build is based on.


class BuildError(Exception):
    def __init__(self, message: str, dockerfile: str | None = None) -> None:
        super().__init__(message)
        self.dockerfile = dockerfile


_ARG_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    """(INSTRUCTION, arguments) of a Dockerfile, with comments and line continuations handled.

    Only what comes before the arguments matters here, so heredocs are not parsed:
    their lines don't start with FROM or ARG in practice."""
    out: list[tuple[str, str]] = []
    escape = "\\"
    lines = text.splitlines()
    m = re.match(r"\s*#\s*escape\s*=\s*(\S)", lines[0]) if lines else None
    if m:
        escape = m.group(1)
    current = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            continue  # comments, also inside continued instructions
        if stripped.endswith(escape):
            current += stripped[:-1] + " "
            continue
        current += stripped
        if current.strip():
            parts = current.strip().split(None, 1)
            out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        current = ""
    if current.strip():
        parts = current.strip().split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return out


def expand_args(value: str, args: dict[str, str | None], where: str) -> str:
    def repl(m: re.Match) -> str:
        name = m.group(1) or m.group(4)
        op, word = m.group(2), m.group(3) or ""
        val = args.get(name)
        if op == ":-":
            return val or word
        if op == "-":
            return word if val is None else val
        if op == ":+":
            return word if val else ""
        if op == "+":
            return "" if val is None else word
        if val is None:
            raise BuildError(f"{where} uses ${name}, which has no value")
        return val
    return _ARG_REF.sub(repl, value)


def base_from_dockerfile(text: str, build_args: dict[str, str | None], where: str = "FROM") -> str | None:
    """The image the last stage of a Dockerfile builds on, or None for `FROM scratch`."""
    args: dict[str, str | None] = {}  # global ARGs, declared before the first FROM
    stages: dict[str, str | None] = {}  # stage name -> its base image
    base: str | None = None
    seen_from = False
    for instr, rest in dockerfile_instructions(text):
        if instr == "ARG" and not seen_from:
            for decl in rest.split():
                key, _, default = decl.partition("=")
                default = default.strip("\"'") if "=" in decl else None
                args[key] = build_args[key] if build_args.get(key) is not None else default
        elif instr == "FROM":
            seen_from = True
            words = [w for w in rest.split() if not w.startswith("--")]  # --platform=...
            if not words:
                raise BuildError(f"{where}: FROM without an image")
            ref = expand_args(words[0], args, where)
            if ref.lower() in stages:  # FROM an earlier stage: its base
                base = stages[ref.lower()]
            else:
                base = None if ref.lower() == "scratch" else ref
            if len(words) >= 3 and words[1].upper() == "AS":
                stages[words[2].lower()] = base
    if not seen_from:
        raise BuildError(f"{where} has no FROM")
    return base


def build_base_image(compose_path: Path, build, env: dict[str, str]) -> tuple[str, str]:
    """(base image, Dockerfile) of a service's `build:` section."""
    spec = {"context": build} if isinstance(build, str) else dict(build or {})
    context = interpolate(str(spec.get("context") or "."), env)
    if re.match(r"^(https?://|git@|github\.com/)|\.git(#|$)", context):
        raise BuildError(f"the build context {context} is remote, its Dockerfile can't be read", context)
    root = (compose_path.parent / context).resolve()
    args: dict[str, str | None] = {}
    raw = spec.get("args") or {}
    items = raw.items() if isinstance(raw, dict) else (
        (a.split("=", 1) + [None])[:2] if "=" in a else (a, None) for a in map(str, raw))
    for key, val in items:
        # `args: [KEY]` or `KEY:` with no value takes it from the environment, like Compose.
        args[str(key)] = interpolate(str(val), env) if val is not None else env.get(str(key))
    if isinstance(spec.get("dockerfile_inline"), str):
        where = "the inline Dockerfile"
        text = interpolate(spec["dockerfile_inline"], env)
    else:
        dockerfile = root / interpolate(str(spec.get("dockerfile") or "Dockerfile"), env)
        where = str(dockerfile)
        try:
            text = dockerfile.read_text()
        except OSError as e:
            raise BuildError(f"could not read {dockerfile}: {e.strerror or e}", where) from None
    try:
        base = base_from_dockerfile(text, args, where)
    except BuildError as e:
        e.dockerfile = where
        raise
    if base is None:
        raise BuildError(f"{where} builds FROM scratch, there is no base image to check", where)
    if "$" in base:
        raise BuildError(f"{where}: could not resolve the base image {base}", where)
    return base, where

# ---------------------------------------------------------------- image refs


@dataclass
class ImageRef:
    original: str
    registry: str
    repository: str
    tag: str
    digest: str | None = None

    @property
    def api_host(self) -> str:
        return DOCKER_HUB_API if self.registry == DOCKER_HUB else self.registry


def parse_image(ref: str) -> ImageRef:
    original = ref
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    name, tag = ref, "latest"
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = ref.rsplit(":", 1)
    parts = name.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repo = parts
    else:
        registry, repo = DOCKER_HUB, name
    if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        registry = DOCKER_HUB
        if "/" not in repo:
            repo = f"library/{repo}"
    return ImageRef(original, registry, repo, tag, digest)

# ---------------------------------------------------------------- registry API


def docker_credentials(registry: str) -> str | None:
    """Basic-auth string from ~/.docker/config.json, if present (helps rate limits)."""
    cfg = Path(os.environ.get("DOCKER_CONFIG", Path.home() / ".docker")) / "config.json"
    try:
        auths = json.loads(cfg.read_text()).get("auths", {})
    except (OSError, ValueError):
        return None
    keys = [registry, f"https://{registry}"]
    if registry == DOCKER_HUB:
        keys += ["https://index.docker.io/v1/", "index.docker.io"]
    for k in keys:
        if auths.get(k, {}).get("auth"):
            return auths[k]["auth"]
    return None


# Multi-platform indexes first: that is the digest `docker pull` records.
MANIFEST_TYPES = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))


class Registry:
    def __init__(self) -> None:
        self.tokens: dict[tuple[str, str], str] = {}
        self._layers: dict[tuple, list[str]] = {}

    def _request(self, url: str, headers: dict[str, str], method: str = "GET"):
        headers = dict(headers)
        auth = headers.pop("Authorization", None)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers}, method=method)
        if auth:  # not sent on to a redirect, such as a blob storage URL that has its own signature
            req.add_unredirected_header("Authorization", auth)
        return urllib.request.urlopen(req, timeout=TIMEOUT)

    def _token(self, image: ImageRef, challenge: str) -> str:
        key = (image.api_host, image.repository)
        if key in self.tokens:
            return self.tokens[key]
        scheme, _, params = challenge.partition(" ")
        fields = dict(re.findall(r'(\w+)="([^"]*)"', params))
        if scheme.lower() == "basic":
            creds = docker_credentials(image.registry)
            if not creds:
                raise RuntimeError("registry needs credentials (docker login)")
            token = "Basic " + creds
        else:
            query = {"service": fields.get("service", "")}
            query["scope"] = f"repository:{image.repository}:pull"
            url = fields["realm"] + "?" + urllib.parse.urlencode(query)
            headers = {}
            creds = docker_credentials(image.registry)
            if creds:
                headers["Authorization"] = "Basic " + creds
            with self._request(url, headers) as resp:
                body = json.load(resp)
            token = "Bearer " + (body.get("token") or body.get("access_token"))
        self.tokens[key] = token
        return token

    def _get(self, image: ImageRef, url: str, headers: dict[str, str] | None = None, method: str = "GET"):
        key = (image.api_host, image.repository)
        headers = dict(headers or {})
        auth = {"Authorization": self.tokens[key]} if key in self.tokens else {}
        try:
            return self._request(url, {**headers, **auth}, method)
        except urllib.error.HTTPError as e:
            if e.code != 401 or key in self.tokens:
                raise
            challenge = e.headers.get("WWW-Authenticate", "")
            return self._request(url, {**headers, "Authorization": self._token(image, challenge)}, method)

    def manifest_digest(self, image: ImageRef) -> str:
        """Digest the registry serves for the image's tag (a HEAD request, free of Docker Hub's pull limit)."""
        url = f"https://{image.api_host}/v2/{image.repository}/manifests/{image.tag}"
        with self._get(image, url, {"Accept": MANIFEST_TYPES}, method="HEAD") as resp:
            digest = resp.headers.get("Docker-Content-Digest")
        if not digest:
            raise RuntimeError("registry did not return a digest")
        return digest

    def _json(self, image: ImageRef, path: str, accept: str | None = None) -> dict:
        url = f"https://{image.api_host}/v2/{image.repository}/{path}"
        with self._get(image, url, {"Accept": accept} if accept else None) as resp:
            return json.load(resp)

    def _config(self, image: ImageRef, platform: tuple[str, str, str] = ("linux", "amd64", ""),
                strict: bool = False) -> tuple[dict, dict]:
        """(annotations, config) of the image's tag, read from its manifest and config (no layers pulled).

        For a multi-platform image, the platform (os, architecture, variant) is read; unless
        strict, another real platform is read when the image doesn't have it."""
        found: dict[str, str] = {}
        manifest = self._json(image, f"manifests/{image.tag}", MANIFEST_TYPES)
        found.update(manifest.get("annotations") or {})
        if "manifests" in manifest:  # an index: pick one platform
            entries = [m for m in manifest["manifests"]
                       if (m.get("platform") or {}).get("os") not in (None, "unknown")]

            def distance(m: dict) -> tuple[bool, bool]:
                p = m["platform"]
                return ((p.get("os"), p.get("architecture")) != platform[:2],
                        bool(platform[2]) and p.get("variant", "") != platform[2])
            entries.sort(key=distance)
            if not entries or (strict and distance(entries[0])[0]):
                if strict:
                    raise RuntimeError(f"{image.original} has no {'/'.join(x for x in platform if x)} image")
                return found, {}
            manifest = self._json(image, f"manifests/{entries[0]['digest']}", MANIFEST_TYPES)
            found.update(manifest.get("annotations") or {})
        digest = (manifest.get("config") or {}).get("digest")
        return found, (self._json(image, f"blobs/{digest}") if digest else {})

    def labels(self, image: ImageRef) -> dict[str, str]:
        """Labels and annotations of the image's tag; for a multi-platform image, of linux/amd64 if it has it."""
        found, config = self._config(image)
        found.update((config.get("config") or {}).get("Labels") or {})
        return found

    def layers(self, image: ImageRef, platform: tuple[str, str, str]) -> list[str]:
        """The layers (diff IDs, as `docker image inspect` lists them) of the tag, for that platform."""
        key = (image.api_host, image.repository, image.tag, platform)
        if key not in self._layers:
            _, config = self._config(image, platform, strict=True)
            layers = (config.get("rootfs") or {}).get("diff_ids")
            if not layers:
                raise RuntimeError(f"no layers listed in the config of {image.original}")
            self._layers[key] = layers
        return self._layers[key]

    def list_tags(self, image: ImageRef) -> list[str]:
        base = f"https://{image.api_host}"
        url = f"{base}/v2/{image.repository}/tags/list?n=1000"
        tags: list[str] = []
        for _ in range(200):  # safety cap on pagination
            with self._get(image, url) as resp:
                tags += json.load(resp).get("tags") or []
                link = resp.headers.get("Link")
            m = re.search(r"<([^>]+)>", link or "")
            if not m:
                break
            url = urllib.parse.urljoin(base, m.group(1))
        return tags

# ---------------------------------------------------------------- versions

# The prefix is letters, in words joined by - or _ ("v", "alpine-", "cli-php"), and may end with one.
_TAG = re.compile(r"^(?P<prefix>(?:[A-Za-z]+[-_])*?[A-Za-z]*?[-_]?)(?P<ver>\d+(?:\.\d+)*)(?P<suffix>.*)$")


@dataclass(order=True)
class Version:
    nums: tuple[int, ...]
    tag: str = field(compare=False)
    prefix: str = field(compare=False)
    suffix: str = field(compare=False)

    @property
    def shape(self) -> tuple:
        # Suffix digits are normalised so "-alpine3.19" matches "-alpine3.20".
        return (self.prefix, len(self.nums), re.sub(r"\d+", "N", self.suffix))


def parse_version(tag: str) -> Version | None:
    m = _TAG.match(tag)
    if not m:
        return None
    nums = tuple(int(x) for x in m.group("ver").split("."))
    return Version(nums, tag, m.group("prefix"), m.group("suffix"))


def is_prerelease(v: Version) -> bool:
    return bool(re.search(r"(alpha|beta|rc|dev|pre|preview|nightly|snapshot|test)", v.suffix, re.I))


# ---------------------------------------------------------------- constraints
#
# A constraint is a comma-separated list of conditions; all must hold:
#   "1.x" / "1.*" / "1"   -> same major version 1      "1.8.x" -> stays on 1.8
#   "<2", "<=1.11", ">=1.8", "==1.8", "!=1.9"        e.g. ">=1.8,<2"
#   "ignore"                                         -> do not check this image
# Versions compare by their numbers only, so "v2" and "2" mean the same.

_COND = re.compile(r"^(<=|>=|==|!=|<|>|=)?\s*v?(\d+(?:\.\d+)*)((?:\.[x*])*)$", re.I)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def make_constraint(text: str):
    checks = []
    for part in filter(None, (p.strip() for p in text.split(","))):
        m = _COND.match(part)
        if not m:
            raise ValueError(f"cannot read constraint '{part}'")
        op, ver, wild = m.group(1), tuple(int(x) for x in m.group(2).split(".")), m.group(3)
        if op in (None, "="):  # "1.x", "1", "1.8.*": prefix match
            checks.append(lambda nums, v=ver: nums[:len(v)] == v)
            continue
        if wild:
            raise ValueError(f"wildcards only work without an operator: '{part}'")
        ops = {"<": lambda c: c < 0, "<=": lambda c: c <= 0, ">": lambda c: c > 0,
               ">=": lambda c: c >= 0, "==": lambda c: c == 0, "!=": lambda c: c != 0}[op]
        checks.append(lambda nums, v=ver, f=ops: f(_cmp(nums, v)))
    return lambda nums: all(c(nums) for c in checks)


@dataclass
class Result:
    service: str
    image: str
    current: str
    status: str            # up-to-date | update | skipped | error
    newest: str | None = None
    same_major: str | None = None
    newer: list[str] = field(default_factory=list)  # all newer tags allowed, oldest first
    note: str = ""
    constraint: str | None = None
    vulns: VulnReport | None = None        # current tag, when scanned
    vulns_after: VulnReport | None = None  # tag suggested in `newest`
    security_note: str = ""
    drift: list[str] = field(default_factory=list)  # how the running containers differ from the file
    drift_note: str = ""
    source: str | None = None              # where the release notes come from (a repository or page URL)
    release_notes: list[Release] = field(default_factory=list)  # releases after `current` up to `newest`
    release_notes_note: str = ""
    eol: EolInfo | None = None             # end of life of the version in use, for products that have one
    dockerfile: str | None = None          # set when `image` is the base image of the service's build


def check(service: str, image_str: str, reg: Registry, constraint: str | None = None) -> Result:
    image = parse_image(image_str)
    if constraint and constraint.strip().lower() == "ignore":
        return Result(service, image_str, image.tag, "skipped", note="ignored by constraint")
    try:
        allowed = make_constraint(constraint) if constraint else (lambda nums: True)
    except ValueError as e:
        return Result(service, image_str, image.tag, "error", note=str(e))
    current = parse_version(image.tag)
    if current is None:
        return Result(service, image_str, image.tag, "skipped",
                      note=f"'{image.tag}' is not a version tag; pin a version to track updates")
    try:
        tags = reg.list_tags(image)
    except Exception as e:  # noqa: BLE001
        return Result(service, image_str, image.tag, "error", note=str(e))

    pre = is_prerelease(current)
    same_shape = []
    for t in tags:
        v = parse_version(t)
        if v and v.shape == current.shape and (pre or not is_prerelease(v)):
            same_shape.append(v)
    newer = sorted(v for v in same_shape if v.nums > current.nums and allowed(v.nums))
    if not newer:
        return Result(service, image_str, image.tag, "up-to-date")
    newest = newer[-1]
    same_major = [v for v in newer if v.nums[0] == current.nums[0]]
    return Result(service, image_str, image.tag, "update", newest=newest.tag,
                  same_major=same_major[-1].tag if same_major else None, newer=[v.tag for v in newer])

# ---------------------------------------------------------------- security
#
# Vulnerabilities come from Trivy, which reads the image layers (from the local
# Docker daemon if the image is there, else from the registry) and matches the
# OS packages and language dependencies it finds against its vulnerability
# database. Counts are unique vulnerability ids, each at its highest severity.

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SCAN_TIMEOUT = 900

# When Trivy is not installed, it runs from its official image. Its database
# is kept in a named volume so it is downloaded once, not on every run.
TRIVY_IMAGE = os.environ.get("TRIVY_IMAGE", "aquasec/trivy:latest")
TRIVY_CACHE_VOLUME = "compose-updates-trivy-cache"
# By default, Trivy runs inside this container, a long-lived compose service
# (see the README). --no-trivy-container falls back to a local Trivy or Docker.
DEFAULT_TRIVY_CONTAINER = "trivy"
# Set through the environment so older Trivy versions, which lack these
# options, ignore them instead of failing.
TRIVY_ENV = {"TRIVY_SKIP_VERSION_CHECK": "true", "TRIVY_DISABLE_TELEMETRY": "true"}


def docker_socket() -> str | None:
    host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if host.startswith("unix://") and Path(host[len("unix://"):]).exists():
        return host[len("unix://"):]
    return None


def trivy_in_container(name: str) -> tuple[list[str], str]:
    """Run Trivy inside an existing container, e.g. a service of your compose file.

    The container brings its own network, cache and Docker socket, so the
    checker needs nothing but `docker exec`.
    """
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("Docker is needed to use a Trivy container")
    proc = subprocess.run([docker, "inspect", "-f", "{{.State.Running}}", name],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        err = proc.stderr.strip().splitlines()
        if err and "no such" not in err[-1].lower():
            raise RuntimeError(err[-1])
        raise RuntimeError(f"no container named '{name}'")
    if proc.stdout.strip() != "true":
        raise RuntimeError(f"container '{name}' is not running")
    cmd = [docker, "exec"]
    for key, val in TRIVY_ENV.items():
        cmd += ["-e", f"{key}={val}"]
    return cmd + [name, "trivy"], f"Trivy in container {name}"


def trivy_command() -> tuple[list[str], str] | None:
    """How to run Trivy: a local install if there is one, else Docker.

    Returns the command prefix and a short description, or None if neither works.
    """
    local = os.environ.get("TRIVY") or shutil.which("trivy")
    if local:
        return [local], f"Trivy at {local}"
    docker = shutil.which("docker")
    if not docker:
        return None
    cmd = [docker, "run", "--rm", "-v", f"{TRIVY_CACHE_VOLUME}:/root/.cache"]
    sock = docker_socket()
    if sock:  # lets Trivy scan images that are already pulled, without downloading them again
        cmd += ["-v", f"{sock}:/var/run/docker.sock"]
    for key, val in TRIVY_ENV.items():
        cmd += ["-e", f"{key}={val}"]
    return cmd + [TRIVY_IMAGE], f"Trivy in Docker ({TRIVY_IMAGE})"


@dataclass
class VulnReport:
    counts: dict[str, int]   # unique vulnerability ids per severity
    fixable: int             # ids for which a fixed package version exists
    critical_ids: list[str]  # a few critical ids, for reference

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def summary(self) -> str:
        if not self.total:
            return "none known"
        parts = [f"{n} {sev.lower()}" for sev, n in self.counts.items() if n]
        return ", ".join(parts) + f" ({self.fixable} fixable)"

    def short(self) -> str:
        return " ".join(f"{n}{sev[0]}" for sev, n in self.counts.items() if n) or "0"


def parse_trivy(report: dict, severities: list[str]) -> VulnReport:
    worst: dict[str, str] = {}
    fixable: set[str] = set()
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vid, sev = v.get("VulnerabilityID"), (v.get("Severity") or "UNKNOWN").upper()
            if not vid or sev not in severities:
                continue
            if vid not in worst or SEVERITIES.index(sev) < SEVERITIES.index(worst[vid]):
                worst[vid] = sev
            if v.get("FixedVersion"):
                fixable.add(vid)
    counts = {sev: sum(1 for s in worst.values() if s == sev) for sev in SEVERITIES if sev in severities}
    critical = sorted(vid for vid, s in worst.items() if s == "CRITICAL")
    return VulnReport(counts, len(fixable), critical[:5])


class Scanner:
    def __init__(self, trivy: list[str], severities: list[str]) -> None:
        self.trivy = trivy
        self.severities = severities
        self.cache: dict[str, VulnReport] = {}

    def scan(self, image: str) -> VulnReport:
        if image in self.cache:
            return self.cache[image]
        cmd = [*self.trivy, "image", "--quiet", "--format", "json", "--scanners", "vuln",
               "--severity", ",".join(self.severities), image]
        env = {**TRIVY_ENV, **os.environ}
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT, env=env)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"trivy scan of {image} timed out") from None
        if proc.returncode != 0:
            lines = [ln.strip(" \t*") for ln in proc.stderr.splitlines() if ln.strip()]
            raise RuntimeError(f"trivy failed on {image}: {lines[-1] if lines else 'exit ' + str(proc.returncode)}")
        report = parse_trivy(json.loads(proc.stdout or "{}"), self.severities)
        self.cache[image] = report
        return report


def with_tag(image_str: str, tag: str) -> str:
    """The same image reference with another tag (and no digest)."""
    ref = image_str.split("@", 1)[0]
    if ":" in ref.rsplit("/", 1)[-1]:
        ref = ref.rsplit(":", 1)[0]
    return f"{ref}:{tag}"


def add_security(r: Result, scanner: Scanner) -> None:
    """Scan the current image and, if it has findings and an update exists, the update."""
    if r.status == "skipped":  # ignored, or not a version tag such as "latest"
        return
    try:
        r.vulns = scanner.scan(r.image)
        if r.vulns.total and r.newest:
            r.vulns_after = scanner.scan(with_tag(r.image, r.newest))
    except Exception as e:  # noqa: BLE001
        r.security_note = str(e)


def security_cell(r: Result) -> str:
    if r.security_note:
        return f"scan failed: {r.security_note}"
    if r.vulns is None:
        return ""
    text = r.vulns.summary()
    if r.vulns_after is not None:
        text += f"; {r.newest}: {r.vulns_after.short()}"
    return text


def is_vulnerable(r: Result) -> bool:
    return bool(r.vulns and r.vulns.total)

# ---------------------------------------------------------------- drift
#
# Drift is when the containers that run differ from what the compose file says:
# a service that was never started or has stopped, a container still on the
# image of an older compose file (edited, but no `docker compose up -d` since),
# a container on an older pull of its tag (pulled, but not recreated), a tag
# that changed on the registry since it was pulled, or a container whose
# service is no longer in the file. Containers are found by the labels Docker
# Compose puts on them, so no container names need to be configured.

LABEL = "com.docker.compose."


def compose_project_name(path: Path, data: dict) -> str:
    """The project name `docker compose` would use for this file."""
    env = load_env(path)
    name = os.environ.get("COMPOSE_PROJECT_NAME") or data.get("name") or path.resolve().parent.name
    return re.sub(r"[^a-z0-9_-]", "", interpolate(str(name), env).lower())


def same_image(a: ImageRef, b: ImageRef) -> bool:
    return (a.registry, a.repository, a.tag, a.digest) == (b.registry, b.repository, b.tag, b.digest)


@dataclass
class Container:
    name: str
    service: str
    running: bool
    status: str
    image_ref: str   # the image as written when the container was created
    image_id: str    # the image it actually runs

    @classmethod
    def from_inspect(cls, c: dict) -> Container:
        labels = c.get("Config", {}).get("Labels") or {}
        state = c.get("State") or {}
        return cls(c.get("Name", "").lstrip("/"), labels.get(LABEL + "service", ""),
                   bool(state.get("Running")), state.get("Status", "unknown"),
                   c.get("Config", {}).get("Image", ""), c.get("Image", ""))


class Docker:
    """The containers and images of the local Docker daemon, through the docker CLI."""

    def __init__(self, docker: str) -> None:
        self.docker = docker
        self._containers: list[dict] | None = None
        self._images: dict[str, dict | None] = {}

    def _run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        proc = subprocess.run([self.docker, *args], capture_output=True, text=True, timeout=120)
        if check and proc.returncode != 0:
            err = [ln for ln in proc.stderr.splitlines() if ln.strip()]
            raise RuntimeError(err[-1] if err else f"docker {args[0]} failed")
        return proc

    def compose_containers(self) -> list[dict]:
        """Every container created by Docker Compose, as `docker inspect` shows it."""
        if self._containers is None:
            ids = self._run("ps", "-a", "-q", "--no-trunc", "--filter", f"label={LABEL}service").stdout.split()
            self._containers = json.loads(self._run("inspect", *ids).stdout) if ids else []
        return self._containers

    def project_containers(self, path: Path, project: str) -> list[dict]:
        """Containers of this compose file: listed in its config_files label, or in its project."""
        target = path.resolve()
        out = []
        for c in self.compose_containers():
            labels = c.get("Config", {}).get("Labels") or {}
            if labels.get(LABEL + "oneoff", "False").lower() == "true":  # `docker compose run`
                continue
            files = [f for f in labels.get(LABEL + "project.config_files", "").split(",") if f]
            if labels.get(LABEL + "project") == project or any(Path(f).resolve() == target for f in files):
                out.append(c)
        return out

    def image(self, ref: str) -> dict | None:
        """`docker image inspect` of a local image, or None when it is not pulled."""
        if ref not in self._images:
            proc = self._run("image", "inspect", ref, check=False)
            self._images[ref] = json.loads(proc.stdout)[0] if proc.returncode == 0 and proc.stdout.strip() else None
        return self._images[ref]


@dataclass
class ProjectDrift:
    project: str
    containers: list[Container]
    orphans: list[Container]


def load_project(docker: Docker, path: Path) -> ProjectDrift:
    data = yaml.safe_load(path.read_text()) or {}
    project = compose_project_name(path, data)
    services = set((data.get("services") or {}).keys())
    containers = [Container.from_inspect(c) for c in docker.project_containers(path, project)]
    containers.sort(key=lambda c: c.name)
    return ProjectDrift(project, [c for c in containers if c.service in services],
                        [c for c in containers if c.service not in services])


def add_drift(r: Result, proj: ProjectDrift, docker: Docker, reg: Registry, check_registry: bool) -> None:
    """Compare the containers of r.service with the compose file."""
    mine = [c for c in proj.containers if c.service == r.service]
    if not mine:
        r.drift.append("no container, the service was never started")
        return
    want = parse_image(r.image)
    local = docker.image(r.image)
    for c in mine:
        who = f"{c.name}: " if len(mine) > 1 else ""
        if not c.running:
            r.drift.append(f"{who}container is {c.status}")
        # Some Compose versions record the image ID instead of its name.
        named = c.image_ref and not c.image_ref.startswith("sha256:")
        if named and not same_image(parse_image(c.image_ref), want):
            r.drift.append(f"{who}runs {c.image_ref}, the compose file has {r.image}")
        elif local and c.image_id and c.image_id != local.get("Id"):
            r.drift.append(f"{who}runs an older pull of {want.tag}, recreate it")
    if not check_registry or not local or want.digest:
        return
    pulled = [d.split("@", 1)[1] for d in local.get("RepoDigests") or []
              if "@" in d and same_image(parse_image(d.split("@", 1)[0]), parse_image(f"{want.registry}/{want.repository}"))]
    if not pulled:  # built or loaded locally, nothing to compare with
        return
    try:
        remote = reg.manifest_digest(want)
    except Exception as e:  # noqa: BLE001
        r.drift_note = f"registry digest check failed: {e}"
        return
    if remote not in pulled:
        r.drift.append(f"the registry has a newer {want.tag} image than the one pulled")


def built_image_names(project: str, service: str, image: str | None) -> list[str]:
    """The names Compose gives the image it builds for a service: its `image:`, else project-service."""
    return [image] if image else [f"{project}-{service}", f"{project}_{service}"]  # Compose v2, v1


def add_build_drift(r: Result, built_image: str | None, proj: ProjectDrift, docker: Docker, reg: Registry,
                    check_registry: bool) -> None:
    """Compare the containers of a service built from a Dockerfile with its latest build and base image.

    The build is on the registry's current base image when its layers start with the base's
    layers, which holds whichever builder made it."""
    mine = [c for c in proj.containers if c.service == r.service]
    if not mine:
        r.drift.append("no container, the service was never started")
        return
    build = next(filter(None, (docker.image(n) for n in built_image_names(proj.project, r.service, built_image))), None)
    for c in mine:
        who = f"{c.name}: " if len(mine) > 1 else ""
        if not c.running:
            r.drift.append(f"{who}container is {c.status}")
        if build and c.image_id and c.image_id != build.get("Id"):
            r.drift.append(f"{who}runs an older build, recreate it")
    base = parse_image(r.image)
    if not check_registry or base.digest:  # a base pinned by digest can't change
        return
    if not build:  # check the build the container runs
        build = next(filter(None, (docker.image(c.image_id) for c in mine if c.image_id)), None)
    if not build:
        return
    platform = (build.get("Os") or "linux", build.get("Architecture") or "amd64", build.get("Variant") or "")
    try:
        base_layers = reg.layers(base, platform)
    except Exception as e:  # noqa: BLE001
        r.drift_note = f"registry check of the base image failed: {e}"
        return
    layers = (build.get("RootFS") or {}).get("Layers") or []
    if layers[:len(base_layers)] != base_layers:
        r.drift.append(f"not built on the registry's current {r.image}, rebuild it")


def drift_fix(r: Result) -> str:
    """The command that brings the service back in line."""
    if any(d.endswith(", rebuild it") for d in r.drift):
        return f"docker compose build --pull {r.service} && docker compose up -d {r.service}"
    if any("registry has a newer" in d for d in r.drift):
        return f"docker compose pull {r.service} && docker compose up -d {r.service}"
    return f"docker compose up -d {r.service}"

# ---------------------------------------------------------------- release notes
#
# For each image with an update, the releases between the tag in use and the
# suggested tag. The source repository comes from the compose file
# (`x-release-notes: https://github.com/owner/repo`, or the label
# `update-checker.release-notes`), else from the image's own
# `org.opencontainers.image.source` label, read from the registry without
# pulling the image. For a GitHub repository, its releases are listed from the
# GitHub API (set GITHUB_TOKEN for a higher rate limit); any other URL is shown
# as is.

SOURCE_LABELS = ("org.opencontainers.image.source", "org.label-schema.vcs-url", "org.opencontainers.image.url")
NOTES_OFF = ("none", "off", "false", "no", "ignore")
GITHUB_API = "https://api.github.com"
_GITHUB_REPO = re.compile(r"^(?:https?://|git@|ssh://git@|git://)?(?:www\.)?github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$", re.I)
_RELEASE_VERSION = re.compile(r"(?<![\d.])v?(\d+(?:\.\d+)*)")
MAX_RELEASES_SHOWN = 10

# Where the projects publish their notes, for images that have no source label
# or, like the Docker official images, one that points at their Dockerfiles.
# {version} makes one link per version, from the image's newer tags.
KNOWN_SOURCES = {
    "library/postgres": "https://www.postgresql.org/docs/release/{version}/",
    "library/php": "https://www.php.net/ChangeLog-{major}.php#{version}",
    "library/redis": "https://github.com/redis/redis",
    "library/valkey": "https://github.com/valkey-io/valkey",
    "library/influxdb": "https://github.com/influxdata/influxdb",
    "library/telegraf": "https://github.com/influxdata/telegraf",
    "library/chronograf": "https://github.com/influxdata/chronograf",
    "library/kapacitor": "https://github.com/influxdata/kapacitor",
    "library/nginx": "https://github.com/nginx/nginx",
    "library/traefik": "https://github.com/traefik/traefik",
    "library/caddy": "https://github.com/caddyserver/caddy",
    "library/node": "https://github.com/nodejs/node",
    "library/rabbitmq": "https://github.com/rabbitmq/rabbitmq-server",
    "library/nextcloud": "https://github.com/nextcloud/server",
    "library/ghost": "https://github.com/TryGhost/Ghost",
    "library/registry": "https://github.com/distribution/distribution",
    "library/elasticsearch": "https://github.com/elastic/elasticsearch",
    "library/kibana": "https://github.com/elastic/kibana",
    "library/logstash": "https://github.com/elastic/logstash",
    "library/eclipse-mosquitto": "https://github.com/eclipse-mosquitto/mosquitto",
    "grafana/loki": "https://github.com/grafana/loki",
    "grafana/promtail": "https://github.com/grafana/loki",
    "prom/prometheus": "https://github.com/prometheus/prometheus",
    "prom/alertmanager": "https://github.com/prometheus/alertmanager",
    "prom/node-exporter": "https://github.com/prometheus/node_exporter",
    "prom/blackbox-exporter": "https://github.com/prometheus/blackbox_exporter",
}


@dataclass
class Release:
    tag: str
    name: str
    url: str
    published: str = ""
    excerpt: list[str] = field(default_factory=list)


def github_repo(url: str) -> tuple[str, str] | None:
    m = _GITHUB_REPO.match(url.strip())
    return (m.group(1), m.group(2)) if m else None


def source_from_labels(labels: dict[str, str]) -> str | None:
    for key in SOURCE_LABELS:
        value = (labels.get(key) or "").strip()
        # image.url is often a home page: only trust it when it points at a repository.
        if value and (key != "org.opencontainers.image.url" or github_repo(value)):
            return value
    return None


def release_version(tag: str) -> tuple[int, ...] | None:
    """The version numbers in a release tag: "v1.8.10", "influxdb-v2.7.1", "n8n@1.2.3", "release-3.2".

    The last dotted number wins, so digits in a project name ("n8n", "k3s") are not taken for it."""
    found = [m.group(1) for m in _RELEASE_VERSION.finditer(tag)]
    dotted = [f for f in found if "." in f]
    pick = (dotted or found or [None])[-1]
    return tuple(int(x) for x in pick.split(".")) if pick else None


def in_range(nums: tuple[int, ...], current: tuple[int, ...], newest: tuple[int, ...]) -> bool:
    """After the tag in use and up to the suggested one. Tags may be shorter than release
    versions: on tag 7.4 every 7.4.x is already in use, and update 8.0 brings every 8.0.x."""
    return _cmp(nums[:len(current)], current) > 0 and _cmp(nums[:len(newest)], newest) <= 0


_MD_LINK = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_SKIP_LINE = re.compile(r"^(what'?s changed|changelog|release notes|full changelog\b.*|new contributors|"
                        r"v?\d+(\.\d+)*( \(\d{4}-\d\d-\d\d\))?)[:.]?$", re.I)


def excerpt(body: str | None, lines: int) -> list[str]:
    """The first changes in a release note, without its headings, title, date or links."""
    out = []
    for line in (body or "").splitlines():
        line = re.sub(r"<!--.*?-->|<[^>]+>", "", line).strip()
        if not line or line.startswith("#") or set(line) <= set("-=*_|: "):
            continue  # headings ("## 3.7.11 (date)", "### Bug Fixes"), rules, table borders
        line = _MD_LINK.sub(r"\1", line)                          # [text](url) -> text
        line = re.sub(r"\s*\((#\d+|[0-9a-f]{7,40})\)", "", line)   # (#123) (abc1234) references
        line = re.sub(r"\*\*|__|`", "", line)
        line = re.sub(r"\s+by @[\w-]+(\[bot\])? in https?://\S+$", "", line)  # GitHub's generated notes
        line = re.sub(r"^[*+-]\s+", "- ", line).strip()
        if not line or _SKIP_LINE.match(line.lstrip("- ")) or line.startswith("- @"):
            continue
        out.append(line if len(line) <= 120 else line[:117] + "...")
        if len(out) >= lines:
            break
    return out


class GitHub:
    def __init__(self, token: str | None = None) -> None:
        self.token = token if token is not None else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        self.cache: dict[tuple[str, str], list[dict]] = {}
        self.blocked = ""  # set once the rate limit is hit, so the rest is skipped quickly

    def _get(self, url: str) -> list[dict]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and (e.headers.get("X-RateLimit-Remaining") == "0" or e.code == 429):
                self.blocked = "GitHub API rate limit reached" + ("" if self.token else "; set GITHUB_TOKEN to raise it")
                raise RuntimeError(self.blocked) from e
            if e.code == 404:
                raise RuntimeError("repository not found on GitHub") from e
            raise RuntimeError(f"GitHub API error {e.code}") from e

    def releases(self, owner: str, repo: str, since: tuple[int, ...]) -> list[dict]:
        """Published releases, newest first, reading pages until they go back to `since`."""
        key = (owner.lower(), repo.lower())
        if key in self.cache:
            return self.cache[key]
        if self.blocked:
            raise RuntimeError(self.blocked)
        out: list[dict] = []
        for page in range(1, 11):
            batch = self._get(f"{GITHUB_API}/repos/{owner}/{repo}/releases?per_page=100&page={page}")
            out += [rel for rel in batch if not rel.get("draft")]
            # Patch releases of older lines are mixed in, so stop only once a whole page is older.
            versions = [v for v in (release_version(rel.get("tag_name") or "") for rel in batch) if v]
            if len(batch) < 100 or (versions and all(_cmp(v[:len(since)], since) <= 0 for v in versions)):
                break
        self.cache[key] = out
        return out

    def tags(self, owner: str, repo: str) -> list[str]:
        """Git tag names, for a compare link when a project publishes no releases."""
        key = (owner.lower(), repo.lower(), "tags")
        if key not in self.cache:
            if self.blocked:
                raise RuntimeError(self.blocked)
            names: list[str] = []
            for page in range(1, 4):
                batch = self._get(f"{GITHUB_API}/repos/{owner}/{repo}/tags?per_page=100&page={page}")
                names += [t["name"] for t in batch]
                if len(batch) < 100:
                    break
            self.cache[key] = names
        return self.cache[key]


def numbers(v: Version) -> str:
    return ".".join(map(str, v.nums))


def template_notes(r: Result, template: str) -> None:
    """One link per newer version, from a URL with {version} or {major} in it."""
    seen = set()
    for tag in reversed(r.newer):
        v = parse_version(tag)
        if not v or numbers(v) in seen:
            continue
        seen.add(numbers(v))
        r.release_notes.append(Release(numbers(v), numbers(v), template.format(version=numbers(v), major=v.nums[0])))


def find_source(r: Result, override: str | None, reg: Registry) -> str | None:
    if override:
        return override
    image = parse_image(r.image)
    known = KNOWN_SOURCES.get(image.repository) if image.registry == DOCKER_HUB else None
    if known:
        return known
    labelled = None
    for tag in dict.fromkeys((r.newest, r.current)):  # the update's label, else the current one's
        labelled = source_from_labels(reg.labels(ImageRef(image.original, image.registry, image.repository, tag)))
        if labelled:
            break
    repo = github_repo(labelled or "")
    if repo and repo[0].lower() == "docker-library":
        # Official images point at their Dockerfiles, whose repository has no releases.
        r.release_notes_note = "official image, release notes unknown"
        return None
    if not labelled:
        r.release_notes_note = "the image doesn't say where its source is"
    return labelled


def add_release_notes(r: Result, override: str | None, reg: Registry, gh: GitHub, excerpt_lines: int = 0) -> None:
    """Find the source of an image with an update, and the releases since the tag in use."""
    if r.status != "update" or not r.newest:
        return
    if override and override.lower() in NOTES_OFF:
        return
    try:
        r.source = find_source(r, override, reg)
        if not r.source:
            r.release_notes_note += f" (set `{NOTES_KEY}: <URL>` on the service)"
            return
        if "{" in r.source:
            template_notes(r, r.source)
            r.source = r.source.split("{")[0]
            return
        repo = github_repo(r.source)
        if not repo:
            return  # not GitHub: the URL itself is where to look
        r.source = f"https://github.com/{repo[0]}/{repo[1]}"
        current, newest = parse_version(r.current), parse_version(r.newest)
        releases = gh.releases(*repo, since=current.nums)
    except Exception as e:  # noqa: BLE001
        r.release_notes_note = f"release notes not found: {e}"
        return
    pre = is_prerelease(current)
    seen = set()
    for rel in releases:
        nums = release_version(rel.get("tag_name") or "")
        if not nums or not in_range(nums, current.nums, newest.nums) or nums in seen:
            continue
        if not pre and (rel.get("prerelease") or re.search(
                r"(alpha|beta|rc|dev|pre|preview|nightly|snapshot)", rel.get("tag_name") or "", re.I)):
            continue
        seen.add(nums)
        r.release_notes.append(Release(rel["tag_name"], (rel.get("name") or "").strip() or rel["tag_name"],
                                       rel.get("html_url") or f"{r.source}/releases/tag/{rel['tag_name']}",
                                       (rel.get("published_at") or "")[:10], excerpt(rel.get("body"), excerpt_lines)))
    r.release_notes.sort(key=lambda rel: release_version(rel.tag), reverse=True)
    if not r.release_notes:
        r.release_notes_note = compare_link(r, gh, *repo, current, newest) or (
            f"no release notes on GitHub between {r.current} and {r.newest}, see {r.source}/releases")


def compare_link(r: Result, gh: GitHub, owner: str, repo: str, current: Version, newest: Version) -> str | None:
    """For a project with tags but no releases: the commits between the two versions."""
    try:
        tags = gh.tags(owner, repo)
    except Exception:  # noqa: BLE001
        return None

    def find(v: Version, like: str = "") -> str | None:
        exact = [t for t in tags if release_version(t) and _cmp(release_version(t), v.nums) == 0]
        prefix = re.split(r"\d", like, maxsplit=1)[0]
        return min(exact, key=lambda t: (not t.startswith(prefix), len(t))) if exact else None
    old = find(current)
    new = find(newest, old or "")
    if old and new:
        return f"no release notes on GitHub, changes: {r.source}/compare/{old}...{new}"
    return None

# ---------------------------------------------------------------- end of life
#
# Some images are a product with dated support: PostgreSQL supports each major
# version for five years, PHP each branch (8.4, 8.5, ...) for four. For those,
# the report gives the end of life of the version in use, and alerts when it is
# within --eol-warning-days (a year by default), so a constraint such as "16.x"
# doesn't hold an image on a version that is about to lose its security fixes.
# PHP is also found in the tags of images built on it, such as
# wordpress:6.9-php8.5-fpm or drupal:11-php8.4-apache. The dates come from
# https://endoflife.date; when it can't be reached, they are worked out from
# each project's policy (https://www.postgresql.org/support/versioning/,
# https://www.php.net/supported-versions.php).

ENDOFLIFE_API = "https://endoflife.date/api/{product}.json"
EOL_WARNING_DAYS = 365
EOL_ALERT = 6

# Repository (its last path part, on any registry) -> endoflife.date product.
EOL_PRODUCTS = {
    "postgres": "postgresql",       # postgres (official), */postgres
    "postgresql": "postgresql",     # bitnami/postgresql, ghcr.io/cloudnative-pg/postgresql
    "postgis": "postgresql",        # postgis/postgis:16-3.4
    "pgvector": "postgresql",       # pgvector/pgvector:pg16
    "timescaledb": "postgresql",    # timescale/timescaledb:2.17.2-pg16
    "timescaledb-ha": "postgresql",
    "php": "php",                   # php (official): 8.5-fpm-alpine
    "php-fpm": "php",               # bitnami/php-fpm
}
EOL_NAMES = {"postgresql": "PostgreSQL", "php": "PHP"}
EOL_LINE_WORDS = {"postgresql": "major", "php": "branch"}  # what a version line is called
# "php8.5" in the tag of an image built on PHP: wordpress:php8.5-fpm, wordpress:cli-php8.5, 6.9-php8.5-apache
_PHP_IN_TAG = re.compile(r"(?:^|[^a-z0-9])php-?(\d+)\.(\d+)(?![\d])")


@dataclass
class EolInfo:
    product: str          # endoflife.date name, e.g. "postgresql"
    cycle: str            # the version line in use, e.g. "16"
    eol: str | None       # ISO date, or None when unknown
    days: int | None      # days left (negative once past), None when unknown
    latest_cycle: str | None = None  # newest supported line, e.g. "18"
    estimated: bool = False          # worked out from the policy, endoflife.date was not reachable
    alert: bool = False              # past, or within the warning window
    constraint_holds: bool = False   # the update constraint keeps the image on this line
    tag_pins: str | None = None      # the part of the tag that fixes the line, which the update check doesn't move

    @property
    def name(self) -> str:
        return f"{EOL_NAMES.get(self.product, self.product)} {self.cycle}"


def eol_product(image: ImageRef) -> str | None:
    product = EOL_PRODUCTS.get(image.repository.rsplit("/", 1)[-1].lower())
    if product is None and _PHP_IN_TAG.search(image.tag.lower()):
        product = "php"
    return product


def php_cycle(tag: str, php_image: bool) -> str | None:
    """The PHP branch in a tag: "php8.5-fpm-alpine" or "6.9-php8.5-apache" -> "8.5", and for
    the php image itself also "8.5.1-fpm" -> "8.5". "8-fpm" names no branch."""
    tag = tag.lower()
    m = _PHP_IN_TAG.search(tag)
    if m is None and php_image:
        m = re.match(r"^v?(\d+)\.(\d+)(?![\d])", tag)
    return f"{m.group(1)}.{m.group(2)}" if m else None


def eol_cycle(product: str, image: ImageRef, tag: str) -> str | None:
    """The version line of `product` that an image tag is on, or None when the tag doesn't say."""
    if product == "postgresql":
        return postgres_cycle(tag)
    if product == "php":
        return php_cycle(tag, EOL_PRODUCTS.get(image.repository.rsplit("/", 1)[-1].lower()) == "php")
    return None


def postgres_cycle(tag: str) -> str | None:
    """The major version in a PostgreSQL image tag: "16.4-alpine" -> "16", "16-3.4" (PostGIS) -> "16",
    "pg16" or "2.17.2-pg16" -> "16", "9.6.24" -> "9.6" (before 10, the major had two numbers)."""
    tag = tag.lower()
    m = re.search(r"(?:^|[^a-z0-9])pg(\d+)(?![\d])", tag) or re.match(r"^pg(\d+)", tag)
    if m:
        return m.group(1)
    m = re.match(r"^v?(\d+)(?:\.(\d+))?", tag)
    if not m:
        return None
    major = int(m.group(1))
    if major < 10:
        return f"{major}.{m.group(2)}" if m.group(2) else None
    return str(major)


def postgres_policy_eol(cycle: str) -> str | None:
    """PostgreSQL's policy: a major is supported for five years, until the minor release of
    the second Thursday of November. Version N came out in N + 2007 (10 in 2017)."""
    if "." in cycle:
        return "2021-11-11" if cycle == "9.6" else None  # 9.6 was the last of the old scheme
    year = int(cycle) + 2007 + 5
    first = datetime(year, 11, 1)
    thursday = 1 + (3 - first.weekday()) % 7
    return f"{year}-11-{thursday + 7:02d}"


def php_policy_eol(cycle: str) -> str | None:
    """PHP's policy: since 8.1, a branch gets security fixes until the end of the fourth year
    after its release, and 8.N came out in late 2020 + N (8.5 in 2025, so until 2029-12-31)."""
    major, minor = (int(x) for x in cycle.split("."))
    if major == 8 and minor >= 1:
        return f"{2024 + minor}-12-31"
    return {"8.0": "2023-11-26", "7.4": "2022-11-28"}.get(cycle)


EOL_POLICIES = {"postgresql": postgres_policy_eol, "php": php_policy_eol}


class EndOfLife:
    def __init__(self, warning_days: int = EOL_WARNING_DAYS, today=None) -> None:
        self.warning_days = warning_days
        self.today = today or datetime.now().date()
        self.cache: dict[str, list[dict] | None] = {}
        self.failed: dict[str, str] = {}

    def cycles(self, product: str) -> list[dict] | None:
        """The product's version lines from endoflife.date, or None when it can't be reached."""
        if product not in self.cache:
            req = urllib.request.Request(ENDOFLIFE_API.format(product=product),
                                         headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    data = json.load(resp)
                if not isinstance(data, list):
                    raise ValueError("unexpected answer")
                self.cache[product] = data
            except (OSError, ValueError) as e:
                self.cache[product] = None
                self.failed[product] = str(getattr(e, "reason", None) or e)
        return self.cache[product]

    def lookup(self, product: str, cycle: str) -> EolInfo:
        cycles = self.cycles(product)
        estimated = cycles is None
        eol = latest = None
        if cycles is not None:
            row = next((c for c in cycles if str(c.get("cycle")) == cycle), None)
            value = row.get("eol") if row else None
            if isinstance(value, str):
                eol = value
            elif value is True:  # ended, no date given
                eol = "past"
            supported = [str(c["cycle"]) for c in cycles
                         if c.get("cycle") is not None and not self._ended(c.get("eol"))]
            latest = max(supported, key=lambda c: tuple(int(x) for x in re.findall(r"\d+", c)), default=None)
            if row is None:  # a line endoflife.date doesn't list (yet): fall back on the policy
                estimated = True
        if eol is None and estimated and product in EOL_POLICIES:
            eol = EOL_POLICIES[product](cycle)
        days = None
        if eol and eol != "past":
            days = (datetime.strptime(eol, "%Y-%m-%d").date() - self.today).days
        info = EolInfo(product, cycle, None if eol == "past" else eol, days, latest, estimated)
        info.alert = eol == "past" or (days is not None and days <= self.warning_days)
        return info

    def _ended(self, value) -> bool:
        if isinstance(value, bool):
            return value
        try:
            return datetime.strptime(str(value), "%Y-%m-%d").date() <= self.today
        except ValueError:
            return False


def add_eol(r: Result, eol: EndOfLife) -> None:
    if r.status == "orphan":
        return
    image = parse_image(r.image)
    product = eol_product(image)
    if not product:
        return
    cycle = eol_cycle(product, image, r.current)
    if cycle is None:
        return
    info = eol.lookup(product, cycle)
    # PHP after the image's own version (wordpress:6.9-php8.2-fpm): updates keep that part as is.
    v = parse_version(r.current)
    if product == "php" and eol_cycle(product, image, image.tag) and not (
            EOL_PRODUCTS.get(image.repository.rsplit("/", 1)[-1].lower()) == "php"
            or (v and v.prefix.lower().rstrip("-_").endswith("php"))):
        m = _PHP_IN_TAG.search(r.current.lower())
        info.tag_pins = m.group(0).lstrip("-_.@")
        r.eol = info
        return
    # Does the constraint stop the update check from moving past this line?
    if r.constraint and r.constraint.strip().lower() != "ignore" and info.latest_cycle != info.cycle:
        target = eol_cycle(product, image, r.newest) if r.newest else info.cycle
        info.constraint_holds = target == info.cycle
    r.eol = info


def eol_alert(r: Result) -> bool:
    return bool(r.eol and r.eol.alert)


def eol_text(info: EolInfo) -> str:
    approx = " (estimated)" if info.estimated else ""
    if info.days is None and info.eol is None:
        text = f"{info.name} has reached its end of life"
    elif info.days is None:
        text = f"{info.name}: end of life {info.eol}{approx}"
    elif info.days < 0:
        text = f"{info.name} reached its end of life on {info.eol}{approx}, {-info.days} days ago"
    elif info.alert:
        text = f"{info.name} reaches its end of life on {info.eol}{approx}, in {info.days} days"
    else:
        text = f"{info.name} is supported until {info.eol}{approx}"
    if info.latest_cycle and info.latest_cycle != info.cycle:
        text += f"; latest {EOL_LINE_WORDS.get(info.product, 'version')}: {info.latest_cycle}"
    return text

# ---------------------------------------------------------------- output
#
# Each image gets a mark so the state can be read at a glance: a green check
# when there is nothing to do, a yellow arrow when an update is available, a
# yellow "!" when the running containers differ from the file, a red cross for
# errors, and a grey dash for skipped images. Images with known vulnerabilities
# get a red cross in the vulnerability summary. Colors are
# used on a terminal only, and not when NO_COLOR is set (https://no-color.org).

GREEN, YELLOW, RED, GREY = "32", "33", "31", "90"
MARKS = {"ok": ("\u2714", "OK", GREEN), "update": ("\u2191", "UP", YELLOW), "drift": ("!", "!!", YELLOW),
         "bad": ("\u2718", "XX", RED), "skip": ("-", "--", GREY)}


class Style:
    def __init__(self, stream, color: bool | None = None) -> None:
        tty = hasattr(stream, "isatty") and stream.isatty()
        if color is None:
            color = tty and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
        self.color = color
        try:
            "\u2714\u2191\u2718".encode(getattr(stream, "encoding", None) or "ascii")
            self.unicode = True
        except (UnicodeEncodeError, LookupError):
            self.unicode = False

    def paint(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def mark(self, kind: str) -> str:
        uni, ascii_, code = MARKS[kind]
        return self.paint((uni if self.unicode else ascii_).ljust(2), code)


OUT = Style(sys.stdout)
ERR = Style(sys.stderr)


def mark_kind(r: Result) -> str:
    """What there is to do for an image: errors first, then drift, then updates.

    Vulnerabilities don't change this mark; they are marked in their own summary."""
    if r.status in ("error", "orphan"):
        return "bad"
    if r.drift:
        return "drift"
    if r.status == "update":
        return "update"
    if r.status == "skipped":
        return "skip"
    return "ok"


def print_table(results: list[Result], show_all: bool, security: bool = False) -> None:
    results = [r for r in results if r.status != "orphan"]  # listed with the drift
    rows = [r for r in results if show_all or r.status != "up-to-date" or is_vulnerable(r) or r.security_note]
    if not rows:
        print(OUT.mark("ok") + "All images are up to date" + (" with no known vulnerabilities." if security else "."))
        return
    head = ("SERVICE", "IMAGE", "STATUS", "LATEST", "LATEST SAME MAJOR")
    if security:
        head += ("VULNERABILITIES",)
        # Most severe first, so urgent updates are at the top.
        rows.sort(key=lambda r: tuple(-(r.vulns.counts.get(s, 0) if r.vulns else 0) for s in SEVERITIES))
    data = []
    for r in rows:
        if r.image:
            name = parse_image(r.image)
            img = f"{name.repository.removeprefix('library/')}:{r.current}"
            if name.registry != DOCKER_HUB:
                img = f"{name.registry}/{img}"
        else:
            img = ""
        if r.dockerfile:
            img = f"FROM {img}" if img else "build"
        sm = r.same_major if r.same_major and r.same_major != r.newest else ""
        row = (r.service, img, r.status, r.newest or r.note, sm)
        if security:
            row += (security_cell(r),)
        data.append(row)
    widths = [max(len(str(x)) for x in col) for col in zip(head, *data)]
    widths[3] = min(widths[3], 70)
    marks = ["  "] + [OUT.mark(mark_kind(r)) for r in rows]
    for m, row in zip(marks, (head, *data)):
        print(m + "  ".join(str(c)[:w].ljust(w) for c, w in zip(row, widths)).rstrip())
    if security:
        print_security_summary(results)


def print_security_summary(results: list[Result]) -> None:
    vulnerable = [r for r in results if is_vulnerable(r)]
    failed = sum(1 for r in results if r.security_note)
    print()
    if failed:
        print(OUT.mark("bad") + f"{failed} image(s) could not be scanned.")
    if not vulnerable:
        print(OUT.mark("ok") + "No known vulnerabilities at the selected severities" + (" in the images scanned." if failed else "."))
        return
    print(OUT.mark("bad") + f"{len(vulnerable)} image(s) have known vulnerabilities.")
    for r in vulnerable:
        line = f"  {OUT.mark('bad')}{r.service}: {r.vulns.summary()}"
        if r.vulns_after is not None:
            if not r.vulns_after.total:
                line += f"; updating to {r.newest} clears them all"
            elif r.vulns_after.total < r.vulns.total:
                line += f"; updating to {r.newest} leaves {r.vulns_after.short()}"
            else:
                line += f"; updating to {r.newest} does not reduce them ({r.vulns_after.short()})"
        elif r.status != "update":
            line += "; no newer tag to move to"
        if r.vulns.critical_ids:
            line += f" [{', '.join(r.vulns.critical_ids)}{', ...' if r.vulns.counts.get('CRITICAL', 0) > len(r.vulns.critical_ids) else ''}]"
        print(line)


def print_drift_summary(results: list[Result], skipped: list[str]) -> None:
    print()
    for line in skipped:
        print(OUT.mark("bad" if "failed" in line else "skip") + line)
    drifted = [r for r in results if r.drift]
    failed = [r for r in results if r.drift_note]
    for r in failed:
        print(OUT.mark("bad") + f"{r.service}: {r.drift_note}")
    if not drifted:
        if not skipped:
            print(OUT.mark("ok") + "No drift: the running containers match the compose file.")
        return
    print(OUT.mark("drift") + f"{len(drifted)} service(s) differ from the compose file:")
    for r in drifted:
        fix = ("docker compose up -d --remove-orphans" if r.status == "orphan" else drift_fix(r))
        print(f"  {OUT.mark('bad' if r.status == 'orphan' else 'drift')}{r.service}: {'; '.join(r.drift)}  ->  {fix}")


def print_release_notes(results: list[Result]) -> None:
    rows = [r for r in results if r.release_notes or r.release_notes_note or (r.source and r.status == "update")]
    if not rows:
        return
    print()
    print("Release notes:")
    for r in rows:
        head = f"  {OUT.mark('update')}{r.service} {r.current} -> {r.newest}"
        if not r.release_notes:
            print(f"{head}: {r.release_notes_note or r.source}")
            continue
        n = len(r.release_notes)
        print(f"{head}: {n} release{'s' if n > 1 else ''} ({r.source})")
        width = max(len(rel.tag) for rel in r.release_notes[:MAX_RELEASES_SHOWN])
        for rel in r.release_notes[:MAX_RELEASES_SHOWN]:
            date = f"{rel.published}  " if rel.published else ""
            print(f"      {rel.tag.ljust(width)}  {date}{rel.url}")
            for line in rel.excerpt:
                print(f"      {' ' * width}  | {line}")
        if n > MAX_RELEASES_SHOWN:
            print(f"      ... and {n - MAX_RELEASES_SHOWN} older, see {r.source}/releases")


def print_eol_summary(results: list[Result]) -> None:
    rows = [r for r in results if r.eol]
    if not rows:
        return
    print()
    alerts = [r for r in rows if r.eol.alert]
    if alerts:
        past = any(r.eol.days is None or r.eol.days < 0 for r in alerts)
        print(OUT.mark("bad" if past else "drift") + f"{len(alerts)} image(s) at or near the end of life of their version:")
    else:
        print("End of life:")
    for r in sorted(rows, key=lambda r: (not r.eol.alert, r.eol.days if r.eol.days is not None else -10**6)):
        info = r.eol
        kind = "ok" if not info.alert else ("bad" if info.days is None or info.days < 0 else "drift")
        line = f"  {OUT.mark(kind)}{r.service}: {eol_text(info)}"
        if info.alert and info.constraint_holds:
            line += f"; the constraint '{r.constraint}' keeps it on {info.cycle}"
        elif info.alert and info.tag_pins:
            line += f"; change '{info.tag_pins}' in the tag to move to a newer {EOL_LINE_WORDS.get(info.product, 'version')}"
        print(line)


def eol_progress(r: Result) -> str:
    return f"; {eol_text(r.eol)}" if r.eol else ""


def progress_line(r: Result) -> str:
    if r.status == "update":
        line = f"update available -> {r.newest}"
        if r.same_major and r.same_major != r.newest:
            line += f" (same major: {r.same_major})"
        return line
    if r.status in ("skipped", "error"):
        return f"{r.status}: {r.note}"
    return "up to date"


def security_progress(r: Result) -> str:
    if r.security_note:
        return f"; security scan failed: {r.security_note}"
    if r.vulns is None:
        return ""
    text = f"; vulnerabilities: {r.vulns.summary()}"
    if r.vulns_after is not None:
        text += f", {r.newest}: {r.vulns_after.short()}"
    return text


def notes_progress(r: Result) -> str:
    if r.release_notes:
        n = len(r.release_notes)
        return f"; {n} release note{'s' if n > 1 else ''}"
    return ""


def drift_progress(r: Result) -> str:
    text = f"; drift: {'; '.join(r.drift)}" if r.drift else ""
    return text + (f"; {r.drift_note}" if r.drift_note else "")


# ---------------------------------------------------------------- email
#
# With --email, the text report is sent through an SMTP server when there is
# something to act on: an update, drift, or a version near its end of life.
# Vulnerabilities and errors alone don't send it, but are in the report when it
# is sent. The server
# and the addresses come from environment variables, so the password stays out
# of the command line and of the repository; under systemd, put them in an
# EnvironmentFile readable by root only.

EMAIL_VARS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "EMAIL_FROM", "EMAIL_TO")
EMAIL_FAILED = 5
WARNINGS: list[str] = []


def warn(text: str) -> None:
    """Print a warning, and keep it for the email report."""
    WARNINGS.append(text)
    print(f"warning: {text}", file=sys.stderr)


@dataclass
class SmtpConfig:
    host: str
    port: int
    user: str | None
    password: str | None
    sender: str
    recipients: list[str]

    @classmethod
    def from_env(cls, env=os.environ) -> SmtpConfig:
        missing = [v for v in ("SMTP_HOST", "EMAIL_FROM", "EMAIL_TO") if not env.get(v)]
        if missing:
            raise ValueError(f"set {', '.join(missing)} in the environment")
        try:
            port = int(env.get("SMTP_PORT") or 587)
        except ValueError:
            raise ValueError(f"SMTP_PORT is not a number: {env['SMTP_PORT']!r}") from None
        user, password = env.get("SMTP_USER") or None, env.get("SMTP_PASSWORD") or None
        if bool(user) != bool(password):
            raise ValueError("set both SMTP_USER and SMTP_PASSWORD, or neither")
        recipients = [a.strip() for a in re.split(r"[,;]", env["EMAIL_TO"]) if a.strip()]
        return cls(env["SMTP_HOST"], port, user, password, env["EMAIL_FROM"], recipients)


class _Utf8Buffer(io.StringIO):
    encoding = "utf-8"  # so the report keeps its unicode marks


def render_report(results: list[Result], show_all: bool, security: bool, drift: bool,
                  drift_skipped: list[str]) -> str:
    """The text report, as printed on stdout, without colors."""
    global OUT
    buf, saved = _Utf8Buffer(), OUT
    OUT = Style(buf, color=False)
    try:
        with contextlib.redirect_stdout(buf):
            print_table(results, show_all, security=security)
            print_release_notes(results)
            print_eol_summary(results)
            if drift:
                print_drift_summary(results, drift_skipped)
    finally:
        OUT = saved
    return buf.getvalue()


def email_subject(results: list[Result], host: str) -> str:
    parts = []
    counts = (
        (sum(r.status == "update" for r in results), "update", "updates"),
        (sum(is_vulnerable(r) for r in results), "vulnerable image", "vulnerable images"),
        (sum(bool(r.drift) for r in results), "drifted service", "drifted services"),
        (sum(eol_alert(r) for r in results), "version near end of life", "versions near end of life"),
        (sum(r.status == "error" for r in results), "error", "errors"),
    )
    for n, one, many in counts:
        if n:
            parts.append(f"{n} {one if n == 1 else many}")
    return f"[{host}] compose updates: {', '.join(parts) or 'all up to date'}"


def email_body(report: str, files: list[Path], host: str) -> str:
    when = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    head = [f"Compose update check on {host}, {when}",
            "Files: " + ", ".join(str(f.resolve()) for f in files), ""]
    if WARNINGS:
        head += [f"warning: {w}" for w in WARNINGS] + [""]
    return "\n".join(head) + "\n" + report


def send_email(cfg: SmtpConfig, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.sender
    msg["To"] = ", ".join(cfg.recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=cfg.sender.rpartition("@")[2].strip("> ") or None)
    msg.set_content(body)
    context = ssl.create_default_context()
    if cfg.port == 465:  # implicit TLS
        smtp = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=TIMEOUT, context=context)
    else:  # 587, 25, 2525: STARTTLS, required so the password is never sent in clear
        smtp = smtplib.SMTP(cfg.host, cfg.port, timeout=TIMEOUT)
    with smtp:
        if cfg.port != 465:
            smtp.starttls(context=context)
        if cfg.user:
            smtp.login(cfg.user, cfg.password)
        smtp.send_message(msg)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*", default=None, help="compose files (default: a compose file in the current directory, else ~/docker-compose.yml)")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--all", action="store_true", help="also list images that are up to date")
    ap.add_argument("--security", action=argparse.BooleanOptionalAction, default=None,
                    help="scan images for known vulnerabilities with Trivy (default: on when Trivy is installed)")
    ap.add_argument("--trivy-container", metavar="NAME",
                    default=os.environ.get("TRIVY_CONTAINER", DEFAULT_TRIVY_CONTAINER) or None,
                    help="run Trivy with docker exec inside this running container, e.g. a compose "
                         f"service (default: {DEFAULT_TRIVY_CONTAINER})")
    ap.add_argument("--no-trivy-container", dest="trivy_container", action="store_const", const=None,
                    help="don't use a Trivy container: use a local Trivy, else start one with docker run")
    ap.add_argument("--severity", default="HIGH,CRITICAL",
                    help="severities to report from the security scan (default: HIGH,CRITICAL)")
    ap.add_argument("--drift", action=argparse.BooleanOptionalAction, default=None,
                    help="compare the running containers with the compose file "
                         "(default: on when Docker is available)")
    ap.add_argument("--no-registry-digest", dest="registry_digest", action="store_false",
                    help="in the drift check, don't ask the registry whether a tag changed since it was pulled")
    ap.add_argument("--release-notes", action=argparse.BooleanOptionalAction, default=True,
                    help="list the releases between the tag in use and the update (default: on)")
    ap.add_argument("--release-notes-excerpt", metavar="LINES", type=int, nargs="?", const=3, default=0,
                    help="also print the first LINES changes of each release note, without headings or links (default when given: 3)")
    ap.add_argument("--build-base", action=argparse.BooleanOptionalAction, default=True,
                    help="for services built from a Dockerfile, check the image of its FROM line (default: on)")
    ap.add_argument("--color", action=argparse.BooleanOptionalAction, default=None,
                    help="color the status marks (default: on a terminal, unless NO_COLOR is set)")
    ap.add_argument("--eol", action=argparse.BooleanOptionalAction, default=True,
                    help="report the end of life of the PostgreSQL or PHP version in use, from endoflife.date (default: on)")
    ap.add_argument("--eol-warning-days", metavar="DAYS", type=int, default=EOL_WARNING_DAYS,
                    help=f"alert when a version reaches its end of life within DAYS (default: {EOL_WARNING_DAYS})")
    mail = ap.add_mutually_exclusive_group()
    mail.add_argument("--email", action="store_true",
                      help="also email the report when there is something to act on (an update, drift, "
                           "or a version near its end of life); the server and addresses are read from SMTP_HOST, SMTP_PORT, "
                           "SMTP_USER, SMTP_PASSWORD, EMAIL_FROM and EMAIL_TO")
    mail.add_argument("--email-always", action="store_true",
                      help="like --email, but send the report even when everything is up to date")
    ap.add_argument("--hostname", metavar="NAME",
                    help="name of this machine in the email report (default: the system's hostname)")
    args = ap.parse_args(argv)
    smtp_cfg = None
    if args.email or args.email_always:
        if args.json:
            ap.error("--email sends the text report and can't be combined with --json")
        try:
            smtp_cfg = SmtpConfig.from_env()
        except ValueError as e:
            ap.error(f"--email: {e}")
    global OUT, ERR
    OUT, ERR = Style(sys.stdout, args.color), Style(sys.stderr, args.color)

    docker = None
    if args.drift is not False:
        found_docker = shutil.which("docker")
        try:
            if not found_docker:
                raise RuntimeError("docker not found")
            docker = Docker(found_docker)
            docker.compose_containers()
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            docker = None
            if args.drift:
                ap.error(f"--drift needs access to Docker: {e}")
            warn(f"skipping the drift check, Docker is not reachable ({e}); "
                 "pass --no-drift to hide this warning")

    scanner = None
    if args.security is not False:
        severities = [s.strip().upper() for s in args.severity.split(",") if s.strip()]
        bad = [s for s in severities if s not in SEVERITIES]
        if bad or not severities:
            ap.error(f"unknown severity {', '.join(bad) or '(empty)'}; use {','.join(SEVERITIES)}")
        try:
            found = trivy_in_container(args.trivy_container) if args.trivy_container else trivy_command()
        except RuntimeError as e:
            ap.error(f"{e}\nStart the Trivy service (see the README), pass --trivy-container NAME, "
                     "or --no-trivy-container to use a local Trivy or docker run.")
        install = "install Docker or Trivy (https://trivy.dev/latest/getting-started/installation/)"
        if found:
            scanner = Scanner(found[0], severities)
            if not args.json:
                print(f"Scanning for vulnerabilities with {found[1]}", file=sys.stderr)
        elif args.security:
            ap.error(f"--security needs Trivy or Docker: {install}")
        else:
            warn(f"neither Trivy nor Docker found, skipping the security scan ({install}, "
                 "or pass --no-security to hide this warning)")

    files = [Path(f) for f in args.files] if args.files else [
        p for p in (*map(Path, DEFAULT_FILES), HOME_DEFAULT.expanduser()) if p.is_file()
    ][:1]
    if not files:
        ap.error(f"no compose file given and none found in the current directory or at {HOME_DEFAULT}")

    reg = Registry()
    gh = GitHub() if args.release_notes else None
    eol = EndOfLife(args.eol_warning_days) if args.eol else None
    results = []
    drift_skipped = []
    for f in files:
        proj = None
        if docker:
            try:
                proj = load_project(docker, f)
            except RuntimeError as e:
                drift_skipped.append(f"Drift check of {f} failed: {e}")
            else:
                if not proj.containers and not proj.orphans:
                    drift_skipped.append(f"No containers found for {f} (project '{proj.project}'), "
                                         "drift check skipped.")
                    proj = None
        for si in images_from_compose(f, args.build_base):
            service, image, constraint = si.service, si.image, si.constraint
            if si.error and (constraint or "").strip().lower() != "ignore":
                r = Result(service, image, "", "error", note=si.error, dockerfile=si.dockerfile)
            else:
                r = check(service, image, reg, constraint)
                r.dockerfile = si.dockerfile
            r.constraint = constraint
            if gh and not si.error:
                add_release_notes(r, si.notes, reg, gh, args.release_notes_excerpt)
            if scanner and not si.error:
                add_security(r, scanner)
            if eol and not si.error:
                add_eol(r, eol)
            if proj:
                ignored = r.status == "skipped" and r.note == "ignored by constraint"
                try:
                    if si.dockerfile is None and si.error is None:
                        add_drift(r, proj, docker, reg, args.registry_digest and not ignored)
                    else:
                        add_build_drift(r, si.built_image, proj, docker, reg,
                                        args.registry_digest and not ignored and not si.error)
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    r.drift_note = f"drift check failed: {e}"
            results.append(r)
            if not args.json:
                where = f" [{constraint}]" if constraint else ""
                line = (progress_line(r) + notes_progress(r) + security_progress(r) + drift_progress(r)
                        + eol_progress(r))
                what = f"FROM {image}" if r.dockerfile and image else "build" if r.dockerfile else image
                print(f"  {ERR.mark(mark_kind(r))}{service} ({what}){where}: {line}", file=sys.stderr, flush=True)
        for c in proj.orphans if proj else []:
            results.append(Result(c.service, c.image_ref, "", "orphan",
                                  drift=[f"container {c.name} is not in the compose file any more"]))

    for product, reason in (eol.failed.items() if eol else ()):
        warn(f"could not read the end of life dates of {EOL_NAMES.get(product, product)} from endoflife.date "
             f"({reason}); they are estimated from its versioning policy")

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print(file=sys.stderr)
        print_table(results, args.all, security=bool(scanner))
        print_release_notes(results)
        print_eol_summary(results)
        if docker:
            print_drift_summary(results, drift_skipped)

    code = exit_code(results)
    if smtp_cfg and (args.email_always or actionable(results)):
        host = args.hostname or socket.gethostname()
        report = render_report(results, args.all, bool(scanner), bool(docker), drift_skipped)
        try:
            send_email(smtp_cfg, email_subject(results, host), email_body(report, files, host))
        except (OSError, smtplib.SMTPException) as e:
            print(f"error: could not send the email report through {smtp_cfg.host}:{smtp_cfg.port}: {e}",
                  file=sys.stderr)
            return EMAIL_FAILED
        print(f"Report emailed to {', '.join(smtp_cfg.recipients)}", file=sys.stderr)
    return code


def actionable(results: list[Result]) -> bool:
    """Whether --email sends the report: an update to apply, drift to fix, or a version near its end of life."""
    return any(r.status == "update" or r.drift or eol_alert(r) for r in results)


def exit_code(results: list[Result]) -> int:
    if any(is_vulnerable(r) for r in results):
        return 3
    if any(r.drift for r in results):
        return 4
    if any(eol_alert(r) for r in results):
        return EOL_ALERT
    if any(r.status == "update" for r in results):
        return 1
    if any(r.status == "error" for r in results):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
