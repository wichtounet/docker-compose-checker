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

Each image is also scanned for known vulnerabilities with Trivy
(https://trivy.dev), and the suggested update is scanned too, so you can see
whether upgrading fixes them. --no-security turns this off.

The running containers are compared with the compose file too (the drift
check): services that are missing or stopped, containers on another image or
on an older pull of their tag than the file says, tags that changed on the
registry since they were pulled, and containers of services no longer in the
file. --no-drift turns this off.

Usage:
    python compose_updates.py [docker-compose.yml ...] [--json] [--all]
                              [--no-security] [--trivy-container NAME | --no-trivy-container]
                              [--severity HIGH,CRITICAL] [--no-drift] [--no-registry-digest]
                              [--no-color]

With no file, it uses a compose file in the current directory, else
~/docker-compose.yml.

Exit codes: 0 = everything up to date, 1 = updates available, 2 = errors only,
3 = known vulnerabilities found, 4 = the running containers differ from the file.
Requires PyYAML (pip install pyyaml). The security scan runs Trivy inside the
running container named "trivy" (a compose service, see the README). With
--no-trivy-container, it uses Trivy if it is installed, else runs it with
Docker, and is skipped with a warning when neither is available. Everything
else is standard library.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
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
    labels = svc.get("labels") or {}
    if isinstance(labels, list):  # ["key=value", ...] form
        labels = dict(item.split("=", 1) for item in labels if "=" in item)
    value = labels.get(CONSTRAINT_LABEL)
    return str(value) if value is not None else None


def images_from_compose(path: Path) -> list[tuple[str, str, str | None]]:
    data = yaml.safe_load(path.read_text()) or {}
    env = load_env(path)
    out = []
    for name, svc in (data.get("services") or {}).items():
        if isinstance(svc, dict) and isinstance(svc.get("image"), str):
            out.append((name, interpolate(svc["image"], env), service_constraint(svc)))
    return out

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

    def _request(self, url: str, headers: dict[str, str], method: str = "GET"):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **headers}, method=method)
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

_TAG = re.compile(r"^(?P<prefix>[A-Za-z]*?[-_]?)(?P<ver>\d+(?:\.\d+)*)(?P<suffix>.*)$")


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
    note: str = ""
    constraint: str | None = None
    vulns: VulnReport | None = None        # current tag, when scanned
    vulns_after: VulnReport | None = None  # tag suggested in `newest`
    security_note: str = ""
    drift: list[str] = field(default_factory=list)  # how the running containers differ from the file
    drift_note: str = ""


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
                  same_major=same_major[-1].tag if same_major else None)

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


def drift_fix(r: Result) -> str:
    """The command that brings the service back in line."""
    if any("registry has a newer" in d for d in r.drift):
        return f"docker compose pull {r.service} && docker compose up -d {r.service}"
    return f"docker compose up -d {r.service}"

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
        name = parse_image(r.image)
        img = f"{name.repository.removeprefix('library/')}:{r.current}"
        if name.registry != DOCKER_HUB:
            img = f"{name.registry}/{img}"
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


def drift_progress(r: Result) -> str:
    text = f"; drift: {'; '.join(r.drift)}" if r.drift else ""
    return text + (f"; {r.drift_note}" if r.drift_note else "")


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
    ap.add_argument("--color", action=argparse.BooleanOptionalAction, default=None,
                    help="color the status marks (default: on a terminal, unless NO_COLOR is set)")
    args = ap.parse_args(argv)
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
            print(f"warning: skipping the drift check, Docker is not reachable ({e}); "
                  "pass --no-drift to hide this warning", file=sys.stderr)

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
            print(f"warning: neither Trivy nor Docker found, skipping the security scan ({install}, "
                  "or pass --no-security to hide this warning)", file=sys.stderr)

    files = [Path(f) for f in args.files] if args.files else [
        p for p in (*map(Path, DEFAULT_FILES), HOME_DEFAULT.expanduser()) if p.is_file()
    ][:1]
    if not files:
        ap.error(f"no compose file given and none found in the current directory or at {HOME_DEFAULT}")

    reg = Registry()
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
        for service, image, constraint in images_from_compose(f):
            r = check(service, image, reg, constraint)
            r.constraint = constraint
            if scanner:
                add_security(r, scanner)
            if proj:
                ignored = r.status == "skipped" and r.note == "ignored by constraint"
                try:
                    add_drift(r, proj, docker, reg, args.registry_digest and not ignored)
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    r.drift_note = f"drift check failed: {e}"
            results.append(r)
            if not args.json:
                where = f" [{constraint}]" if constraint else ""
                line = progress_line(r) + security_progress(r) + drift_progress(r)
                print(f"  {ERR.mark(mark_kind(r))}{service} ({image}){where}: {line}", file=sys.stderr, flush=True)
        for c in proj.orphans if proj else []:
            results.append(Result(c.service, c.image_ref, "", "orphan",
                                  drift=[f"container {c.name} is not in the compose file any more"]))

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print(file=sys.stderr)
        print_table(results, args.all, security=bool(scanner))
        if docker:
            print_drift_summary(results, drift_skipped)

    if any(is_vulnerable(r) for r in results):
        return 3
    if any(r.drift for r in results):
        return 4
    if any(r.status == "update" for r in results):
        return 1
    if any(r.status == "error" for r in results):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
