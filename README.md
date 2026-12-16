# docker-compose-checker

Checks the images in a `docker-compose` file for newer upstream tags.

For each service image, the tool lists the tags in its registry (Docker Hub,
GHCR, or any registry speaking the v2 API) and reports newer tags that follow
the same pattern as the one in use: same prefix, same suffix such as
`-alpine`, and the same number of version parts. Pre-release tags (`rc`,
`beta`, ...) are ignored unless you are already on one.

## Install

Requires Python 3.9+ and PyYAML.

```sh
pip install -r requirements.txt
```

Security alerts use [Trivy](https://trivy.dev), which by default runs in a
`trivy` service of your compose file: see
[The Trivy service](#the-trivy-service). Nothing needs installing on the host
besides Docker.

## Usage

```sh
python compose_updates.py [docker-compose.yml ...] [--all] [--json] [--no-security] [--trivy-container NAME | --no-trivy-container] [--severity HIGH,CRITICAL]
```

- With no file, it uses the first of `compose.yaml`, `compose.yml`,
  `docker-compose.yml` or `docker-compose.yaml` in the current directory,
  and falls back to `~/docker-compose.yml`.
- Progress is printed per image as it is checked, followed by a summary table
  of images that have updates (or were skipped or failed).
- `--all` also lists images that are up to date.
- `--json` prints the results as JSON instead.
- Each image is also scanned for known vulnerabilities, see below.
  `--no-security` turns the scan off.
- `--trivy-container NAME` runs Trivy in another container than `trivy`
  (also `TRIVY_CONTAINER=NAME`). `--no-trivy-container` doesn't use a
  container, see [Without the Trivy service](#without-the-trivy-service).
- `--severity` picks the severities reported by the scan, from
  `CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN`. The default is `HIGH,CRITICAL`.

`${VAR}` references in image names are resolved from a `.env` file next to
the compose file and from the environment. Credentials from
`~/.docker/config.json` are used when present, which helps with registry
rate limits.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Everything is up to date |
| 1 | At least one update is available |
| 2 | Errors only, no updates found |
| 3 | Known vulnerabilities found |

## Security alerts

By default, every image is scanned with [Trivy](https://trivy.dev),
running in the `trivy` container, which reads the image layers (from the local Docker daemon when the image is
there, else from the registry) and matches the OS packages and language
dependencies inside against its vulnerability database. Images that are
skipped by the update check (marked `ignore`, or on a tag that is not a version
such as `latest`) are not scanned either. If the `trivy` container is
missing or stopped, the checker stops with an error; `--no-security` turns the
scan off.

When the current tag has findings and a newer tag is available, the newer tag
is scanned too, so you can tell whether upgrading fixes them:

```
SERVICE  IMAGE                STATUS  LATEST          LATEST SAME MAJOR  VULNERABILITIES
redis    redis:7.0.0          update  8.12.2          7.4.12             17 critical, 157 high (125 fixable); 8.12.2: 14H
nginx    nginx:1.25.0-alpine  update  1.31.11-alpine                     3 critical, 16 high (19 fixable); 1.31.11-alpine: 1H

2 image(s) have known vulnerabilities.
  redis: 17 critical, 157 high (125 fixable); updating to 8.12.2 leaves 14H [CVE-2019-8457, ...]
  nginx: 3 critical, 16 high (19 fixable); updating to 1.31.11-alpine leaves 1H [CVE-2023-38545, ...]
```

Images with the most severe findings are listed first, and images with
findings are listed even when they are up to date. Counts are unique
vulnerability ids at their highest severity; "fixable" means a patched package
version exists. The newer tag scanned is the one in `LATEST`, so it respects
your version constraints.

The first scan downloads Trivy's vulnerability database (about 2 GB on disk),
which Trivy then refreshes at most every 12 hours. Trivy's version check and
telemetry are turned off for these scans.

### The Trivy service

Trivy runs as a long-lived service next to your others, and the checker
`docker exec`s into it. The service uses whatever network you give it, so
this works when you manage Docker networks and firewall rules yourself, and
the checker starts no container of its own.

```yaml
services:
  trivy:
    image: aquasec/trivy:latest
    container_name: trivy
    entrypoint: ["sleep", "infinity"]  # stay up; the checker runs trivy inside it
    init: true                         # so the container stops promptly
    restart: unless-stopped
    volumes:
      - trivy-cache:/root/.cache                    # vulnerability database, kept between runs
      - /var/run/docker.sock:/var/run/docker.sock   # scan images you have already pulled
    # networks: [...]                  # attach it to the network you allow out

volumes:
  trivy-cache:
```

The container needs outbound HTTPS to `mirror.gcr.io` and `ghcr.io` (the
vulnerability database) and to the registries of the images you scan, for
images that are not pulled locally.

The checker uses the container named `trivy` by default. If yours has
another name, pass `--trivy-container NAME` or set `TRIVY_CONTAINER=NAME`.
The `trivy` service itself is on `latest`, so the update check skips it.

### Without the Trivy service

With `--no-trivy-container` (or `TRIVY_CONTAINER=` set to empty), the checker
uses Trivy from your `PATH` if it is
[installed](https://trivy.dev/latest/getting-started/installation/), else
starts the official image with `docker run` for each scan. That container
needs networking from a plain `docker run`. Its database is kept in the
`compose-updates-trivy-cache` volume (`docker volume rm
compose-updates-trivy-cache` frees the space), and the Docker socket is shared
with it so it can scan images you have already pulled. `TRIVY=/path/to/trivy`
picks another binary, and `TRIVY_IMAGE=aquasec/trivy:0.77.0` pins the image.
If neither Trivy nor Docker is available, the scan is skipped with a warning;
pass `--security` to make that an error instead.

## Version constraints

To stay on a version line, add `x-update-constraint` to the service:

```yaml
services:
  influxdb:
    image: influxdb:1.8.10
    x-update-constraint: "1.x"
```

A label works too: `update-checker.constraint: "1.x"`.

A constraint is a comma-separated list of conditions, and all of them must
hold:

| Constraint | Meaning |
|------------|---------|
| `1.x`, `1.*`, `1` | Same major version 1 |
| `1.8.x` | Stay on 1.8 |
| `<2`, `<=1.11`, `>1.8`, `>=1.8` | Compare against a version |
| `==1.8`, `!=1.9` | Exact match or exclusion |
| `>=1.8,<2` | Combine conditions |
| `ignore` | Do not check this image |

Versions are compared by their numbers only, so `v2` and `2` are the same.
Wildcards can't be combined with an operator.
