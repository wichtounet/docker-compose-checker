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

## Usage

```sh
python compose_updates.py [docker-compose.yml ...] [--all] [--json]
```

- With no file, it uses the first of `compose.yaml`, `compose.yml`,
  `docker-compose.yml` or `docker-compose.yaml` in the current directory,
  and falls back to `~/docker-compose.yml`.
- Progress is printed per image as it is checked, followed by a summary table
  of images that have updates (or were skipped or failed).
- `--all` also lists images that are up to date.
- `--json` prints the results as JSON instead.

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
