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
python compose_updates.py [docker-compose.yml ...] [--all] [--json] [--no-security] [--trivy-container NAME | --no-trivy-container] [--severity HIGH,CRITICAL] [--no-drift] [--no-registry-digest] [--no-release-notes] [--release-notes-excerpt [LINES]] [--no-eol] [--eol-warning-days DAYS] [--no-build-base] [--no-color] [--email | --email-always] [--hostname NAME]
```

- With no file, it uses the first of `compose.yaml`, `compose.yml`,
  `docker-compose.yml` or `docker-compose.yaml` in the current directory,
  and falls back to `~/docker-compose.yml`.
- Progress is printed per image as it is checked, followed by a summary table
  of images that have updates (or were skipped or failed).
- `--all` also lists images that are up to date.
- Each image, in the progress and in the table, starts with a mark:

  | Mark | Color | Meaning |
  |------|-------|---------|
  | ✔ | green | up to date, nothing to do |
  | ↑ | yellow | an update is available |
  | ! | yellow | the running containers differ from the compose file |
  | ✘ | red | the check failed, or an orphan container |
  | - | grey | skipped (`ignore`, or not a version tag) |

  Vulnerabilities don't change these marks: images with known
  vulnerabilities get a red ✘ in the vulnerability summary below the table. Colors are used on a terminal only; `--no-color` or `NO_COLOR=1` turns
  them off, `--color` forces them on (for `less -R` or a cron mail viewer).
  Where the output can't show these symbols, `OK`, `UP`, `!!`, `XX` and `--`
  are used instead.
- `--json` prints the results as JSON instead.
- Each image is also scanned for known vulnerabilities, see below.
  `--no-security` turns the scan off.
- `--trivy-container NAME` runs Trivy in another container than `trivy`
  (also `TRIVY_CONTAINER=NAME`). `--no-trivy-container` doesn't use a
  container, see [Without the Trivy service](#without-the-trivy-service).
- `--severity` picks the severities reported by the scan, from
  `CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN`. The default is `HIGH,CRITICAL`.
- The running containers are compared with the compose file, see
  [Drift check](#drift-check). `--no-drift` turns this off, and
  `--no-registry-digest` skips its registry lookups.
- Images with an update get the list of releases since the tag in use, see
  [Release notes](#release-notes). `--no-release-notes` turns this off, and
  `--release-notes-excerpt [LINES]` adds the first changes of each note
  (3 by default), without headings, dates or links.
- PostgreSQL and PHP images (and images whose tag names their PHP version,
  such as `wordpress:php8.5-fpm-alpine`) get the end of life of the version
  in use, with an alert when it is less than a year away, see
  [End of life](#end-of-life).
  `--no-eol` turns this off, and `--eol-warning-days DAYS` changes the window.
- Services built from a Dockerfile are checked through the image they build
  on, see [Built images](#built-images). `--no-build-base` turns this off.
- `--email` also sends the report by email when there is something to act
  on, and `--email-always` sends it every time, see
  [Email reports](#email-reports). `--hostname NAME` sets the machine's name
  in that email.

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
| 4 | The running containers differ from the compose file |
| 5 | The email report could not be sent (`--email`) |
| 6 | A version is at or near its end of life (see [End of life](#end-of-life)) |

When several apply, the first of 3, 4, 6, 1, 2 wins.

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

## Drift check

The checker also compares the containers that are running with what the
compose file says, to catch services you updated in the file but never
restarted. It needs the `docker` CLI and access to the daemon (root or the
`docker` group), and runs by default when it has them; `--drift` makes a
missing Docker an error, `--no-drift` turns the check off.

| Drift | Means | Fix |
|-------|-------|-----|
| no container | The service was never started | `docker compose up -d SERVICE` |
| container is exited | It stopped or crashed | `docker compose up -d SERVICE` |
| runs IMAGE, the compose file has IMAGE | The file was edited since the container was created | `docker compose up -d SERVICE` |
| runs an older pull of TAG | The tag was pulled again but the container not recreated | `docker compose up -d SERVICE` |
| the registry has a newer TAG image | The tag was rebuilt upstream since you pulled it (common for `latest` and for patched images) | `docker compose pull SERVICE && docker compose up -d SERVICE` |
| not in the compose file any more | A container of a service you removed | `docker compose up -d --remove-orphans` |
| runs an older build | The service was built again but the container not recreated | `docker compose up -d SERVICE` |
| not built on the registry's current IMAGE | The base image of a [built service](#built-images) was updated upstream, or its `FROM` changed, since the last build | `docker compose build --pull SERVICE && docker compose up -d SERVICE` |

```
5 service(s) differ from the compose file:
  old: runs alpine:3.19, the compose file has alpine:3.20  ->  docker compose up -d old
  stale: runs an older pull of 3.18, recreate it  ->  docker compose up -d stale
  repulled: the registry has a newer 3.16 image than the one pulled  ->  docker compose pull repulled && docker compose up -d repulled
  missing: no container, the service was never started  ->  docker compose up -d missing
  gone: container stack-gone-1 is not in the compose file any more  ->  docker compose up -d --remove-orphans
```

Containers are found by the labels Docker Compose puts on them: those whose
`com.docker.compose.project.config_files` label lists this file, or whose
project is the one `docker compose` would use for it (`COMPOSE_PROJECT_NAME`,
the file's top-level `name:`, else its directory's name). Containers made by
`docker compose run` are left out. If no container matches, the check says so
once and is skipped, so running the checker on a copy of the file elsewhere
doesn't report every service as missing.

The registry lookup is a `HEAD` request for the tag's manifest, which Docker
Hub doesn't count against its pull limit. It runs for every image that was
pulled from a registry, including `latest` ones that the update check skips,
but not for services marked `ignore`. Images loaded locally have nothing to compare
with and are left out; for services built from a Dockerfile, the base image is
compared instead, see [Built images](#built-images).

In `--json` output each result has a `drift` list (empty when the service
matches) and a `drift_note` for lookups that failed. Containers of removed
services appear as results with status `orphan`.

## Built images

A service with `build:` runs an image built from a Dockerfile, which has no
upstream tags of its own. What gets out of date is the image it builds on, so
the checker reads the Dockerfile from the build context and checks the image
of its `FROM` line like any other: newer tags, release notes, end of life and
vulnerabilities, with the service's constraint. In the report it shows as
`FROM IMAGE`:

```
↑ xenforo  FROM php:8.4-fpm-alpine  update   8.6-fpm-alpine
```

```yaml
services:
  xenforo:
    build:
      context: ./xenforo        # reads ./xenforo/Dockerfile
      args:
        PHP_VERSION: "8.4"      # fills in FROM php:${PHP_VERSION}-fpm-alpine
    x-update-constraint: "8.4.x"
```

- For a multi-stage Dockerfile, the image is the one the last stage builds
  on, following `FROM <stage>` back to an image. `ARG` defaults before the
  first `FROM` are used, overridden by the build's `args` (and by the
  environment for `args` given without a value). `dockerfile:` and
  `dockerfile_inline:` are read too.
- A Dockerfile that can't be read, a remote build context (a Git URL) and
  `FROM scratch` are reported as errors.
- With the [drift check](#drift-check), the layers of the local build (the
  service's `image:`, else the `PROJECT-SERVICE` image Compose names it) are
  compared with those of the base image on the registry, for the build's
  platform. When the build doesn't start with them, the tag was republished
  upstream (an Alpine or PHP patch release, for example) since you built, and
  the fix is `docker compose build --pull SERVICE && docker compose up -d SERVICE`.
  This reads the base image's manifest and config from the registry (on
  Docker Hub, the manifest requests count towards the pull limit) and works
  whichever builder made the image. `--no-registry-digest` skips it.
  A container on an older build than the local image is reported too.
- The vulnerability scan is of the base image, not of what your Dockerfile
  adds to it.
- In `--json`, these results have `dockerfile` set to the Dockerfile read.
- `--no-build-base` turns this off: services with `build:` are then checked
  by their `image:` as before, if they have one.

## Release notes

For every image with an update, the checker lists the releases between the
tag in use and the suggested tag, newest first, with a link to each:

```
Release notes:
  ↑ n8n_web 2.50.12 -> 3.7.1: 23 releases (https://github.com/n8n-io/n8n)
      n8n@3.7.1    2026-12-10  https://github.com/n8n-io/n8n/releases/tag/n8n@3.7.1
      n8n@3.7.0    2026-12-03  https://github.com/n8n-io/n8n/releases/tag/n8n@3.7.0
      ...
      ... and 13 older, see https://github.com/n8n-io/n8n/releases
  ↑ tt_rss_db2 18.7-alpine -> 19.0-alpine: 1 release (https://www.postgresql.org/docs/release/)
      19.0  https://www.postgresql.org/docs/release/19.0/
```

The project's repository is found, in this order:

1. `x-release-notes` on the service in the compose file (see below).
2. A built-in list for images that don't say where their source is, such as
   `grafana/loki` or `prom/prometheus`, and for the Docker official images
   (`postgres`, `redis`, `influxdb`, `nginx`, ...), whose label points at
   their Dockerfiles rather than the project.
3. The image's `org.opencontainers.image.source` label, read from the
   registry without pulling the image (two manifest requests and a small
   config download per updated image; on Docker Hub the manifest requests
   count towards the pull limit, so a `docker login` helps).

Releases are then listed from the GitHub API. Tags are matched by their
version numbers, so `v1.9.0`, `influxdb-v1.9.0` or `n8n@1.9.0` releases match
a `1.9.0` image, and pre-releases are left out unless you are on one. On a
short tag such as `7.4`, every `7.4.x` counts as already in use. A project
that tags its versions but publishes no GitHub releases gets a link to the
commits between the two tags instead.

To set or override the source, or turn the notes off for a service:

```yaml
services:
  influxdb:
    image: influxdb:1.8.10
    x-release-notes: https://github.com/influxdata/influxdb
  myapp:
    image: example/myapp:2.3.1
    # Not on GitHub: {version} gives one link per newer version, {major} its major number
    x-release-notes: https://example.com/myapp/changelog/{version}
  redis:
    image: redis:7.2.0
    x-release-notes: none    # no release notes for this one
```

A label works too: `update-checker.release-notes: <URL>`. Any other URL that
is not on GitHub, such as a changelog page, is shown as is.

The GitHub API allows 60 requests an hour without a token, about one
per repository here. For more, set `GITHUB_TOKEN` (or `GH_TOKEN`) to a token with
no scopes, e.g. a fine-grained token with public repositories read-only.

In `--json` output each result has `newer` (every newer tag allowed),
`source`, a `release_notes` list (`tag`,
`name`, `url`, `published`, `excerpt`) and a `release_notes_note` when they
could not be found.

## End of life

PostgreSQL supports each major version for five years, and PHP each branch
(8.4, 8.5, ...) for four. For every PostgreSQL or PHP image, the report gives
the end of life of the version in use, so a constraint such as
`x-update-constraint: "16.x"` doesn't keep an image on a version that has
stopped getting fixes:

```
! 3 image(s) at or near the end of life of their version:
  ! php: PHP 8.2 reaches its end of life on 2026-12-31, in 12 days; latest branch: 8.6
  ! blog: PHP 8.2 reaches its end of life on 2026-12-31, in 12 days; latest branch: 8.6; change 'php8.2' in the tag to move to a newer branch
  ! db: PostgreSQL 15 reaches its end of life on 2027-11-11, in 327 days; latest major: 19; the constraint '15.x' keeps it on 15
  ✔ geo: PostgreSQL 17 is supported until 2029-11-08; latest major: 19
  ✔ wp: PHP 8.5 is supported until 2029-12-31; latest branch: 8.6
```

- A version whose end of life is less than a year away gets a yellow `!`, one
  already past it a red `✘`. Either one sets exit code 6 and, with `--email`,
  sends the report, even when there is nothing else to do. Expect it once a
  run until you move to a newer major, or set `--eol-warning-days` lower.
- `--eol-warning-days DAYS` changes the window (365 by default).
- When the constraint is what keeps the image on that version, the line says
  so. When the PHP version comes after the image's own version in the tag,
  such as `wordpress:6.9-php8.2-fpm`, the update check never changes it, so
  the line says which part of the tag to edit.
- The dates come from endoflife.date
  ([PostgreSQL](https://endoflife.date/postgresql),
  [PHP](https://endoflife.date/php)), once a run per product. When it can't
  be reached, they are worked out from each project's policy, marked
  "estimated", with a warning: the
  [PostgreSQL versioning policy](https://www.postgresql.org/support/versioning/)
  (the second Thursday of November, five years after the release) and the
  [PHP one](https://www.php.net/supported-versions.php) (December 31 of the
  fourth year after the release, for 8.1 and later).
- The PostgreSQL images recognized are `postgres`, `bitnami/postgresql`,
  `postgis/postgis` (`16-3.4`), `pgvector/pgvector` (`pg16`) and
  `timescale/timescaledb` (`2.17.2-pg16`), on any registry.
- The PHP images recognized are `php` (`8.5-fpm-alpine`) and
  `bitnami/php-fpm`, and any image whose tag has `phpX.Y` in it, such as
  `wordpress:php8.5-fpm-alpine`, `wordpress:cli-php8.5`,
  `wordpress:6.9-php8.5-apache` or `drupal:11-php8.4-apache`.
- The version comes from the tag, so `latest`, `alpine` or `php:8-fpm` gets
  no end of life: pin a version (with its minor for PHP).
- In `--json`, each result has an `eol` object (`product`, `cycle`, `eol`,
  `days`, `latest_cycle`, `estimated`, `alert`, `constraint_holds`,
  `tag_pins`).
- `--no-eol` turns this off.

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

## Email reports

With `--email`, the checker sends the text report (the table, the
vulnerability and drift summaries and the release notes, without colors) by
email when there is something to act on: an update, drift, or a version near
its [end of life](#end-of-life). Known vulnerabilities and failed checks don't
send an email on their own, but they are in the report when one is sent.
Otherwise no email is sent; `--email-always` sends one anyway, which is handy
to test the setup. The report is still printed as usual.

Python's standard `smtplib` sends it, so any SMTP server works, such as
Mailgun's. The settings come from the environment, so the password is never on
the command line or in the repository:

| Variable | Meaning |
|----------|---------|
| `SMTP_HOST` | The SMTP server, e.g. `smtp.eu.mailgun.org` (Mailgun EU) or `smtp.mailgun.org` (US) |
| `SMTP_PORT` | `587` (default) uses STARTTLS, `465` TLS from the start |
| `SMTP_USER`, `SMTP_PASSWORD` | The login, e.g. Mailgun's SMTP credentials (`postmaster@mg.example.com`) |
| `EMAIL_FROM` | The sender, e.g. `Compose updates <compose-updates@mg.example.com>`; with Mailgun, an address on your sending domain |
| `EMAIL_TO` | The recipients, comma-separated |

The connection is always encrypted and the server certificate verified. The
subject sums up what was found, e.g.
`[myhost] compose updates: 2 updates, 1 vulnerable image, 1 drifted service, 1 version near end of life`.
The name in brackets, also given at the top of the report, is the system's
hostname; `--hostname NAME` replaces it, for a machine whose hostname isn't
set properly.
If the email can't be sent, the checker prints why and exits with 5.

To try it by hand:

```sh
set -a; . /etc/compose-updates.env; set +a
python compose_updates.py /opt/docker/docker-compose.yml --email-always
```

## Running it on a schedule with systemd

[`contrib/systemd`](contrib/systemd) has a service and a timer that run the
check every morning and email the report. These steps are for Gentoo with
systemd; adjust the paths to where your compose file and this repository are.

1. Install the dependency and the checker:

   ```sh
   emerge --ask dev-python/pyyaml
   git clone https://github.com/wichtounet/docker-compose-checker /opt/docker-compose-checker
   ```

2. Put the SMTP settings in a file only root can read:

   ```sh
   cp /opt/docker-compose-checker/contrib/systemd/compose-updates.env.example /etc/compose-updates.env
   chown root:root /etc/compose-updates.env
   chmod 600 /etc/compose-updates.env
   nvim /etc/compose-updates.env
   ```

3. Install the units. With no file given, the service checks
   `~/docker-compose.yml` of the user it runs as (`/root/docker-compose.yml`
   for root); to check another file, add its path to `ExecStart`, before
   `--email`:

   ```sh
   cp /opt/docker-compose-checker/contrib/systemd/compose-updates.{service,timer} /etc/systemd/system/
   nvim /etc/systemd/system/compose-updates.service
   systemctl daemon-reload
   ```

4. Run it once, then turn the timer on:

   ```sh
   systemctl start compose-updates.service   # waits until the check is done
   journalctl -u compose-updates.service -e  # the full output, including progress
   systemctl enable --now compose-updates.timer
   systemctl list-timers compose-updates.timer
   ```

The service runs as root, because the drift check and the `docker exec` into
the `trivy` container need the Docker daemon (a user in the `docker` group
works too, and is root-equivalent anyway). The exit codes 1 to 4 are reports,
not failures, so the unit lists them in `SuccessExitStatus=`: the unit only
shows as failed when the checker crashes or the email can't be sent (5), which
`systemctl --failed` and any `OnFailure=` handler you have will then pick up.
Change the schedule with `OnCalendar=` in the timer, e.g. `Mon *-*-* 07:00:00`
for weekly. With `Persistent=true`, a run missed while the machine was off
happens at the next boot.
