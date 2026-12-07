# enteliweb-exporter

A Prometheus exporter for Johnson Controls Enteliweb building management systems.

It connects to an Enteliweb server, discovers BACnet points on controllers, and exposes their values as Prometheus gauges.

## Prerequisites

- Python 3
- `requests`
- `beautifulsoup4`

Install dependencies:

```bash
pip install requests beautifulsoup4
```

## Configuration

Copy `config.ini.dist` to `config.ini` and fill in your Enteliweb credentials:

```ini
[enteliweb]
host = https://your-enteliweb-server
username = user
password = changeme
insecure = false

[exporter]
port = 8085
discovery_ttl = 86400
discovery_workers = 4
max_workers = 20
cache_file = discovery_cache.json
```

| Section | Key | Description |
|---|---|---|
| `[enteliweb]` | `host` | URL of the Enteliweb server (e.g. `https://enteliweb.example.com`) |
| | `username` | Enteliweb username |
| | `password` | Enteliweb password |
| | `insecure` | Set to `true` to skip TLS certificate verification |
| `[exporter]` | `port` | Port the metrics HTTP server listens on |
| | `discovery_ttl` | Base interval (seconds) between point discoveries per controller; actual TTL is randomised ±25% (default `86400`, i.e. 24h ± 6h) |
| | `discovery_workers` | Size of the dedicated discovery thread pool (default `4`) |
| | `max_workers` | Size of the HTTP scrape thread pool (default `20`) |
| | `cache_file` | File where discovered points are persisted, loaded at startup (default `discovery_cache.json`) |

## Running

```bash
python enteliweb-exporter.py config.ini
```

The exporter starts an HTTP server on the configured port and stays running.

### Logging

Control log verbosity with `--log-level`:

```bash
python enteliweb-exporter.py config.ini --log-level DEBUG
```

## Metrics

The exporter exposes a single metric:

```
enteliweb_value{bacnet_id="<ref>", label="<name>"} <value>
```

- **`bacnet_id`** — the full BACnet object reference (e.g. `//site/10000.AI001`)
- **`label`** — the human-readable name from Enteliweb

The exporter expects a `?controller=` query parameter on `/metrics`:

```bash
curl 'http://localhost:8085/metrics?controller=//site/10000'
```

### Self metrics

Requesting `/metrics` without the `?controller=` parameter returns the exporter's own gauges, useful for monitoring load and queue pressure:

| Metric | Meaning |
|--------|---------|
| `enteliweb_uptime_seconds` | Time since the exporter started |
| `enteliweb_relogins_total` | Logins after the initial one (session expiries) |
| `enteliweb_session_age_seconds` | Time since the last successful login |
| `enteliweb_scrapes_total{result}` | Controller scrapes by outcome (`success`, `discovery_pending`, `offline`, `error`) |
| `enteliweb_scrape_rejected_total` | Connections refused because the scrape queue was full |
| `enteliweb_scrape_queue_depth` | Scrape requests waiting for a worker |
| `enteliweb_scrape_queue_max` | Maximum queued requests before the exporter answers 503 |
| `enteliweb_scrape_workers_active` | Workers currently handling a scrape |
| `enteliweb_discovery_total` | Completed point discoveries |
| `enteliweb_discovery_duration_seconds` | Histogram of discovery durations (1s–300s buckets) |
| `enteliweb_discovery_failures_total` | Discoveries that raised an exception |
| `enteliweb_discovery_wait_timeouts_total` | Scrapes deferred because a discovery was still running after 60s |
| `enteliweb_discovery_queue_depth` | Controllers with an in-flight discovery |
| `enteliweb_discovery_pool_queued` | Discoveries waiting in the discovery pool |
| `enteliweb_cached_controllers` | Controllers with a cached point list |
| `enteliweb_points_cached_total` | Total cached points across all controllers |
| `enteliweb_cache_oldest_age_seconds` | Age of the oldest cached discovery |
| `enteliweb_cache_save_errors_total` | Failed cache file saves |
| `enteliweb_cache_last_save_age_seconds` | Time since the last successful cache save |
| `enteliweb_open_files` | Open file descriptors in the exporter process |

Add a small second scrape job to collect them (no relabeling needed):

```yaml
  - job_name: 'enteliweb-exporter'
    metrics_path: '/metrics'
    static_configs:
      - targets: ['localhost:8085']
```

A `/health` endpoint returns `200 OK` and can be used for liveness checks.

## Point Discovery

On first access to a controller, the exporter queries Enteliweb to discover all BACnet points (AI, AO, AV, BI, BO, CO). The discovered list is cached for `discovery_ttl` seconds ± 25% (randomised per controller), after which it is refreshed on the next scrape.

Value fetches are split into chunks of 250 points per Enteliweb `getvalue` call. If a single chunk times out (e.g. a dead BACnet device behind the controller), only that chunk's points come back as errors instead of the whole controller's scrape failing — large controllers with thousands of points otherwise exceed every timeout on the path.

Discoveries run in a dedicated thread pool of `discovery_workers` threads, separate from the HTTP scrape pool, so slow discoveries do not starve value fetches. Concurrent scrapes of the same controller share one in-flight discovery instead of triggering duplicate API calls.

The cache is persisted to `cache_file` every minute, on shutdown (SIGTERM/SIGINT), and reloaded on startup, so restarting the exporter does not trigger a wave of discoveries against the Enteliweb server.

## Prometheus Configuration

Run a single exporter process per Enteliweb server and list all controllers as targets. Prometheus relabels them into the `?controller=` query parameter at scrape time.

See `prometheus.yml.example` for a full example:

```yaml
global:
  scrape_interval: 60s

scrape_configs:
  - job_name: 'enteliweb'
    scrape_timeout: 60s
    metrics_path: '/metrics'
    static_configs:
      - targets:
          - '//site/1000'
          - '//site/2000'
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_controller
      - target_label: __address__
        replacement: 'localhost:8085'
      - source_labels: [__param_controller]
        target_label: instance
```

How it works:

1. Each controller ref is listed as a `target` (e.g. `//site/1000`)
2. The first relabel rule copies `__address__` (the controller ref) into `__param_controller` — this becomes the `?controller=` query parameter
3. The second rule replaces `__address__` with the actual exporter address (`localhost:8085`)
4. The third rule sets the `instance` label to the controller ref so dashboards display it cleanly

Set `scrape_timeout` to at least `60s` — discovering and fetching points can take time on the first scrape.

## Fetching Controller Programs

The exporter can download all controller programs and save them to `controller_programs/`:

```bash
python enteliweb-exporter.py config.ini --get-programs //site/10000
```

This resolves the device, finds all `PG` objects, and writes each program to a text file. The exporter exits after saving.

## Generating the Prometheus Target List

The exporter can list every controller on the server (`//*/*.DEV*`) and generate a complete Prometheus scrape config with one target per controller:

```bash
# Write to a file
python enteliweb-exporter.py config.ini --get-targets prometheus.yml

# Or print to stdout
python enteliweb-exporter.py config.ini --get-targets
```

The generated config uses the exporter port from `config.ini` for the `__address__` relabel rule. Run this whenever controllers are added or removed to refresh the target list.

## Architecture

One exporter process serves all controllers. Prometheus drives the scrape loop and passes the controller reference via the query parameter. The exporter handles login, CSRF tokens, session expiry, and point discovery transparently.
