import requests
import json
import random
import sys
import re
import base64
import configparser
import logging
import argparse
import resource
import signal
import http.server
import socket
import socketserver
import time
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from bs4 import BeautifulSoup
from urllib.parse import quote, urlparse, parse_qs


class EnteliwebExporter:
    # Buckets (seconds) for the discovery duration histogram
    DISCOVERY_BUCKETS = (1, 2, 5, 10, 30, 60, 120, 300)

    def __init__(self, host, verify, discovery_ttl=86400, discovery_workers=4,
                 cache_file=None, http_pool_size=None):
        self.host = host
        self.verify = verify
        self.discovery_ttl = discovery_ttl  # base TTL; actual expiry is randomised ±25%
        self.lock = threading.RLock()
        self._point_cache = {}
        self._discovery_futures = {}
        self._logging_in = False  # guard against concurrent re-login

        # Self-metrics state (rendered on GET /metrics without ?controller=)
        self.started = time.time()
        self._login_count = 0
        self.last_login = None
        self._scrapes = {}
        self._scrape_rejections = 0
        self._discovery_count = 0
        self._discovery_failures = 0
        self._discovery_wait_timeouts = 0
        self._discovery_bucket_counts = [0] * (len(self.DISCOVERY_BUCKETS) + 1)
        self._discovery_sum = 0.0
        self._cache_save_errors = 0
        self._last_cache_save = None

        # The session is shared by all scrape and discovery threads; the
        # connection pool must cover them or each request churns a fresh
        # TLS connection.
        pool_size = http_pool_size or (discovery_workers + 20)
        adapter = requests.adapters.HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        self.session = requests.Session()
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)

        # Dedicated pool for point discovery, separate from the HTTP scrape
        # pool, so slow discoveries do not starve value fetches.
        self.discovery_pool = ThreadPoolExecutor(
            max_workers=discovery_workers, thread_name_prefix='discovery')
        # Max seconds a scrape will wait for a discovery before answering 503
        # and deferring to the next scrape.  Must not exceed the Prometheus
        # scrape_timeout or the client socket is held as a zombie.
        self.discovery_wait = 60

        if cache_file:
            self.cache_file = cache_file
            self._load_cache()
            self._cache_saver = threading.Thread(
                target=self._cache_save_loop, args=(60,), daemon=True)
            self._cache_saver.start()

    def _load_cache(self):
        try:
            with open(self.cache_file, 'r') as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            logging.warning("Could not load discovery cache %s: %s", self.cache_file, e)
            return
        count = 0
        with self.lock:
            for ref, entry in data.items():
                if not isinstance(entry, dict) or 'points' not in entry or 'timestamp' not in entry:
                    continue
                self._point_cache[ref] = {
                    'points': entry['points'],
                    'timestamp': entry['timestamp'],
                    'ttl': entry.get('ttl', self.discovery_ttl),
                    'device_info': entry.get('device_info', {}),
                }
                count += 1
        logging.info("Loaded %d cached discoveries from %s", count, self.cache_file)

    def _save_cache(self):
        with self.lock:
            snapshot = dict(self._point_cache)
        tmp = self.cache_file + '.tmp'
        try:
            with open(tmp, 'w') as f:
                json.dump(snapshot, f)
            os.replace(tmp, self.cache_file)
            with self.lock:
                self._last_cache_save = time.time()
        except OSError as e:
            logging.error("Could not save discovery cache %s: %s", self.cache_file, e)
            with self.lock:
                self._cache_save_errors += 1

    def _cache_save_loop(self, interval):
        while True:
            time.sleep(interval)
            self._save_cache()

    def note_scrape_result(self, result):
        with self.lock:
            self._scrapes[result] = self._scrapes.get(result, 0) + 1

    def note_rejection(self):
        with self.lock:
            self._scrape_rejections += 1

    def note_discovery(self, elapsed):
        """Record a completed discovery's duration in the histogram."""
        with self.lock:
            self._discovery_count += 1
            self._discovery_sum += elapsed
            for i, le in enumerate(self.DISCOVERY_BUCKETS):
                if elapsed <= le:
                    # buckets are cumulative (le): bump this and all wider
                    for j in range(i, len(self._discovery_bucket_counts)):
                        self._discovery_bucket_counts[j] += 1
                    break

    def note_discovery_failure(self):
        with self.lock:
            self._discovery_failures += 1

    def note_discovery_wait_timeout(self):
        with self.lock:
            self._discovery_wait_timeouts += 1

    @staticmethod
    def _check_captcha(response):
        try:
            result = response.json()
        except json.JSONDecodeError:
            return  # not JSON — let the caller handle it
        if result.get("lockoutMsg") == "showcaptcha":
            logging.error(
                "Captcha required from %s (status %d) — "
                "sleeping 60s and exiting",
                response.url, response.status_code)
            time.sleep(60)
            os._exit(1)

    def update_csrf_token(self):
        with self.session.get(
            "{}/enteliweb/wssession/getsessioninfo".format(self.host),
            verify=self.verify,
            timeout=60,
        ) as r:
            try:
                data = r.json()
            except json.JSONDecodeError:
                logging.error(
                    "Exiting: could not fetch CSRF token from %s — "
                    "status %d, first 500 chars: %s",
                    r.url, r.status_code, r.text[:500])
                os._exit(1)
            self.csrf_token = data["token"]

    def login(self, username, password):
        with self.lock:
            with self.session.post(
                "{}/enteliweb/index/verify".format(self.host),
                data={
                    "username": base64.b64encode(username.encode('ascii')),
                    "password": base64.b64encode(password.encode('ascii')),
                },
                verify=self.verify,
                timeout=60,
            ) as r:
                self._check_captcha(r)
                try:
                    result = r.json()
                except json.JSONDecodeError:
                    self._save_response_and_exit(r)
                lockout_msg = result.get("lockoutMsg")
                if lockout_msg:
                    logging.warning("lockoutMsg: %s", lockout_msg)
                if not result["success"]:
                    logging.error(
                        "Exiting: login to %s failed — status %d, response: %s",
                        self.host, r.status_code, r.text[:500])
                    os._exit(1)
                logging.info("Login successful")
                self.username = username
                self.password = password
                self.update_csrf_token()
                self._login_count += 1
                self.last_login = time.time()

    @staticmethod
    def _save_response_and_exit(response):
        with open("debug_response.html", 'w') as f:
            f.write(response.text)
        logging.error(
            "Exiting: JSON parse failed for %s (status %d) — "
            "raw response saved to debug_response.html",
            response.url, response.status_code)
        os._exit(1)

    def _get_device_list(self):
        with self.session.get(
            "{}/enteliweb/wsds/getdevicelist?ObjRef=%2F%2F*%2F*.DEV*&searchStr="
            .format(self.host),
            verify=self.verify,
            timeout=60,
        ) as r:
            try:
                return json.loads(r.text)
            except json.JSONDecodeError:
                self._save_response_and_exit(r)

    def fetch_device_list(self):
        """Return the set of controller refs (without .DEV suffix) on the server."""
        data = self._get_device_list()
        refs = set()
        for devices in data['deviceList'].values():
            for ctrl in devices:
                ref = ctrl['Ref']
                if '.DEV' in ref:
                    refs.add(ref.rsplit('.DEV', 1)[0])
        return refs

    def _resolve_device_info(self, controller_ref):
        data = self._get_device_list()
        for platform in data['deviceList']:
            for ctrl in data['deviceList'][platform]:
                if ctrl['Ref'].startswith(controller_ref.rstrip('/') + '.'):
                    return {
                        'ref': ctrl['Ref'],
                        'name': ctrl.get('Name', ''),
                        'platform': platform,
                        'model_name': ctrl.get('ModelName', ''),
                    }
        logging.error(
            "Exiting: no device ref found for controller %s — "
            "got %d devices from %s",
            controller_ref,
            sum(len(v) for v in data['deviceList'].values()),
            self.host)
        os._exit(1)

    def discover_points(self, controller_ref):
        start = time.time()
        device_info = self._resolve_device_info(controller_ref)
        device_ref = device_info['ref']
        with self.session.post(
            "{}/enteliweb/wsdevice/objectlist".format(self.host),
            data={
                "ObjRef": '["{}"]'.format(device_ref),
                "_csrfToken": self.csrf_token,
                "query": "",
                "sort": "ObjectInstance ASC",
            },
            verify=self.verify,
            timeout=60,
        ) as r:
            if r.status_code == 401:
                logging.info("Login expired during discovery, logging in again")
                with self.lock:
                    if not self._logging_in:
                        self._logging_in = True
                        try:
                            self.login(self.username, self.password)
                        finally:
                            self._logging_in = False
                device_info = self._resolve_device_info(controller_ref)
                device_ref = device_info['ref']
                with self.session.post(
                    "{}/enteliweb/wsdevice/objectlist".format(self.host),
                    data={
                        "ObjRef": '["{}"]'.format(device_ref),
                        "_csrfToken": self.csrf_token,
                        "query": "",
                        "sort": "ObjectInstance ASC",
                    },
                    verify=self.verify,
                    timeout=60,
                ) as r:
                    pass  # use retried response below
            try:
                objects = json.loads(r.text)['objects']
            except json.JSONDecodeError:
                self._save_response_and_exit(r)
            points = []
            for obj in objects:
                if re.search(r'\.(AI|AO|AV|BI|BO|CO|BV)\d+', obj['FullRef'], re.IGNORECASE):
                    points.append({
                        'full_ref': obj['FullRef'],
                        'name': obj.get('Name', ''),
                    })
        elapsed = time.time() - start
        logging.info(f"Discovered {len(points)} points on {controller_ref} in {elapsed:.1f}s")
        return points, device_info

    def _run_discovery(self, controller_ref):
        """Pool task: discover points, then populate the cache.

        The cache is written here (not by the waiters) so it is populated
        even when every waiter has already timed out with a 503.
        """
        start = time.monotonic()
        try:
            points, device_info = self.discover_points(controller_ref)
        except Exception:
            self.note_discovery_failure()
            raise
        self.note_discovery(time.monotonic() - start)
        ttl = random.randint(int(self.discovery_ttl * 0.75),
                             int(self.discovery_ttl * 1.25))
        with self.lock:
            self._point_cache[controller_ref] = {
                'points': points, 'timestamp': time.time(), 'ttl': ttl,
                'device_info': device_info,
            }
            self._discovery_futures.pop(controller_ref, None)
        return points, device_info

    def _get_or_discover(self, controller_ref):
        with self.lock:
            now = time.time()
            cached = self._point_cache.get(controller_ref)
            if cached and (now - cached['timestamp']) < cached['ttl']:
                return cached['points'], cached['device_info']
            # Concurrent scrapes of the same controller share one in-flight
            # discovery; only the first submitter queues work on the pool.
            future = self._discovery_futures.get(controller_ref)
            if future is None:
                future = self.discovery_pool.submit(self._run_discovery, controller_ref)
                self._discovery_futures[controller_ref] = future
        try:
            return future.result(timeout=self.discovery_wait)
        except FutureTimeout:
            # Bounded wait: a discovery queued behind slow ones must not hold
            # the client socket (and its worker thread) indefinitely — that
            # exhausted file descriptors during a cold-cache drain.  The
            # discovery keeps running and the cache is filled by _run_discovery.
            logging.warning(
                "Discovery for %s still running after %ss — deferring to next scrape",
                controller_ref, self.discovery_wait)
            self.note_discovery_wait_timeout()
            return None
        except Exception:
            with self.lock:
                if self._discovery_futures.get(controller_ref) is future:
                    del self._discovery_futures[controller_ref]
            raise

    # Points per getvalue call.  One dead BACnet device then stalls at most
    # one chunk's timeout instead of the whole controller's fetch — the 2,300-
    # point controllers otherwise exceed every timeout on the path.
    GETVALUE_CHUNK = 250

    def _fetch_values(self, refs):
        values = {}
        for i in range(0, len(refs), self.GETVALUE_CHUNK):
            chunk = refs[i:i + self.GETVALUE_CHUNK]
            try:
                values.update(self._fetch_values_chunk(chunk))
            except requests.exceptions.RequestException as e:
                logging.error("getvalue chunk of %d points failed: %s", len(chunk), e)
                values.update((ref, None) for ref in chunk)
        return [(ref, values[ref]) for ref in refs]

    def _fetch_values_chunk(self, refs):
        refs_str = '.Present_Value,'.join(refs) + '.Present_Value'
        data = {
            "input": refs_str,
            "_csrfToken": self.csrf_token,
        }
        with self.session.post(
            "{}/enteliweb/wsbacv3/getvalue".format(self.host),
            data=data,
            verify=self.verify,
            timeout=60,
        ) as r:
            if r.status_code == 401:
                logging.info("Login expired during value fetch, logging in again")
                with self.lock:
                    if not self._logging_in:
                        self._logging_in = True
                        try:
                            self.login(self.username, self.password)
                        finally:
                            self._logging_in = False
                data["_csrfToken"] = self.csrf_token
                with self.session.post(
                    "{}/enteliweb/wsbacv3/getvalue".format(self.host),
                    data=data,
                    verify=self.verify,
                    timeout=60,
                ) as r:
                    if r.status_code == 401:
                        logging.error(
                            "Exiting: value fetch still 401 after re-login — "
                            "status %d, response: %s",
                            r.status_code, r.text[:500])
                        os._exit(1)
                    return self._parse_values(r.text, refs)
            return self._parse_values(r.text, refs)

    @staticmethod
    def _parse_values(response_text, refs):
        returned_values = response_text.lstrip('[').rstrip(']').split(',')[:-3]
        values = []
        for value in returned_values:
            try:
                v = value.strip('"')
                if v == 'inactive':
                    values.append(float(-1))
                elif v == 'active':
                    values.append(float(1))
                else:
                    values.append(float(v))
            except ValueError:
                values.append(None)
        return list(zip(refs, values))

    def collect_controller(self, controller_ref, handler=None):
        lines = []
        metric_name = 'enteliweb_value'
        lines.append(f'# HELP {metric_name} Current value')
        lines.append(f'# TYPE {metric_name} gauge')

        result = self._get_or_discover(controller_ref)

        if handler and handler.wfile.closed:
            return  # client disconnected during discovery, save remaining work

        if result is None:
            self.note_scrape_result('discovery_pending')
            msg = 'Discovery for {} still in progress — retry on next scrape\n'.format(controller_ref)
            return (503, msg)

        points, device_info = result

        platform = device_info.get('platform', '').replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
        model = device_info.get('model_name', '').replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
        controller_name = device_info.get('name', '').replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')

        refs = [p['full_ref'] for p in points]

        if not refs:
            self.note_scrape_result('success')
            return '\n'.join(lines)

        values = self._fetch_values(refs)

        if all(val is None for _, val in values):
            logging.debug("Controller %s appears to be offline — all points returned invalid values", controller_ref)
            self.note_scrape_result('offline')
            msg = 'Controller {} appears to be offline — all points returned invalid values\n'.format(controller_ref)
            return (503, msg)

        point_map = {p['full_ref']: p for p in points}
        for ref, val in sorted(values, key=lambda x: x[0]):
            if val is None:
                logging.error("Could not convert value of sensor %s", ref)
                continue
            info = point_map.get(ref, {})
            label = info.get('name', '')
            label = label.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
            lines.append(
                f'{metric_name}{{bacnet_id="{ref}", label="{label}", '
                f'platform="{platform}", model="{model}", controller_name="{controller_name}"}} '
                f'{val}')

        self.note_scrape_result('success')
        return '\n'.join(lines)

    def get_controller_program(self, obj_ref):
        url = "{}/enteliweb/object/display?ObjRef={}".format(self.host, quote(obj_ref, safe=''))
        with self.session.get(url, verify=self.verify, timeout=30) as r:
            soup = BeautifulSoup(r.text, 'html.parser')
            editor_div = soup.find('div', id='div_Program_Editor')
            if not editor_div:
                return None
            textarea = editor_div.find('textarea', id='Editor')
            if not textarea:
                return None
            raw = textarea.get_text()
            return json.loads(raw)[0]

    def fetch_controller_programs(self, controller_ref):
        device_info = self._resolve_device_info(controller_ref)
        device_ref = device_info['ref']
        with self.session.post(
            "{}/enteliweb/wsdevice/objectlist".format(self.host),
            data={
                "ObjRef": '["{}"]'.format(device_ref),
                "_csrfToken": self.csrf_token,
                "query": "",
                "sort": "ObjectInstance ASC",
            },
            verify=self.verify,
            timeout=60,
        ) as r:
            try:
                objects = json.loads(r.text)['objects']
            except json.JSONDecodeError:
                self._save_response_and_exit(r)

        program_dir = 'controller_programs'
        os.makedirs(program_dir, exist_ok=True)
        count = 0
        for obj in objects:
            if re.search(r'\.PG\d+$', obj['FullRef'], re.IGNORECASE):
                program_code = self.get_controller_program(obj['FullRef'])
                if program_code is not None:
                    safe_name = re.sub(r'[^a-zA-Z0-9_\-]', '_', obj['FullRef'])
                    filepath = os.path.join(program_dir, safe_name + '.txt')
                    with open(filepath, 'w') as f:
                        f.write(program_code)
                    logging.info(f"Saved program for {obj['FullRef']} to {filepath}")
                    count += 1
        logging.info(f"Fetched {count} programs for {controller_ref} to {program_dir}/")


def open_files():
    """Open file descriptors in this process, -1 if the OS does not expose them."""
    try:
        return len(os.listdir('/dev/fd'))
    except OSError:
        return -1


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    # One-shot connections.  With HTTP/1.0 responses BaseHTTPRequestHandler
    # still decides keep-alive from the *request*: a keep-alive client
    # (e.g. Prometheus) would leave the handler blocked in readline() on the
    # idle socket, pinning a pool worker forever.  Closing after every
    # response keeps the bounded pools free.

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        # A scrape failure must answer with an HTTP error, never a bare
        # connection close — a close without a full response makes the
        # scraper report "connection reset by peer".
        self._responded = False
        try:
            if self.path.startswith('/metrics'):
                self._handle_metrics()
            elif self.path == '/health':
                self._respond(200, 'OK\n')
            else:
                self._respond(404, 'Not found\n')
        except (BrokenPipeError, ConnectionResetError):
            logging.debug("Client gone during %s", self.path)
        except Exception:
            logging.exception("Error handling %s", self.path)
            if not self._responded:
                self._respond(500, 'Internal exporter error\n')

    def _respond(self, status, body, content_type='text/plain; charset=utf-8'):
        try:
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body.encode('utf-8'))
            self.close_connection = True
            self._responded = True
        except OSError:
            pass  # client already gone

    def _handle_metrics(self):
        logging.debug(f"GET {self.path}")
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        controller = params.get('controller', [None])[0]
        if not controller:
            self._respond(200, self._self_metrics(), 'text/plain; version=0.0.4; charset=utf-8')
            return
        controller = controller.split(':')[0]
        logging.debug(f"Controller: {controller}")

        try:
            body = eweb.collect_controller(controller, self)
        except requests.exceptions.RequestException as e:
            # Expected under load (slow or unreachable Enteliweb) — one line,
            # no traceback; the controller scrapes again next cycle.
            logging.error("Scrape of %s failed: %s", controller, e)
            self._note_error()
            if not self._responded:
                self._respond(500, 'Upstream request failed\n')
            return
        except Exception:
            self._note_error()
            raise
        if body is None:
            return  # client disconnected during discovery
        if isinstance(body, tuple):
            status_code, error_body = body
            self._respond(status_code, error_body)
            return

        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Connection', 'close')
        self.end_headers()
        self._responded = True
        self.wfile.write(body.encode('utf-8'))
        self.close_connection = True

    @staticmethod
    def _g(attr, default):
        """Attribute of the module-level exporter, or a default (offline
        tests substitute a fake exporter without self-metrics state)."""
        return getattr(eweb, attr, default)

    @classmethod
    def _note_error(cls):
        note = getattr(eweb, 'note_scrape_result', None)
        if note is not None:
            note('error')

    def _self_metrics(self):
        """Exporter self-metrics: pools, queue depth, session, discovery, cache.

        Scraped via GET /metrics without a ?controller= parameter.
        """
        g = self._g
        now = time.time()
        with self.server._pending_lock:
            pending, active = self.server._pending, self.server._active
        pool = g('discovery_pool', None)
        pool_queue = pool._work_queue.qsize() if pool is not None else 0
        futures = g('_discovery_futures', None)
        point_cache = g('_point_cache', None)
        lock = g('lock', None)
        if lock is not None:
            with lock:
                snapshot = dict(point_cache) if point_cache else {}
        else:
            snapshot = dict(point_cache) if point_cache else {}
        points_total = 0
        oldest = 0.0
        for entry in snapshot.values():
            points_total += len(entry.get('points', []))
            oldest = max(oldest, now - entry.get('timestamp', now))
        scrapes = g('_scrapes', {})
        buckets = g('_discovery_bucket_counts', [])
        last_login = g('last_login', None)
        last_save = g('_last_cache_save', None)
        lines = [
            '# HELP enteliweb_uptime_seconds Time since the exporter started',
            '# TYPE enteliweb_uptime_seconds gauge',
            f'enteliweb_uptime_seconds {now - g("started", now):.0f}',
            '# HELP enteliweb_relogins_total Logins after the initial one (session expiries)',
            '# TYPE enteliweb_relogins_total counter',
            f'enteliweb_relogins_total {max(0, g("_login_count", 0) - 1)}',
            '# HELP enteliweb_session_age_seconds Time since the last successful login',
            '# TYPE enteliweb_session_age_seconds gauge',
            f'enteliweb_session_age_seconds {now - last_login if last_login else 0:.0f}',
            '# HELP enteliweb_scrapes_total Controller scrapes by outcome',
            '# TYPE enteliweb_scrapes_total counter',
        ]
        for result in ('success', 'discovery_pending', 'offline', 'error'):
            lines.append(f'enteliweb_scrapes_total{{result="{result}"}} {scrapes.get(result, 0)}')
        lines += [
            '# HELP enteliweb_scrape_rejected_total Connections refused (scrape queue full)',
            '# TYPE enteliweb_scrape_rejected_total counter',
            f'enteliweb_scrape_rejected_total {g("_scrape_rejections", 0)}',
            '# HELP enteliweb_scrape_queue_depth Scrape requests waiting for a worker',
            '# TYPE enteliweb_scrape_queue_depth gauge',
            f'enteliweb_scrape_queue_depth {pending}',
            '# HELP enteliweb_scrape_queue_max Maximum queued scrape requests before 503',
            '# TYPE enteliweb_scrape_queue_max gauge',
            f'enteliweb_scrape_queue_max {self.server.max_pending}',
            '# HELP enteliweb_scrape_workers_active Scrape workers handling a request',
            '# TYPE enteliweb_scrape_workers_active gauge',
            f'enteliweb_scrape_workers_active {active}',
            '# HELP enteliweb_discovery_total Completed point discoveries',
            '# TYPE enteliweb_discovery_total counter',
            f'enteliweb_discovery_total {g("_discovery_count", 0)}',
            '# HELP enteliweb_discovery_duration_seconds Discovery duration by controller',
            '# TYPE enteliweb_discovery_duration_seconds histogram',
        ]
        for le, count in zip(g('DISCOVERY_BUCKETS', ()), buckets):
            lines.append(f'enteliweb_discovery_duration_seconds_bucket{{le="{le}"}} {count}')
        lines.append(f'enteliweb_discovery_duration_seconds_bucket{{le="+Inf"}} {buckets[-1] if buckets else 0}')
        lines += [
            f'enteliweb_discovery_duration_seconds_sum {g("_discovery_sum", 0.0):.3f}',
            f'enteliweb_discovery_duration_seconds_count {buckets[-1] if buckets else 0}',
            '# HELP enteliweb_discovery_failures_total Discoveries that raised an exception',
            '# TYPE enteliweb_discovery_failures_total counter',
            f'enteliweb_discovery_failures_total {g("_discovery_failures", 0)}',
            '# HELP enteliweb_discovery_wait_timeouts_total Scrapes deferred (discovery still running after 60s)',
            '# TYPE enteliweb_discovery_wait_timeouts_total counter',
            f'enteliweb_discovery_wait_timeouts_total {g("_discovery_wait_timeouts", 0)}',
            '# HELP enteliweb_discovery_queue_depth Controllers with an in-flight discovery',
            '# TYPE enteliweb_discovery_queue_depth gauge',
            f'enteliweb_discovery_queue_depth {len(futures) if futures is not None else 0}',
            '# HELP enteliweb_discovery_pool_queued Discoveries queued in the worker pool',
            '# TYPE enteliweb_discovery_pool_queued gauge',
            f'enteliweb_discovery_pool_queued {pool_queue}',
            '# HELP enteliweb_cached_controllers Controllers with a cached point list',
            '# TYPE enteliweb_cached_controllers gauge',
            f'enteliweb_cached_controllers {len(snapshot)}',
            '# HELP enteliweb_points_cached_total Total cached points across all controllers',
            '# TYPE enteliweb_points_cached_total gauge',
            f'enteliweb_points_cached_total {points_total}',
            '# HELP enteliweb_cache_oldest_age_seconds Age of the oldest cached discovery (seconds)',
            '# TYPE enteliweb_cache_oldest_age_seconds gauge',
            f'enteliweb_cache_oldest_age_seconds {oldest:.0f}',
            '# HELP enteliweb_cache_save_errors_total Failed cache file saves',
            '# TYPE enteliweb_cache_save_errors_total counter',
            f'enteliweb_cache_save_errors_total {g("_cache_save_errors", 0)}',
            '# HELP enteliweb_cache_last_save_age_seconds Time since the last successful cache save',
            '# TYPE enteliweb_cache_last_save_age_seconds gauge',
            f'enteliweb_cache_last_save_age_seconds {now - last_save if last_save else 0:.0f}',
            '# HELP enteliweb_open_files Open file descriptors in this process',
            '# TYPE enteliweb_open_files gauge',
            f'enteliweb_open_files {open_files()}',
        ]
        return '\n'.join(lines) + '\n'


class BoundedThreadPoolHTTPServer(socketserver.TCPServer):
    """HTTP server that processes requests in a fixed-size thread pool.

    Unlike ThreadingHTTPServer (which spawns an unbounded new thread per
    request), this server reuses a bounded pool of worker threads.  If all
    workers are busy, incoming connections queue up — but the queue is also
    bounded: every queued connection holds an open file descriptor, so an
    unbounded queue exhausts the process FD limit under sustained overload.
    """
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, RequestHandlerClass, max_workers=10, max_pending=None,
                 on_reject=None):
        super().__init__(server_address, RequestHandlerClass)
        self.on_reject = on_reject
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        # Control-plane requests (self-metrics, /health) never queue behind
        # controller scrapes — they must stay readable while the scrape
        # queue is saturated.
        self.control_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix='control')
        self.max_pending = max_pending if max_pending is not None else max_workers * 8
        self._pending = 0
        self._active = 0
        self._pending_lock = threading.Lock()

    def process_request(self, request, client_address):
        # Peek the request line without consuming it (MSG_PEEK).
        request.settimeout(0.2)
        try:
            head = request.recv(128, socket.MSG_PEEK)
        except OSError:
            head = b''
        is_control = bool(head) and head.startswith(b'GET ') and b'controller=' not in head
        # Control-plane requests get a finite read timeout so a stalling or
        # half-dead client cannot pin the (tiny) control pool; the handler
        # catches socket.timeout and closes the connection.
        request.settimeout(10 if is_control else None)
        if is_control:
            self.control_executor.submit(
                self.process_request_thread, request, client_address, count_active=False)
            return

        with self._pending_lock:
            if self._pending >= self.max_pending:
                logging.debug(
                    "Rejecting connection from %s — %d requests already pending "
                    "(max %d)", client_address, self._pending, self.max_pending)
                if self.on_reject is not None:
                    self.on_reject()
                self._reject(request)
                return
            self._pending += 1

        try:
            self.executor.submit(self.process_request_thread, request, client_address)
        except RuntimeError:
            with self._pending_lock:
                self._pending -= 1
            request.close()

    def process_request_thread(self, request, client_address, count_active=True):
        if count_active:
            with self._pending_lock:
                self._active += 1
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            if count_active:
                with self._pending_lock:
                    self._active -= 1
                    self._pending -= 1

    @staticmethod
    def _reject(request):
        """Answer 503 so the scraper records a clean error, not a reset.

        Closing a socket that still has the request in its receive buffer
        makes the kernel reply with RST, which the scraper reports as
        'connection reset by peer'.
        """
        try:
            body = b'Server busy - retry on next scrape\n'
            request.settimeout(0.05)
            request.recv(65536)  # drain the request so close() sends FIN, not RST
            request.sendall(
                b'HTTP/1.1 503 Service Unavailable\r\n'
                b'Content-Type: text/plain; charset=utf-8\r\n'
                b'Connection: close\r\n'
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
        except OSError:
            pass
        finally:
            request.close()

    def server_close(self):
        # socketserver calls server_close() from __init__ when bind() fails,
        # before self.executor exists.
        for name in ('executor', 'control_executor'):
            pool = getattr(self, name, None)
            if pool is not None:
                pool.shutdown(wait=True)
        super().server_close()


def build_prometheus_config(controller_refs, port):
    """Render a prometheus.yml with one target per controller ref."""
    def sort_key(ref):
        directory, _, device = ref.rpartition('/')
        m = re.match(r'^(.*?)(\d+)$', device)
        device_key = (m.group(1), int(m.group(2))) if m else (device, 0)
        return (directory, device_key)

    lines = [
        'global:',
        '  scrape_interval: 60s',
        '',
        'scrape_configs:',
        "  - job_name: 'enteliweb'",
        '    scrape_timeout: 60s',
        "    metrics_path: '/metrics'",
        '    static_configs:',
        '      - targets:',
    ]
    lines.extend(
        "          - '{}'".format(ref) for ref in sorted(controller_refs, key=sort_key))
    lines += [
        '    relabel_configs:',
        '      - source_labels: [__address__]',
        '        target_label: __param_controller',
        '      - target_label: __address__',
        "        replacement: 'localhost:{}'".format(port),
        '      - source_labels: [__param_controller]',
        '        target_label: instance',
        # Exporter self-metrics (queue depth, workers, cache) — no relabeling
        "  - job_name: 'enteliweb-exporter'",
        "    metrics_path: '/metrics'",
        '    static_configs:',
        '      - targets:',
        "          - 'localhost:{}'".format(port),
        '',
    ]
    return '\n'.join(lines)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Enteliweb exporter')
    parser.add_argument('config')
    parser.add_argument('--log-level', default='INFO')
    parser.add_argument(
        '--get-programs', action='store',
        help='Fetch all programs from a controller and save to '
        'controller_programs/. Pass the controller ref, e.g. //site/10000')
    parser.add_argument(
        '--get-targets', action='store', nargs='?', const='-', default=None,
        help='Generate a Prometheus scrape config listing all controllers as targets. '
        'Writes to the given file, or to stdout if no file is given')
    args = parser.parse_args()

    config = configparser.ConfigParser()
    config.read(args.config)

    logging.basicConfig(level=args.log_level, format='%(asctime)s %(levelname)s %(message)s')

    if config['enteliweb']['insecure'] == 'true':
        import urllib3
        urllib3.disable_warnings()
        verify = False
    else:
        verify = True

    # Worst-case open files: pending queue (8x workers) + workers + upstream
    # connection pool — ~505 at max_workers=50, above macOS' 256 default.
    # Without headroom, a full queue turns into EMFILE and even the
    # self-metrics endpoint stops answering.
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 4096:
            resource.setrlimit(resource.RLIMIT_NOFILE, (4096, max(hard, 4096)))
            logging.info("Raised open-file limit from %d to 4096", soft)
    except (OSError, ValueError) as e:
        logging.warning(
            "Could not raise open-file limit: %s — a saturated scrape queue may "
            "exhaust the process file descriptors", e)

    discovery_ttl = int(config['exporter'].get('discovery_ttl', 86400))
    discovery_workers = int(config['exporter'].get('discovery_workers', 4))
    max_workers = int(config['exporter'].get('max_workers', 20))
    cache_file = config['exporter'].get('cache_file', 'discovery_cache.json')
    eweb = EnteliwebExporter(
        config['enteliweb']['host'], verify, discovery_ttl,
        discovery_workers=discovery_workers, cache_file=cache_file,
        http_pool_size=max_workers + discovery_workers)
    eweb.login(config['enteliweb']['username'], config['enteliweb']['password'])

    port = int(config['exporter']['port'])

    if args.get_programs:
        eweb.fetch_controller_programs(args.get_programs)
        sys.exit(0)

    if args.get_targets is not None:
        refs = eweb.fetch_device_list()
        logging.info('Found %d controllers', len(refs))
        config_text = build_prometheus_config(refs, port)
        if args.get_targets == '-':
            sys.stdout.write(config_text)
        else:
            with open(args.get_targets, 'w') as f:
                f.write(config_text)
        sys.exit(0)

    httpd = BoundedThreadPoolHTTPServer(
        ('', port), MetricsHandler, max_workers=max_workers,
        on_reject=eweb.note_rejection)

    def _save_cache_and_exit(signum, _frame):
        # serve_forever() runs on the main thread, so shutdown() (which waits
        # for the serve loop to notice) would deadlock from here — save the
        # cache and terminate the process directly.
        logging.info("Received signal %d — saving discovery cache and exiting", signum)
        if hasattr(eweb, 'cache_file'):
            eweb._save_cache()
        os._exit(0)

    signal.signal(signal.SIGTERM, _save_cache_and_exit)
    signal.signal(signal.SIGINT, _save_cache_and_exit)

    logging.info(f'Serving metrics on port {port} (max {max_workers} concurrent workers)')
    httpd.serve_forever()
