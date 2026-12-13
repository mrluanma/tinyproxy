#!/usr/bin/env python3
"""Protocol-level regression tests for tinyproxy.

The historical integration suite uses a simple web client and server, which is
sufficient for happy-path testing but cannot inspect the exact bytes forwarded
by the proxy.  This harness starts isolated tinyproxy instances and local
capture servers, then makes assertions about the raw upstream request bytes.
"""

import argparse
import getpass
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time


class SkipTest(Exception):
    pass


class CaptureServer:
    """A small HTTP endpoint which records the exact bytes it receives."""

    def __init__(self, host="127.0.0.1", response=None):
        self.host = host
        self.response = response
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.requests = []
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stopping.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _read_available(conn):
        data = b""
        conn.settimeout(0.35)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and len(data) < 2 * 1024 * 1024:
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                if data:
                    break
                continue
            except OSError:
                break
            if not chunk:
                break
            data += chunk
        return data

    def _handle(self, conn):
        try:
            data = self._read_available(conn)
            if data:
                with self.lock:
                    self.requests.append(data)
            try:
                conn.sendall(
                    self.response if self.response is not None else
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"ok"
                )
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def clear(self):
        with self.lock:
            self.requests[:] = []

    def snapshot(self):
        with self.lock:
            return list(self.requests)

    def wait_request(self, timeout=1.5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            requests = self.snapshot()
            if requests:
                return requests[0]
            time.sleep(0.02)
        return None

    def close(self):
        self.stopping.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1.0)




class FragmentedSocks5Server:
    """A minimal SOCKS5 endpoint which deliberately fragments its replies."""

    def __init__(self, host="127.0.0.1", fragmented=True):
        self.fragmented = fragmented
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.errors = []
        self.saw_http = threading.Event()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @staticmethod
    def _recv_exact(conn, length):
        data = b""
        while len(data) < length:
            chunk = conn.recv(length - len(data))
            if not chunk:
                raise EOFError("SOCKS client closed early")
            data += chunk
        return data

    def _send_fragmented(self, conn, data):
        if not self.fragmented:
            conn.sendall(data)
            return
        for byte in data:
            conn.sendall(bytes([byte]))
            time.sleep(0.05)

    def _handle(self, conn):
        try:
            conn.settimeout(3.0)
            greeting = self._recv_exact(conn, 2)
            methods_len = greeting[1]
            self._recv_exact(conn, methods_len)
            self._send_fragmented(conn, b"\x05\x00")

            header = self._recv_exact(conn, 4)
            atyp = header[3]
            if atyp == 1:
                self._recv_exact(conn, 4)
            elif atyp == 3:
                name_len = self._recv_exact(conn, 1)[0]
                self._recv_exact(conn, name_len)
            elif atyp == 4:
                self._recv_exact(conn, 16)
            else:
                raise ValueError("unsupported SOCKS address type")
            self._recv_exact(conn, 2)
            self._send_fragmented(
                conn,
                b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00",
            )

            request = b""
            while b"\r\n\r\n" not in request and len(request) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                request += chunk
            if request.startswith(b"GET "):
                self.saw_http.set()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 2\r\n"
                    b"Connection: close\r\n"
                    b"\r\n"
                    b"ok"
                )
        except Exception as exc:
            self.errors.append(str(exc))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve(self):
        while not self.stopping.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self):
        self.stopping.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1.0)


class ConnectBlackhole:
    """A TCP listener whose accept backlog is already full."""

    def __init__(self, host="127.0.0.1"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.fillers = []
        # With a backlog of one, the first loopback connection fills the
        # queue.  Keep a second one as margin for platform differences; later
        # SYNs are then left unanswered instead of completing connect().
        for _ in range(2):
            filler = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            filler.settimeout(1.0)
            try:
                filler.connect((host, self.port))
                self.fillers.append(filler)
            except OSError:
                filler.close()
                break

    def effective(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.15)
        try:
            probe.connect((self.sock.getsockname()[0], self.port))
        except socket.timeout:
            probe.close()
            return True
        except OSError:
            probe.close()
            return False
        probe.close()
        return False

    def close(self):
        for filler in self.fillers:
            try:
                filler.close()
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass


def unused_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TinyproxyInstance:
    def __init__(self, binary, template_dir, directory, extra_config="",
                 acl_lines=None, timeout=2):
        self.binary = binary
        self.template_dir = template_dir
        self.directory = directory
        self.extra_config = extra_config
        self.acl_lines = acl_lines
        self.timeout = timeout
        self.port = unused_port()
        self.proc = None
        self.pid = None
        self.stderr_file = None
        os.makedirs(directory, exist_ok=True)
        self.config_path = os.path.join(directory, "tinyproxy.conf")
        self.log_path = os.path.join(directory, "tinyproxy.log")
        self.pid_path = os.path.join(directory, "tinyproxy.pid")
        self.stderr_path = os.path.join(directory, "stderr.log")

    def config_text(self, extra_config=None):
        if extra_config is None:
            extra_config = self.extra_config
        if self.acl_lines is None:
            acl = "Allow 127.0.0.0/8\n"
        else:
            acl = "".join(line + "\n" for line in self.acl_lines)
        default_html = os.path.join(self.template_dir, "debug.html")
        stats_html = os.path.join(self.template_dir, "stats.html")
        return (
            "User {user}\n"
            "Port {port}\n"
            "Listen 127.0.0.1\n"
            "Timeout {timeout}\n"
            "DefaultErrorFile \"{default_html}\"\n"
            "ErrorFile 400 \"{default_html}\"\n"
            "ErrorFile 403 \"{default_html}\"\n"
            "ErrorFile 501 \"{default_html}\"\n"
            "ErrorFile 502 \"{default_html}\"\n"
            "StatFile \"{stats_html}\"\n"
            "Logfile \"{log_path}\"\n"
            "PidFile \"{pid_path}\"\n"
            "LogLevel Info\n"
            "MaxClients 100\n"
            "{acl}"
            "ViaProxyName \"tinyproxy\"\n"
            "ConnectPort 443\n"
            "{extra}"
        ).format(
            user=getpass.getuser(),
            port=self.port,
            timeout=self.timeout,
            default_html=default_html,
            stats_html=stats_html,
            log_path=self.log_path,
            pid_path=self.pid_path,
            acl=acl,
            extra=extra_config,
        )

    def write_config(self, extra_config=None):
        with open(self.config_path, "w", encoding="utf-8") as fp:
            fp.write(self.config_text(extra_config))

    def read_pid(self):
        try:
            with open(self.pid_path, "r", encoding="ascii") as fp:
                return int(fp.read().strip())
        except (OSError, ValueError):
            return None

    def process_alive(self):
        if self.pid is None:
            return False
        try:
            os.kill(self.pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def start(self):
        self.write_config()
        self.stderr_file = open(self.stderr_path, "wb")
        # Run daemonized rather than with -d: tinyproxy deliberately installs
        # its SIGHUP reload handler only in daemon mode, and several tests
        # exercise reload behavior.
        self.proc = subprocess.Popen(
            [self.binary, "-c", self.config_path],
            stdout=self.stderr_file,
            stderr=subprocess.STDOUT,
        )
        try:
            launcher_status = self.proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=2.0)
            raise AssertionError("tinyproxy launcher did not exit\n" + self.debug_output())
        if launcher_status != 0:
            raise AssertionError(
                "tinyproxy launcher exited with status %s\n%s" %
                (launcher_status, self.debug_output())
            )
        self.wait_ready()

    def wait_ready(self, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.pid is None:
                self.pid = self.read_pid()
            try:
                probe = socket.create_connection(("127.0.0.1", self.port), timeout=0.1)
                probe.close()
                if self.pid is not None:
                    return
            except OSError:
                pass
            time.sleep(0.03)
        raise AssertionError("tinyproxy did not start listening\n" + self.debug_output())

    def reload(self, extra_config):
        if self.pid is None:
            raise AssertionError("cannot reload before tinyproxy startup completed")
        self.write_config(extra_config)
        os.kill(self.pid, signal.SIGHUP)
        time.sleep(0.5)
        if not self.process_alive():
            raise AssertionError(
                "tinyproxy exited during config reload\n%s" % self.debug_output()
            )
        self.wait_ready(timeout=1.0)

    def debug_output(self):
        chunks = []
        for path in (self.stderr_path, self.log_path):
            try:
                with open(path, "rb") as fp:
                    chunks.append(b"--- %s ---\n" % path.encode() + fp.read()[-4096:])
            except OSError:
                pass
        return b"\n".join(chunks).decode("utf-8", "replace")

    def stop(self):
        if self.process_alive():
            try:
                os.kill(self.pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 2.0
            while self.process_alive() and time.monotonic() < deadline:
                time.sleep(0.03)
            if self.process_alive():
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except OSError:
                    pass
        if self.stderr_file is not None:
            self.stderr_file.close()




def binary_features(binary):
    output = subprocess.check_output([binary, "-h"], stderr=subprocess.STDOUT)
    return output.decode("utf-8", "replace")


def start_or_skip_if_disabled(proxy, feature):
    try:
        proxy.start()
    except AssertionError as exc:
        if "feature that was disabled at compiletime" in str(exc):
            raise SkipTest("%s support is disabled in this build" % feature)
        raise


def exchange(proxy_port, raw, source_address=None, timeout=3.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    if source_address is not None:
        sock.bind(source_address)
    sock.connect(("127.0.0.1", proxy_port))
    sock.sendall(raw)

    response = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(0.5, remaining))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            break
        if not chunk:
            break
        response += chunk
    try:
        sock.close()
    except OSError:
        pass
    return response


def status_code(response):
    match = re.match(br"HTTP/\d\.\d\s+(\d+)", response)
    return int(match.group(1)) if match else None


def absolute_get(capture, path=b"/", extra_headers=b""):
    target = "http://127.0.0.1:%d%s" % (capture.port, path.decode("ascii"))
    return (
        b"GET " + target.encode("ascii") + b" HTTP/1.1\r\n"
        b"Host: 127.0.0.1:" + str(capture.port).encode("ascii") + b"\r\n" +
        extra_headers +
        b"\r\n"
    )


def absolute_post(capture, path, extra_headers, body):
    target = "http://127.0.0.1:%d%s" % (capture.port, path)
    return (
        b"POST " + target.encode("ascii") + b" HTTP/1.1\r\n"
        b"Host: 127.0.0.1:" + str(capture.port).encode("ascii") + b"\r\n" +
        extra_headers +
        b"\r\n" +
        body
    )


def header_line_present(data, name):
    return re.search(br"(?im)^" + re.escape(name.lower()) + br"\s*:", data.lower()) is not None


class Context:
    def __init__(self, args):
        self.args = args
        self.counter = 0

    def instance_dir(self, name):
        self.counter += 1
        return os.path.join(self.args.work_dir, "%02d-%s" % (self.counter, name))

    def tinyproxy(self, name, extra_config="", acl_lines=None, timeout=2):
        return TinyproxyInstance(
            self.args.binary,
            self.args.template_dir,
            self.instance_dir(name),
            extra_config=extra_config,
            acl_lines=acl_lines,
            timeout=timeout,
        )


def test_duplicate_connection_headers(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("duplicate-connection")
    try:
        proxy.start()
        raw = absolute_get(
            capture,
            b"/duplicate-connection",
            b"Connection: close\r\n"
            b"Connection: X-Hop-Test\r\n"
            b"X-Hop-Test: yes\r\n",
        )
        response = exchange(proxy.port, raw)
        request = capture.wait_request()
        assert request is not None, "proxied request did not reach the capture server"
        assert status_code(response) == 200, "unexpected proxy response status %r" % status_code(response)
        assert not header_line_present(request, b"x-hop-test"), (
            "duplicate Connection token was not consumed; forwarded request:\n" +
            request.decode("latin1", "replace")
        )
    finally:
        proxy.stop()
        capture.close()


def test_proxy_authorization_not_forwarded(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("proxy-authorization")
    try:
        proxy.start()
        raw = absolute_get(
            capture,
            b"/proxy-authorization",
            b"Proxy-Authorization: Basic c2VjcmV0\r\n",
        )
        exchange(proxy.port, raw)
        request = capture.wait_request()
        assert request is not None, "proxied request did not reach the capture server"
        assert not header_line_present(request, b"proxy-authorization"), (
            "inbound Proxy-Authorization was forwarded; request:\n" +
            request.decode("latin1", "replace")
        )
    finally:
        proxy.stop()
        capture.close()


def test_large_folded_header_rejected(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("large-folded-header", timeout=1)
    try:
        proxy.start()
        folded = b"X-Pad: " + (b"a" * 1000) + b"\r\n"
        for _ in range(255):
            folded += b" " + (b"a" * 1000) + b"\r\n"
        raw = absolute_get(capture, b"/large-header", folded)
        response = exchange(proxy.port, raw, timeout=4.0)
        assert capture.wait_request(timeout=0.4) is None, (
            "overlarge folded header was forwarded upstream"
        )
        assert status_code(response) == 400, (
            "overlarge folded header should produce 400, got response:\n" +
            response[:500].decode("latin1", "replace")
        )
    finally:
        proxy.stop()
        capture.close()




def test_large_response_headers_not_forwarded(ctx):
    folded = b"X-Pad: " + (b"r" * 1000) + b"\r\n"
    for _ in range(511):
        folded += b" " + (b"r" * 1000) + b"\r\n"
    capture = CaptureServer(
        response=(
            b"HTTP/1.1 200 OK\r\n" + folded +
            b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
        )
    )
    proxy = ctx.tinyproxy("large-response-header", timeout=2)
    try:
        proxy.start()
        response = exchange(proxy.port, absolute_get(capture, b"/large-response"), timeout=4.0)
        assert len(response) < 65536 and b"X-Pad:" not in response, (
            "overlarge response header block was forwarded to the client "
            "(%d response bytes)" % len(response)
        )
    finally:
        proxy.stop()
        capture.close()


def test_excess_headers_rejected_promptly(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("excess-headers", timeout=3)
    try:
        proxy.start()
        headers = b"".join(
            b"X-Index-%d: x\r\n" % index for index in range(9999)
        )
        # Deliberately omit the final empty line.  Reaching the header-count
        # limit is itself an error; the proxy must not sit silent for the
        # whole idle timeout while waiting for an entity it already rejected.
        raw = absolute_get(capture, b"/excess-headers", headers)[:-2]
        started = time.monotonic()
        response = exchange(proxy.port, raw, timeout=5.0)
        elapsed = time.monotonic() - started
        assert status_code(response) == 400, (
            "excess headers should produce 400, status=%r" % status_code(response)
        )
        assert elapsed < 2.5, (
            "header rejection was delayed by the idle timeout: %.2f seconds" % elapsed
        )
        assert capture.wait_request(timeout=0.2) is None
    finally:
        proxy.stop()
        capture.close()


def test_chunked_trailers_forwarded(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("chunked-trailers")
    try:
        proxy.start()
        body = b"1\r\nx\r\n0\r\nX-Trailer: yes\r\n\r\n"
        raw = absolute_post(
            capture,
            "/chunked-trailers",
            b"Transfer-Encoding: chunked\r\n",
            body,
        )
        exchange(proxy.port, raw)
        request = capture.wait_request()
        assert request is not None, "chunked request did not reach the capture server"
        assert b"0\r\nX-Trailer: yes\r\n\r\n" in request, (
            "chunked trailer block was not forwarded intact; request tail:\n" +
            request[-300:].decode("latin1", "replace")
        )
    finally:
        proxy.stop()
        capture.close()


def test_unsupported_transfer_encoding_rejected(ctx):
    cases = [
        (b"gzip", b"abcdef"),
        (b"gzip, chunked", b"1\r\nx\r\n0\r\n\r\n"),
        (b"chunked, gzip", b"abcdef"),
    ]
    for coding, body in cases:
        capture = CaptureServer()
        proxy = ctx.tinyproxy("te-" + coding.replace(b", ", b"-").decode("ascii"))
        try:
            proxy.start()
            raw = absolute_post(
                capture,
                "/unsupported-te",
                b"Transfer-Encoding: " + coding + b"\r\n",
                body,
            )
            response = exchange(proxy.port, raw)
            assert capture.wait_request(timeout=0.4) is None, (
                "unsupported Transfer-Encoding %s was forwarded" % coding.decode("ascii")
            )
            assert status_code(response) in (400, 501), (
                "unsupported Transfer-Encoding %s should be rejected, got response:\n%s" %
                (coding.decode("ascii"), response[:500].decode("latin1", "replace"))
            )
        finally:
            proxy.stop()
            capture.close()




def test_connect_timeout_is_bounded(ctx):
    blackhole = ConnectBlackhole()
    if not blackhole.effective():
        blackhole.close()
        raise SkipTest("full listen backlog does not blackhole connects on this system")
    proxy = ctx.tinyproxy("connect-timeout", timeout=1)
    try:
        proxy.start()
        raw = (
            b"GET http://127.0.0.1:" + str(blackhole.port).encode("ascii") +
            b"/connect-timeout HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"\r\n"
        )
        started = time.monotonic()
        response = exchange(proxy.port, raw, timeout=4.0)
        elapsed = time.monotonic() - started
        assert status_code(response) in (500, 502), (
            "blackholed connect should produce a gateway error, status=%r" % status_code(response)
        )
        assert elapsed < 2.5, (
            "connect attempt was not bounded by the configured timeout: %.2f seconds" % elapsed
        )
    finally:
        proxy.stop()
        blackhole.close()


def test_error_template_variables_substituted(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy("error-template", timeout=1)
    try:
        proxy.start()
        raw = (
            b"BIG FART http://127.0.0.1:" + str(capture.port).encode("ascii") +
            b"/bogus HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"\r\n"
        )
        response = exchange(proxy.port, raw, timeout=3.0)
        assert status_code(response) in (400, 501), (
            "bogus method did not produce an error response, status=%r" % status_code(response)
        )
        assert not re.search(br"\{[a-z]{1,32}\}", response), (
            "error page contains an unsubstituted template variable:\n" +
            response.decode("latin1", "replace")
        )
    finally:
        proxy.stop()
        capture.close()


def test_filter_type_reload(ctx):
    filter_file = os.path.join(ctx.args.work_dir, "filter-rules")
    proxy = ctx.tinyproxy("filter-type-reload", timeout=2)
    try:
        with open(filter_file, "w", encoding="utf-8") as fp:
            fp.write("*blocked*\n")
        proxy.extra_config = 'Filter "%s"\nFilterType fnmatch\n' % filter_file
        start_or_skip_if_disabled(proxy, "filtering")

        raw = (b"GET http://blocked.example/ HTTP/1.1\r\n"
               b"Host: blocked.example\r\n\r\n")
        response = exchange(proxy.port, raw)
        assert status_code(response) == 403, "initial fnmatch filter did not block"

        with open(filter_file, "w", encoding="utf-8") as fp:
            fp.write("blocked\\.example\n")
        proxy.reload('Filter "%s"\nFilterType bre\n' % filter_file)
        response = exchange(proxy.port, raw)
        assert status_code(response) == 403, "bre filter did not block after reload"

        with open(filter_file, "w", encoding="utf-8") as fp:
            fp.write("*blocked*\n")
        proxy.reload('Filter "%s"\nFilterType fnmatch\n' % filter_file)
        response = exchange(proxy.port, raw)
        assert status_code(response) == 403, "fnmatch filter did not block after second reload"
    finally:
        proxy.stop()


def upstream_request(proxy_port, target):
    return exchange(
        proxy_port,
        b"GET " + target + b" HTTP/1.1\r\n"
        b"Host: " + target.split(b"/", 3)[2] + b"\r\n"
        b"\r\n",
        timeout=4.0,
    )


def test_upstream_ipv6_slash64(ctx):
    upstream = CaptureServer()
    proxy = ctx.tinyproxy("upstream-v6-64", timeout=2)
    try:
        proxy.extra_config = 'Upstream http 127.0.0.1:%d "2001:db8::/64"\n' % upstream.port
        start_or_skip_if_disabled(proxy, "upstream")
        upstream_request(proxy.port, b"http://[2001:db8::1]/v6-range")
        request = upstream.wait_request(timeout=1.0)
        assert request is not None, "IPv6 /64 upstream rule did not match 2001:db8::1"
    finally:
        proxy.stop()
        upstream.close()



def localhost_has_ipv6():
    try:
        answers = socket.getaddrinfo("localhost", None, socket.AF_INET6, socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    return bool(answers)


def test_upstream_domain_resolution_checks_ipv6(ctx):
    if not localhost_has_ipv6():
        raise SkipTest("localhost does not resolve to an IPv6 address")
    upstream = CaptureServer()
    proxy = ctx.tinyproxy("upstream-domain-v6", timeout=2)
    try:
        proxy.extra_config = 'Upstream http 127.0.0.1:%d "::1/128"\n' % upstream.port
        start_or_skip_if_disabled(proxy, "upstream")
        direct_port = unused_port()
        target = b"http://localhost:" + str(direct_port).encode("ascii") + b"/domain-v6"
        upstream_request(proxy.port, target)
        request = upstream.wait_request(timeout=1.0)
        assert request is not None, (
            "domain upstream selection did not evaluate the localhost IPv6 answer"
        )
    finally:
        proxy.stop()
        upstream.close()


def run_upstream_order_case(ctx, name, order):
    narrow_server = CaptureServer()
    broad_server = CaptureServer()
    proxy = ctx.tinyproxy(name, timeout=2)
    try:
        broad_rule = 'Upstream http 127.0.0.1:%d "10.0.0.0/8"\n' % broad_server.port
        narrow_rule = 'Upstream http 127.0.0.1:%d "10.1.0.0/16"\n' % narrow_server.port
        if order == "broad-first":
            proxy.extra_config = broad_rule + narrow_rule
            expected_server = narrow_server
            other_server = broad_server
            expected_name = "narrow"
        else:
            proxy.extra_config = narrow_rule + broad_rule
            expected_server = broad_server
            other_server = narrow_server
            expected_name = "broad"

        start_or_skip_if_disabled(proxy, "upstream")
        upstream_request(proxy.port, b"http://10.1.2.3/overlap")
        expected_request = expected_server.wait_request(timeout=1.0)
        other_request = other_server.wait_request(timeout=0.2)
        assert expected_request is not None, (
            "documented last matching upstream rule (%s) did not receive the request" % expected_name
        )
        assert other_request is None, (
            "a non-final matching upstream rule received the request instead"
        )
    finally:
        proxy.stop()
        narrow_server.close()
        broad_server.close()


def test_upstream_last_match_broad_then_narrow(ctx):
    # Broad /8 first, narrow /16 last: the narrow endpoint is the final match.
    run_upstream_order_case(ctx, "upstream-broad-narrow", "broad-first")


def test_upstream_last_match_narrow_then_broad(ctx):
    # Narrow /16 first, broad /8 last: the broad endpoint is the final match
    # according to the documented last-match-wins semantics.
    run_upstream_order_case(ctx, "upstream-narrow-broad", "narrow-first")





def test_malformed_ports_rejected(ctx):
    proxy = ctx.tinyproxy("malformed-ports", timeout=1)
    try:
        proxy.start()
        for authority in (
            b"127.0.0.1:abc",
            b"127.0.0.1:99999",
            b"127.0.0.1:0",
            b"127.0.0.1:80abc",
        ):
            raw = (
                b"GET http://" + authority + b"/bad-port HTTP/1.1\r\n"
                b"Host: " + authority + b"\r\n"
                b"\r\n"
            )
            response = exchange(proxy.port, raw, timeout=3.0)
            assert status_code(response) == 400, (
                "malformed port in %s was silently reinterpreted, status=%r" %
                (authority.decode("ascii"), status_code(response))
            )
    finally:
        proxy.stop()


def run_socks5_case(ctx, name, fragmented):
    socks = FragmentedSocks5Server(fragmented=fragmented)
    proxy = ctx.tinyproxy(name, timeout=3)
    try:
        proxy.extra_config = "Upstream socks5 127.0.0.1:%d\n" % socks.port
        start_or_skip_if_disabled(proxy, "upstream")
        raw = (
            b"GET http://example.test/socks-fragment HTTP/1.1\r\n"
            b"Host: example.test\r\n"
            b"\r\n"
        )
        response = exchange(proxy.port, raw, timeout=5.0)
        assert status_code(response) == 200, (
            "SOCKS5 handshake failed (fragmented=%r), status=%r; fake server errors=%r" %
            (fragmented, status_code(response), socks.errors)
        )
        assert socks.saw_http.wait(timeout=0.5), (
            "SOCKS5 upstream did not receive the tunneled HTTP request"
        )
    finally:
        proxy.stop()
        socks.close()


def test_socks5_handshake_control(ctx):
    run_socks5_case(ctx, "socks5-control", fragmented=False)


def test_socks5_fragmented_handshake(ctx):
    run_socks5_case(ctx, "socks5-fragmented", fragmented=True)


def test_transparent_host_bracketed_ipv6(ctx):
    if "Transparent proxy support" not in binary_features(ctx.args.binary):
        raise SkipTest("transparent proxy support is disabled in this build")
    try:
        socket.getaddrinfo("::1", None, socket.AF_INET6, socket.SOCK_STREAM)
    except socket.gaierror:
        raise SkipTest("IPv6 loopback is unavailable")
    capture = CaptureServer(host="::1")
    proxy = ctx.tinyproxy("transparent-ipv6-host", timeout=2)
    try:
        proxy.start()
        raw = (
            b"GET /transparent-ipv6 HTTP/1.1\r\n"
            b"Host: [::1]:" + str(capture.port).encode("ascii") + b"\r\n"
            b"\r\n"
        )
        response = exchange(proxy.port, raw)
        assert status_code(response) == 200, (
            "transparent request with bracketed IPv6 Host failed, status=%r" %
            status_code(response)
        )
        assert capture.wait_request(timeout=1.0) is not None, (
            "transparent request with bracketed IPv6 Host did not reach ::1"
        )
    finally:
        proxy.stop()
        capture.close()


def reverse_proxy_instance(ctx, capture, name):
    proxy = ctx.tinyproxy(
        name,
        extra_config=(
            "ReverseOnly Yes\n"
            "ReverseMagic Yes\n"
            "ReversePath \"/foo/\" \"http://127.0.0.1:%d/\"\n" % capture.port
        ),
        timeout=2,
    )
    return proxy


def reverse_cookie_request(cookie):
    return (
        b"GET / HTTP/1.1\r\n"
        b"Host: reverse.example\r\n"
        b"Cookie: " + cookie + b"\r\n"
        b"\r\n"
    )


def test_reverse_magic_cookie_valid_value(ctx):
    capture = CaptureServer()
    proxy = reverse_proxy_instance(ctx, capture, "reverse-cookie-valid")
    try:
        start_or_skip_if_disabled(proxy, "reverse proxy")
        response = exchange(
            proxy.port,
            reverse_cookie_request(b"other=x; yummy_magical_cookie=/foo/; another=y"),
        )
        assert status_code(response) == 200, (
            "valid reverse magic cookie did not select the backend, status=%r" % status_code(response)
        )
        assert capture.wait_request(timeout=1.0) is not None
    finally:
        proxy.stop()
        capture.close()


def test_reverse_magic_cookie_rejects_suffix(ctx):
    capture = CaptureServer()
    proxy = reverse_proxy_instance(ctx, capture, "reverse-cookie-suffix")
    try:
        start_or_skip_if_disabled(proxy, "reverse proxy")
        response = exchange(
            proxy.port,
            reverse_cookie_request(b"yummy_magical_cookie=/foo/evil"),
        )
        assert status_code(response) == 400, (
            "suffixed reverse magic cookie unexpectedly selected a backend, status=%r" %
            status_code(response)
        )
        assert capture.wait_request(timeout=0.3) is None, (
            "suffixed reverse magic cookie reached the backend"
        )
    finally:
        proxy.stop()
        capture.close()


def reverse_dns_bypass_name():
    client_ip = "127.0.0.2"
    try:
        reverse_name = socket.gethostbyaddr(client_ip)[0].lower().rstrip(".")
    except (socket.herror, socket.gaierror, OSError):
        raise SkipTest("127.0.0.2 has no reverse hostname on this system")
    if not re.match(r"^[a-z0-9._-]+$", reverse_name):
        raise SkipTest("reverse hostname %r cannot be represented in tinyproxy ACL syntax" % reverse_name)
    try:
        answers = socket.getaddrinfo(reverse_name, None)
    except socket.gaierror:
        answers = []
    forward_addrs = set()
    for answer in answers:
        forward_addrs.add(answer[4][0])
    if client_ip in forward_addrs:
        raise SkipTest(
            "reverse hostname %r forward-confirms %s; bypass case unavailable" %
            (reverse_name, client_ip)
        )
    return reverse_name


def test_acl_reverse_dns_requires_forward_confirmation(ctx):
    reverse_name = reverse_dns_bypass_name()
    capture = CaptureServer()
    proxy = ctx.tinyproxy(
        "acl-reverse-dns",
        acl_lines=["Allow " + reverse_name],
        timeout=2,
    )
    try:
        proxy.start()
        try:
            response = exchange(
                proxy.port,
                absolute_get(capture, b"/acl-reverse-dns"),
                source_address=("127.0.0.2", 0),
                timeout=3.0,
            )
        except OSError as exc:
            raise SkipTest("cannot bind client source 127.0.0.2: %s" % exc)
        assert status_code(response) == 403, (
            "reverse-only hostname %s was trusted without forward confirmation; "
            "status=%r" % (reverse_name, status_code(response))
        )
        assert capture.wait_request(timeout=0.3) is None, (
            "request bypassed ACL and reached the capture server"
        )
    finally:
        proxy.stop()
        capture.close()


def test_acl_reverse_dns_positive_control(ctx):
    capture = CaptureServer()
    proxy = ctx.tinyproxy(
        "acl-localhost-control",
        acl_lines=["Allow localhost"],
        timeout=2,
    )
    try:
        proxy.start()
        response = exchange(proxy.port, absolute_get(capture, b"/acl-localhost"))
        assert status_code(response) == 200, (
            "localhost ACL control failed with status %r" % status_code(response)
        )
        assert capture.wait_request(timeout=1.0) is not None
    finally:
        proxy.stop()
        capture.close()


TESTS = [
    ("duplicate Connection header tokens", test_duplicate_connection_headers),
    ("inbound Proxy-Authorization is consumed", test_proxy_authorization_not_forwarded),
    ("overlarge folded headers are rejected", test_large_folded_header_rejected),
    ("overlarge response headers are bounded", test_large_response_headers_not_forwarded),
    ("excess headers are rejected promptly", test_excess_headers_rejected_promptly),
    ("chunked trailers are forwarded intact", test_chunked_trailers_forwarded),
    ("unsupported Transfer-Encoding is rejected", test_unsupported_transfer_encoding_rejected),
    ("connect timeout is bounded", test_connect_timeout_is_bounded),
    ("error template variables are substituted", test_error_template_variables_substituted),
    ("FilterType changes survive reload", test_filter_type_reload),
    ("IPv6 /64 upstream CIDR matches", test_upstream_ipv6_slash64),
    ("domain upstream selection checks IPv6 answers", test_upstream_domain_resolution_checks_ipv6),
    ("upstream last match: broad then narrow", test_upstream_last_match_broad_then_narrow),
    ("upstream last match: narrow then broad", test_upstream_last_match_narrow_then_broad),
    ("malformed ports are rejected", test_malformed_ports_rejected),
    ("SOCKS5 handshake control", test_socks5_handshake_control),
    ("fragmented SOCKS5 handshake", test_socks5_fragmented_handshake),
    ("transparent Host supports bracketed IPv6", test_transparent_host_bracketed_ipv6),
    ("reverse magic cookie valid value", test_reverse_magic_cookie_valid_value),
    ("reverse magic cookie rejects suffixes", test_reverse_magic_cookie_rejects_suffix),
    ("ACL reverse DNS requires forward confirmation", test_acl_reverse_dns_requires_forward_confirmation),
    ("ACL hostname positive control", test_acl_reverse_dns_positive_control),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True, help="path to the tinyproxy binary")
    parser.add_argument("--template-dir", required=True, help="directory containing debug.html/stats.html")
    parser.add_argument("--work-dir", required=True, help="artifact directory")
    parser.add_argument("--test", action="append", help="run only tests containing this substring")
    args = parser.parse_args()

    args.binary = os.path.abspath(args.binary)
    args.template_dir = os.path.abspath(args.template_dir)
    args.work_dir = os.path.abspath(args.work_dir)
    os.makedirs(args.work_dir, exist_ok=True)

    ctx = Context(args)
    failures = 0
    skipped = 0
    selected = []
    for name, func in TESTS:
        if args.test and not any(fragment in name for fragment in args.test):
            continue
        selected.append((name, func))

    if not selected:
        print("no matching regression tests", file=sys.stderr)
        return 2

    for name, func in selected:
        try:
            func(ctx)
        except SkipTest as exc:
            skipped += 1
            print("SKIP %-55s %s" % (name, exc))
        except Exception as exc:
            failures += 1
            print("FAIL %-55s %s" % (name, exc))
        else:
            print("PASS %-55s" % name)

    print("regression tests: %d passed, %d failed, %d skipped" %
          (len(selected) - failures - skipped, failures, skipped))
    return min(failures, 255)


if __name__ == "__main__":
    sys.exit(main())
