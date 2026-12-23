#!/usr/bin/env python3
"""Compare static-file serving performance of two ronfire binaries.

Runs the binaries one at a time on a temporary Unix socket or loopback TCP
port over a generated document root. Each workload runs alternating paired
baseline/candidate trials, validates every response, and reports request
throughput. Standard library only.
"""

import argparse
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

LARGE_SIZE = 4 * 1024 * 1024
RANGE_END = 255
LARGE_BODY = bytes(range(256)) * (LARGE_SIZE // 256)
RANGE_BODY = LARGE_BODY[: RANGE_END + 1]
SMALL_BODY = b"0123456789abcdef" * 64

HEAD_REQ = (
    b"HEAD /large.bin HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Connection: keep-alive\r\n\r\n"
)
RANGE_REQ = (
    b"GET /large.bin HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Range: bytes=0-%d\r\n"
    b"Connection: keep-alive\r\n\r\n" % RANGE_END
)
GET_REQ = (
    b"GET /small.txt HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    b"Connection: keep-alive\r\n\r\n"
)

WORKLOADS = ("large-head", "small-range", "small-pipelined-get")


def write_document_root(root):
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "large.bin"), "wb") as handle:
        handle.write(LARGE_BODY)
    with open(os.path.join(root, "small.txt"), "wb") as handle:
        handle.write(SMALL_BODY)


def pick_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class Server:
    def __init__(self, binary, label, workdir, root, transport, timeout):
        self.binary = binary
        self.label = label
        self.workdir = workdir
        self.root = root
        self.transport = transport
        self.timeout = timeout
        self.log_path = os.path.join(workdir, label + ".log")
        self.sock_path = os.path.join(workdir, label + ".sock")
        self.process = None
        self.endpoint = None

    def _connect_probe(self):
        if self.transport == "unix":
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.5)
            try:
                probe.connect(self.sock_path)
            finally:
                probe.close()
            return
        probe = socket.create_connection(self.endpoint, timeout=0.5)
        probe.close()

    def _log_tail(self):
        try:
            with open(self.log_path, "rb") as handle:
                text = handle.read().decode("utf-8", "replace")
        except OSError:
            return ""
        return text[-2000:]

    def _spawn(self):
        if self.transport == "unix":
            try:
                os.unlink(self.sock_path)
            except FileNotFoundError:
                pass
            self.endpoint = self.sock_path
            command = [self.binary, self.sock_path, "--root", self.root]
        else:
            port = pick_free_port()
            self.endpoint = ("127.0.0.1", port)
            command = [self.binary, "--port", str(port), "--root", self.root]
        with open(self.log_path, "wb") as log:
            self.process = subprocess.Popen(
                command,
                cwd=self.workdir,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )

    def start(self):
        attempts = 3 if self.transport == "tcp" else 1
        last_error = ""
        for _ in range(attempts):
            self._spawn()
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    last_error = "exited with status %d" % self.process.returncode
                    break
                try:
                    self._connect_probe()
                    return self.endpoint
                except OSError:
                    time.sleep(0.02)
            else:
                last_error = "timed out waiting for %s" % (self.endpoint,)
            self.stop()
        raise RuntimeError(
            "%s server failed to start (%s)\n%s"
            % (self.label, last_error, self._log_tail())
        )

    def stop(self):
        process = self.process
        self.process = None
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
            else:
                process.wait()
        if self.transport == "unix":
            try:
                os.unlink(self.sock_path)
            except FileNotFoundError:
                pass


class Client:
    def __init__(self, transport, endpoint, timeout):
        if transport == "unix":
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect(endpoint)
        else:
            sock = socket.create_connection(endpoint, timeout=timeout)
            sock.settimeout(timeout)
        self.sock = sock
        self.buffer = bytearray()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, data):
        self.sock.sendall(data)

    def _fill(self, minimum):
        while len(self.buffer) < minimum:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("server closed connection")
            self.buffer.extend(chunk)

    def _read_head(self):
        while True:
            index = self.buffer.find(b"\r\n\r\n")
            if index >= 0:
                break
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("server closed connection in headers")
            self.buffer.extend(chunk)
        head = bytes(self.buffer[:index])
        del self.buffer[: index + 4]
        lines = head.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) < 2 or not parts[1].isdigit():
            raise ValueError("malformed status line: %r" % (lines[0],))
        status = int(parts[1])
        headers = {}
        for line in lines[1:]:
            if b":" not in line:
                raise ValueError("malformed header line: %r" % (line,))
            name, value = line.split(b":", 1)
            headers[name.strip().lower()] = value.strip()
        return status, headers

    def _read_exact(self, length):
        self._fill(length)
        data = bytes(self.buffer[:length])
        del self.buffer[:length]
        return data

    def read_response(self, head_only=False):
        status, headers = self._read_head()
        if b"content-length" not in headers:
            raise ValueError("response has no Content-Length")
        try:
            length = int(headers[b"content-length"])
        except ValueError:
            raise ValueError("invalid Content-Length: %r" % headers[b"content-length"])
        if length < 0:
            raise ValueError("negative Content-Length")
        body = b"" if head_only else self._read_exact(length)
        return status, headers, body


def validate_head(status, headers):
    if status != 200:
        raise ValueError("HEAD status %d, expected 200" % status)
    if int(headers[b"content-length"]) != LARGE_SIZE:
        raise ValueError(
            "HEAD Content-Length %s, expected %d"
            % (headers[b"content-length"], LARGE_SIZE)
        )


def validate_range(status, headers, body):
    if status != 206:
        raise ValueError("range status %d, expected 206" % status)
    expected_range = b"bytes 0-%d/%d" % (RANGE_END, LARGE_SIZE)
    if headers.get(b"content-range") != expected_range:
        raise ValueError(
            "range Content-Range %r, expected %r"
            % (headers.get(b"content-range"), expected_range)
        )
    if len(body) != len(RANGE_BODY) or body != RANGE_BODY:
        raise ValueError("range body mismatch")


def validate_small(status, headers, body):
    if status != 200:
        raise ValueError("GET status %d, expected 200" % status)
    if int(headers[b"content-length"]) != len(SMALL_BODY):
        raise ValueError(
            "GET Content-Length %s, expected %d"
            % (headers[b"content-length"], len(SMALL_BODY))
        )
    if body != SMALL_BODY:
        raise ValueError("small GET body mismatch")


def request_once(client, workload):
    if workload == "large-head":
        client.send(HEAD_REQ)
        status, headers, _ = client.read_response(head_only=True)
        validate_head(status, headers)
    elif workload == "small-range":
        client.send(RANGE_REQ)
        status, headers, body = client.read_response()
        validate_range(status, headers, body)
    else:
        client.send(GET_REQ)
        status, headers, body = client.read_response()
        validate_small(status, headers, body)


def run_timed(client, workload, duration, pipeline):
    count = 0
    start = time.perf_counter()
    deadline = start + duration
    if workload == "large-head":
        while time.perf_counter() < deadline:
            client.send(HEAD_REQ)
            status, headers, _ = client.read_response(head_only=True)
            validate_head(status, headers)
            count += 1
    elif workload == "small-range":
        while time.perf_counter() < deadline:
            client.send(RANGE_REQ)
            status, headers, body = client.read_response()
            validate_range(status, headers, body)
            count += 1
    else:
        batch = GET_REQ * pipeline
        while time.perf_counter() < deadline:
            client.send(batch)
            for _ in range(pipeline):
                status, headers, body = client.read_response()
                validate_small(status, headers, body)
            count += pipeline
    elapsed = time.perf_counter() - start
    if count == 0:
        raise RuntimeError("no requests completed for %s" % workload)
    return count, elapsed


def run_trial(binary, workload, args, workdir, root, label, transport, round_no):
    server = Server(binary, label, workdir, root, transport, args.timeout)
    try:
        endpoint = server.start()
        client = Client(transport, endpoint, args.timeout)
        try:
            request_once(client, workload)
            count, elapsed = run_timed(
                client, workload, args.duration, args.pipeline
            )
        finally:
            client.close()
    except Exception as error:
        raise RuntimeError(
            "%s round %d %s failed: %s"
            % (label, round_no, workload, error)
        ) from error
    finally:
        server.stop()
    return {
        "requests": count,
        "elapsed": elapsed,
        "rps": count / elapsed,
    }


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=(
            "Compare two ronfire binaries on static large-file HEAD, small "
            "range, and small pipelined GET workloads."
        )
    )
    parser.add_argument("baseline", help="path to the baseline ronfire binary")
    parser.add_argument("candidate", help="path to the candidate ronfire binary")
    parser.add_argument(
        "--rounds",
        type=int,
        default=5,
        help="alternating paired trials per workload (default: 5)",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.4,
        help="seconds per timed trial (default: 0.4)",
    )
    parser.add_argument(
        "--pipeline",
        type=int,
        default=16,
        help="pipelined GET requests per batch (default: 16)",
    )
    parser.add_argument(
        "--transport",
        choices=("unix", "tcp"),
        default="unix",
        help="temporary Unix socket or loopback TCP listener (default: unix)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="server startup and socket operation timeout in seconds (default: 5)",
    )
    parser.add_argument(
        "--json", action="store_true", help="print machine-readable JSON only"
    )
    args = parser.parse_args(argv)
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.duration <= 0:
        parser.error("--duration must be positive")
    if args.pipeline < 1:
        parser.error("--pipeline must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    args.baseline = os.path.abspath(args.baseline)
    args.candidate = os.path.abspath(args.candidate)
    for name in ("baseline", "candidate"):
        path = getattr(args, name)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            parser.error("%s binary is not executable: %s" % (name, path))
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    tempdir = tempfile.mkdtemp(prefix="rfbench-", dir="/tmp")
    try:
        root = os.path.join(tempdir, "root")
        write_document_root(root)
        results = {}
        for workload in WORKLOADS:
            rounds = []
            if not args.json:
                print("== %s ==" % workload, flush=True)
            for round_no in range(1, args.rounds + 1):
                order = [("baseline", args.baseline), ("candidate", args.candidate)]
                if round_no % 2 == 0:
                    order.reverse()
                trials = {}
                for label, binary in order:
                    trials[label] = run_trial(
                        binary,
                        workload,
                        args,
                        tempdir,
                        root,
                        label,
                        args.transport,
                        round_no,
                    )
                baseline_rps = trials["baseline"]["rps"]
                candidate_rps = trials["candidate"]["rps"]
                ratio = candidate_rps / baseline_rps
                rounds.append(
                    {
                        "round": round_no,
                        "order": [label for label, _ in order],
                        "baseline_rps": baseline_rps,
                        "candidate_rps": candidate_rps,
                        "ratio": ratio,
                    }
                )
                if not args.json:
                    print(
                        "  round %d (%s): baseline %.1f req/s, candidate %.1f req/s, "
                        "ratio %.3f"
                        % (
                            round_no,
                            "/".join(label for label, _ in order),
                            baseline_rps,
                            candidate_rps,
                            ratio,
                        ),
                        flush=True,
                    )
            results[workload] = {
                "baseline_rps": statistics.median(
                    item["baseline_rps"] for item in rounds
                ),
                "candidate_rps": statistics.median(
                    item["candidate_rps"] for item in rounds
                ),
                "paired_ratio": statistics.median(item["ratio"] for item in rounds),
                "trials": rounds,
            }
        if args.json:
            print(
                json.dumps(
                    {
                        "transport": args.transport,
                        "rounds": args.rounds,
                        "duration": args.duration,
                        "pipeline": args.pipeline,
                        "workloads": results,
                    },
                    indent=2,
                )
            )
            return 0
        print(
            "\n== summary (median of %d alternating paired trials, %.2fs/trial) =="
            % (args.rounds, args.duration)
        )
        print(
            "%-21s %14s %15s %10s %9s"
            % ("workload", "baseline req/s", "candidate req/s", "cand/base", "change")
        )
        for workload in WORKLOADS:
            item = results[workload]
            ratio = item["paired_ratio"]
            print(
                "%-21s %14.1f %15.1f %10.3f %+8.1f%%"
                % (
                    workload,
                    item["baseline_rps"],
                    item["candidate_rps"],
                    ratio,
                    (ratio - 1.0) * 100.0,
                )
            )
        return 0
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        sys.exit(1)
