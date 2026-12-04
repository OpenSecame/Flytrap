"""RFC 5424 syslog sender (UDP or TCP with octet counting). Message body is the event JSON."""
from __future__ import annotations

import logging
import queue
import socket
import threading
import time

log = logging.getLogger("flytrap.syslog")


class SyslogSender:
    """UDP is sent inline (it never blocks). TCP goes through a worker thread and a bounded queue:
    connecting to a dead collector blocks for seconds, and doing that on the event loop for every
    event would let an attacker freeze every decoy just by generating events."""
    QUEUE_MAX = 5000
    RETRY_AFTER = 30          # seconds to wait after a failed TCP connect before trying again

    def __init__(self, cfg):
        self.host = cfg.syslog.host
        self.port = int(cfg.syslog.port)
        self.proto = cfg.syslog.protocol.lower()
        self.facility = int(cfg.syslog.facility)
        self.hostname = cfg.hostname
        self._sock = None
        self._lock = threading.Lock()
        self._last_err = 0.0
        self._down_until = 0.0
        self.dropped = 0
        self._q = None
        if self.host and self.proto == "tcp":
            self._q = queue.Queue(self.QUEUE_MAX)
            threading.Thread(target=self._worker, name="syslog-tcp", daemon=True).start()

    def _connect(self):
        if self.proto == "tcp":
            s = socket.create_connection((self.host, self.port), timeout=3)
            s.settimeout(5)
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((self.host, self.port))
        return s

    def _frame(self, msg: str, severity: int) -> bytes:
        pri = self.facility * 8 + severity
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = f"<{pri}>1 {ts} {self.hostname} flytrap - event - {msg}".encode("utf-8", "replace")
        if self.proto == "udp" and len(line) > 1400:
            line = line[:1400]
        return line

    def send(self, msg: str, severity: int = 4):
        if not self.host:
            return
        line = self._frame(msg, severity)
        if self._q is not None:
            try:
                self._q.put_nowait(line)
            except queue.Full:
                self.dropped += 1   # collector down for a long time: drop rather than grow memory
            return
        with self._lock:
            if not self._send_once(line) and self.proto == "udp":
                self._send_once(line)

    def _send_once(self, line: bytes) -> bool:
        if time.time() < self._down_until:
            self.dropped += 1
            return False
        fresh = self._sock is None
        try:
            if fresh:
                self._sock = self._connect()
            if self.proto == "tcp":
                self._sock.sendall(f"{len(line)} ".encode() + line)
            else:
                self._sock.send(line)
            return True
        except OSError as exc:
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
            self._sock = None
            if self.proto == "tcp" and fresh:
                self._down_until = time.time() + self.RETRY_AFTER   # the collector itself is down
            if time.time() - self._last_err > 300:
                log.warning("syslog send to %s:%s failed: %s", self.host, self.port, exc)
                self._last_err = time.time()
            return False

    def _worker(self):
        while True:
            line = self._q.get()
            if not self._send_once(line) and self._sock is None and time.time() >= self._down_until:
                self._send_once(line)   # an old connection had gone stale: one retry on a new one
