"""RFC 5424 syslog sender (UDP or TCP with octet counting). Message body is the event JSON."""
from __future__ import annotations

import logging
import socket
import threading
import time

log = logging.getLogger("flytrap.syslog")


class SyslogSender:
    def __init__(self, cfg):
        self.host = cfg.syslog.host
        self.port = int(cfg.syslog.port)
        self.proto = cfg.syslog.protocol.lower()
        self.facility = int(cfg.syslog.facility)
        self.hostname = cfg.hostname
        self._sock = None
        self._lock = threading.Lock()
        self._last_err = 0.0

    def _connect(self):
        if self.proto == "tcp":
            s = socket.create_connection((self.host, self.port), timeout=3)
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((self.host, self.port))
        return s

    def send(self, msg: str, severity: int = 4):
        if not self.host:
            return
        pri = self.facility * 8 + severity
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = f"<{pri}>1 {ts} {self.hostname} flytrap - event - {msg}".encode("utf-8", "replace")
        if self.proto == "udp" and len(line) > 1400:
            line = line[:1400]
        with self._lock:
            for _ in range(2):
                try:
                    if self._sock is None:
                        self._sock = self._connect()
                    if self.proto == "tcp":
                        self._sock.sendall(f"{len(line)} ".encode() + line)
                    else:
                        self._sock.send(line)
                    return
                except OSError as exc:
                    if self._sock is not None:
                        try:
                            self._sock.close()
                        except OSError:
                            pass
                    self._sock = None
                    if time.time() - self._last_err > 300:
                        log.warning("syslog send to %s:%s failed: %s", self.host, self.port, exc)
                        self._last_err = time.time()
                    if self.proto == "tcp":
                        return   # do not block the event loop retrying a dead TCP collector
