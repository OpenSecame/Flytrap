"""SSH decoy using paramiko in server mode. Records usernames, passwords and offered public
keys, never authenticates. Each connection runs in a worker thread (paramiko is blocking)."""
from __future__ import annotations

import asyncio
import logging
import os
import socket
import threading
import time

from ..events import Event
from .base import MAX_PER_SOURCE, make_listen_socket

log = logging.getLogger("flytrap.ssh")
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

_sem = threading.BoundedSemaphore(40)
_active: dict[str, int] = {}
_lock = threading.Lock()


def load_host_keys(state_dir: str):
    import paramiko
    keys = []
    for name, cls in (("ssh_host_ed25519_key", paramiko.Ed25519Key), ("ssh_host_rsa_key", paramiko.RSAKey)):
        path = os.path.join(state_dir, "keys", name)
        if os.path.exists(path):
            try:
                keys.append(cls.from_private_key_file(path))
            except Exception as exc:
                log.warning("cannot load %s: %s", path, exc)
    if not keys:
        log.warning("no persistent SSH host key found; generating an ephemeral RSA key")
        keys.append(paramiko.RSAKey.generate(3072))
    return keys


def _make_server(emit):
    import paramiko

    class Decoy(paramiko.ServerInterface):
        attempts = 0

        def check_auth_none(self, username):
            return paramiko.AUTH_FAILED

        def check_auth_password(self, username, password):
            self.attempts += 1
            emit("login", username, password, "password")
            time.sleep(1.0)
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            emit("login", username, None, f"publickey {key.get_name()} {key.get_fingerprint().hex()}")
            return paramiko.AUTH_FAILED

        def check_auth_interactive(self, username, submethods):
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "publickey,password"

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    return Decoy()


def _session(sock: socket.socket, ctx, host_keys, peer, local):
    import paramiko

    def emit(kind, username=None, password=None, extra=""):
        ev = Event(kind=kind, src_ip=peer[0], src_port=peer[1], dst_ip=local[0], dst_port=local[1],
                   service="ssh", persona=ctx.persona_name, iface=ctx.iface.label or ctx.iface.name,
                   username=username, password=password, detail={"extra": extra} if extra else {})
        ctx.loop.call_soon_threadsafe(ctx.hub.emit, ev, ctx.iface.device)

    t = None
    try:
        sock.setblocking(True)
        sock.settimeout(60)
        t = paramiko.Transport(sock)
        t.local_version = ctx.svc.get("version", "SSH-2.0-OpenSSH_9.2p1")
        for k in host_keys:
            t.add_server_key(k)
        t.auth_timeout = 60
        t.banner_timeout = 30
        t.start_server(server=_make_server(emit))
        deadline = time.time() + 90
        while t.is_active() and time.time() < deadline:
            chan = t.accept(timeout=2)
            if chan is not None:
                chan.close()
    except Exception:
        pass
    finally:
        try:
            if t is not None:
                t.close()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


async def serve_ssh(ctx, state_dir):
    host_keys = load_host_keys(state_dir)
    lsock = make_listen_socket(ctx.iface.device, ctx.svc["port"])
    loop = asyncio.get_running_loop()
    ctx.loop = loop
    log.info("listening %s/tcp on %s (%s ssh)", ctx.svc["port"], ctx.iface.device or "*", ctx.persona_name)

    def release(ip):
        _sem.release()
        with _lock:
            _active[ip] -= 1
            if _active[ip] <= 0:
                _active.pop(ip, None)

    async def accept_loop():
        # Only cancellation may end this loop: an accept error (EMFILE, ENOBUFS, ...) used to
        # kill the SSH decoy until restart. Back off instead, doubling to 5 s, and log once per burst.
        backoff = 0.0
        while True:
            try:
                conn, peer = await loop.sock_accept(lsock)
            except OSError as exc:
                if not backoff:
                    log.warning("ssh accept failed on %s: %s; backing off", ctx.iface.device or "*", exc)
                backoff = min(backoff * 2 or 0.5, 5.0)
                await asyncio.sleep(backoff)
                continue
            backoff = 0.0
            started = False
            try:
                local = conn.getsockname()
                ev = Event(kind="connect", src_ip=peer[0], src_port=peer[1], dst_ip=local[0], dst_port=local[1],
                           service="ssh", persona=ctx.persona_name, iface=ctx.iface.label or ctx.iface.name)
                ctx.hub.emit(ev, ctx.iface.device)
                with _lock:
                    busy = _active.get(peer[0], 0) >= MAX_PER_SOURCE
                if busy or not _sem.acquire(blocking=False):
                    continue
                with _lock:
                    _active[peer[0]] = _active.get(peer[0], 0) + 1

                def run(c=conn, p=peer, lo=local):
                    try:
                        _session(c, ctx, host_keys, p, lo)
                    finally:
                        release(p[0])

                try:
                    threading.Thread(target=run, daemon=True).start()
                    started = True
                except RuntimeError:   # cannot start a thread: give the slot back, drop the client
                    release(peer[0])
            except Exception as exc:   # one bad connection must not end the decoy either
                log.warning("ssh connection setup failed: %s: %s", exc.__class__.__name__, exc)
            finally:
                if not started:
                    try:
                        conn.close()
                    except OSError:
                        pass

    return asyncio.create_task(accept_loop())
