"""Entry point: python3 -m flytrap [--config PATH] [--test-email] [--check]"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import ssl
import sys
import time

from . import __version__, certs, config
from .alerting import Aggregator
from .mailers import Mailer
from .events import Event, Hub
from .personas import PERSONAS, serial_for, services_for
from .services import http as http_svc
from .services import rdp as rdp_svc
from .services import simple, smb as smb_svc
from .services import sip as sip_svc
from .services.base import Ctx, serve_tcp
from .sniffer import Sniffer, watch_outbound_drops
from .syslogout import SyslogSender

log = logging.getLogger("flytrap")

TCP_HANDLERS = {
    "ftp": simple.ftp, "telnet": simple.telnet, "jetdirect": simple.jetdirect, "banner": simple.banner,
    "http": http_svc.http, "https": http_svc.http, "smb": smb_svc.smb, "rdp": rdp_svc.rdp,
    "smtp": simple.smtp, "sip": sip_svc.sip_tcp, "sips": sip_svc.sip_tcp,
}
TLS_TYPES = {"https", "rdp", "sips"}
UDP_TYPES = {"sip": sip_svc.SipUdp, "udplog": sip_svc.UdpLog}   # with "proto": "udp" for sip


def tls_context(cfg, iface, persona, fill) -> ssl.SSLContext | None:
    tls_dir = os.path.join(cfg.state_dir, "tls")
    os.makedirs(tls_dir, exist_ok=True)
    crt = os.path.join(tls_dir, f"{iface.name}.crt")
    key = os.path.join(tls_dir, f"{iface.name}.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        subject = persona.get("tls_subject", "/CN={fqdn}")
        for k, v in fill.items():
            subject = subject.replace("{" + k + "}", v)
        # vCenter's machine cert is two-year; the rest are long-lived factory/first-boot certs
        days = 3650 if persona is not PERSONAS.get("vcenter") else 1095
        try:
            certs.make_self_signed(subject, key, crt, days, seed=f"{fill.get('fqdn', '')}/{iface.name}")
        except Exception as exc:
            log.error("cannot create TLS cert for %s: %s", iface.name, exc)
            return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL")   # TLS 1.2 AEAD only; 1.3 suites are fixed
    ctx.load_cert_chain(crt, key)
    return ctx


async def run(cfg):
    syslog = SyslogSender(cfg) if cfg.syslog.host else None
    mailer = Mailer(cfg)
    decoy_ports: set = set()
    hub_ref = {}

    def on_scan(inc, ev):
        hub_ref["hub"]._record(Event(kind="portscan", src_ip=inc.src, dst_ip=ev.dst_ip, persona=ev.persona,
                                     iface=ev.iface, detail={"ports_in_window": len(inc.syn_times)}))

    iface_ports: dict[str, set] = {}

    def is_decoy(dst, proto, port):
        iface = hub_ref["hub"].iface_for(dst)
        return iface is not None and (proto, port) in iface_ports.get(iface.name, ())

    agg = Aggregator(cfg, mailer, is_decoy, on_scan=on_scan)
    hub = Hub(cfg, agg, syslog)
    hub_ref["hub"] = hub
    agg.on_summary = hub.record_summary

    servers = []
    for iface in cfg.interfaces:
        if iface.persona not in PERSONAS:
            log.error("interface %s: unknown persona %r (choose from %s)", iface.name, iface.persona,
                      ", ".join(PERSONAS))
            continue
        persona = PERSONAS[iface.persona]
        host = iface.hostname or cfg.hostname
        fill = {"hostname": host.split(".")[0], "fqdn": host if "." in host else f"{host.lower()}.{iface.dns_domain or cfg.dns_domain}",
                "serial": serial_for(host, iface.persona), "ip": iface.ip or ""}
        tls = None
        for svc in services_for(iface.persona, iface.disable):
            ctx = Ctx(hub=hub, cfg=cfg, iface=iface, persona_name=iface.persona, persona=persona, svc=svc, fill=fill)
            try:
                if svc["type"] in TLS_TYPES and tls is None:
                    tls = tls_context(cfg, iface, persona, fill)
                ctx.tls = tls
                if svc["type"] == "snmp":
                    from .services.snmp import serve_snmp
                    servers.append(await serve_snmp(ctx, cfg.snmp_communities))
                    decoy_ports.add(("udp", svc["port"]))
                    iface_ports.setdefault(iface.name, set()).add(("udp", svc["port"]))
                elif svc["type"] == "udplog" or (svc["type"] == "sip" and svc.get("proto") == "udp"):
                    servers.append(await sip_svc.serve_udp(ctx, UDP_TYPES[svc["type"]]))
                    decoy_ports.add(("udp", svc["port"]))
                    iface_ports.setdefault(iface.name, set()).add(("udp", svc["port"]))
                elif svc["type"] == "ssh":
                    from .services.ssh import serve_ssh
                    servers.append(await serve_ssh(ctx, cfg.state_dir))
                    decoy_ports.add(("tcp", svc["port"]))
                    iface_ports.setdefault(iface.name, set()).add(("tcp", svc["port"]))
                else:
                    ssl_ctx = tls if svc["type"] in ("https", "sips") else None
                    servers.append(await serve_tcp(ctx, TCP_HANDLERS[svc["type"]], ssl_ctx))
                    decoy_ports.add(("tcp", svc["port"]))
                    iface_ports.setdefault(iface.name, set()).add(("tcp", svc["port"]))
            except OSError as exc:
                log.error("cannot start %s/%s on %s: %s", svc["type"], svc["port"], iface.device or "*", exc)
            except ImportError as exc:
                log.error("%s decoy unavailable: %s", svc["type"], exc)

    loop = asyncio.get_running_loop()
    sniffer = Sniffer(hub, cfg)
    tasks = [asyncio.create_task(sniffer.refresh_addresses())]
    await asyncio.sleep(0.2)
    sniffer.start(loop)
    tasks.append(asyncio.create_task(watch_outbound_drops(hub, cfg)))

    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    log.warning("flytrap %s up: %d interface(s), decoy ports %s", __version__, len(cfg.interfaces),
                ", ".join(f"{p}/{proto}" for proto, p in sorted(decoy_ports, key=lambda x: x[1])))

    last_retry = 0.0
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), 5)
        except asyncio.TimeoutError:
            pass
        try:
            await agg.tick()
            if time.time() - last_retry > 60:
                last_retry = time.time()
                await mailer.retry_spool()
        except Exception:
            log.exception("tick failed")
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    # flush anything pending so a restart does not lose an open incident: a clock far in the future
    # makes every incident due without touching its real first/last-seen times
    await agg.tick(now=time.time() + 10 ** 6)


async def test_email(cfg):
    from .alerting import _pill, _shell
    mailer = Mailer(cfg)
    via = mailer.provider.label
    headline = "Flytrap alerting works."
    verdict = (f"This test came from {cfg.hostname} through {via}. Real alerts look like this: one email "
               f"per attacker, sent once they go quiet.")
    html_body = _shell(cfg, time.time(), _pill("test message", "info"), headline, verdict, "",
                       "If this reached you, the mail key, sender and recipients are set up correctly.")
    ok = await mailer.send(f"{cfg.alerts.subject_prefix} test message from {cfg.hostname}",
                           f"FLYTRAP  {headline}\n\n{verdict}\n", html_body, spool=False)
    print("sent" if ok else f"FAILED: {mailer.last_error}\n(Nothing was queued; fix the cause and run this again.)")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="flytrap")
    ap.add_argument("--config", default=config.DEFAULT_CONFIG)
    ap.add_argument("--runtime", default=config.DEFAULT_RUNTIME)
    ap.add_argument("--test-email", action="store_true", help="send one test email and exit")
    ap.add_argument("--check", action="store_true", help="validate config and list decoys")
    ap.add_argument("--heartbeat", action="store_true",
                    help="send the weekly check-in if due (with --test-email: send one now)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    cfg = config.load(args.config, args.runtime)
    if args.check:
        for i in cfg.interfaces:
            svcs = services_for(i.persona, i.disable) if i.persona in PERSONAS else []
            print(f"{i.name:<10} dev={i.device or '?':<12} {i.address:<18} {i.persona:<15} "
                  + ", ".join(f"{s['type']}/{s['port']}" for s in svcs))
        from .mailers import api_host
        print(f"organisation: {cfg.organisation or '-'}; domain {cfg.domain} / {cfg.dns_domain}")
        print(f"alerts via {cfg.alerts.provider} ({api_host(cfg.alerts) or '?'}) -> "
              f"{', '.join(cfg.alerts.recipients) or 'NOT SET'} from {cfg.alerts.sender or 'NOT SET'}; "
              f"key {'present' if cfg.mail_key else 'MISSING'}; syslog {cfg.syslog.host or 'off'}; "
              f"weekly check-in {cfg.alerts.heartbeat or 'off'}{'' if (cfg.alerts.heartbeat or 'off') == 'off' else ' UTC'}")
        return 0
    if args.heartbeat:
        from . import heartbeat
        return asyncio.run(heartbeat.run(cfg, force=args.test_email))
    if args.test_email:
        return asyncio.run(test_email(cfg))
    asyncio.run(run(cfg))
    return 0


if __name__ == "__main__":
    sys.exit(main())
