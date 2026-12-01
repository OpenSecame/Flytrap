"""Alert email through transactional-mail HTTPS APIs.

Deliberately API keys only: no SMTP AUTH, no Microsoft 365 / Graph, no Google Workspace. A decoy
exists to be attacked, and a mailbox password or a tenant-wide Mail.Send grant stored on it is a
credential leak waiting to happen. A provider API key can be scoped to "send only", rate limited
and revoked on its own.

Every provider is one stdlib HTTPS call. The outbox stores the message (subject/text/html), not a
provider payload, so fixing the provider, sender or recipients also fixes messages already queued.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("flytrap.mail")

USER_AGENT = "flytrap/1.0"


def _addr(name: str, email: str) -> str:
    name = (name or "").replace('"', "'")
    return f'"{name}" <{email}>' if name else email


def _basic(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


def _split_key(key: str, provider: str) -> tuple[str, str]:
    if ":" not in key:
        raise ValueError(f"{provider} needs the key as ID:SECRET in mail.key")
    a, b = key.split(":", 1)
    return a.strip(), b.strip()


class Provider:
    name = ""
    label = ""

    def default_url(self, a) -> str:
        raise NotImplementedError

    def request(self, a, key: str, url: str, msg: dict) -> tuple[dict, bytes]:
        """-> (headers, body)"""
        raise NotImplementedError


class SendGrid(Provider):
    name, label = "sendgrid", "SendGrid"

    def default_url(self, a):
        return "https://api.sendgrid.com/v3/mail/send"

    def request(self, a, key, url, msg):
        body = {
            "personalizations": [{"to": [{"email": t} for t in a.recipients]}],
            "from": {"email": a.sender, "name": a.sender_name},
            "subject": msg["subject"],
            "content": [{"type": "text/plain", "value": msg["text"]}, {"type": "text/html", "value": msg["html"]}],
            "categories": ["flytrap"],
            "tracking_settings": {"click_tracking": {"enable": False, "enable_text": False},
                                  "open_tracking": {"enable": False},
                                  "subscription_tracking": {"enable": False}},
        }
        return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, json.dumps(body).encode()


class Brevo(Provider):
    name, label = "brevo", "Brevo"

    def default_url(self, a):
        return "https://api.brevo.com/v3/smtp/email"

    def request(self, a, key, url, msg):
        body = {"sender": {"email": a.sender, "name": a.sender_name},
                "to": [{"email": t} for t in a.recipients],
                "subject": msg["subject"], "textContent": msg["text"], "htmlContent": msg["html"],
                "tags": ["flytrap"]}
        return ({"api-key": key, "Content-Type": "application/json", "Accept": "application/json"},
                json.dumps(body).encode())


class Mailgun(Provider):
    name, label = "mailgun", "Mailgun"

    def default_url(self, a):
        domain = a.mailgun_domain or a.sender.rpartition("@")[2]
        host = "api.eu.mailgun.net" if (a.region or "").lower() == "eu" else "api.mailgun.net"
        return f"https://{host}/v3/{domain}/messages"

    def request(self, a, key, url, msg):
        fields = [("from", _addr(a.sender_name, a.sender))] + [("to", t) for t in a.recipients] + [
            ("subject", msg["subject"]), ("text", msg["text"]), ("html", msg["html"]),
            ("o:tracking", "no"), ("o:tag", "flytrap")]
        return ({"Authorization": _basic("api", key), "Content-Type": "application/x-www-form-urlencoded"},
                urllib.parse.urlencode(fields).encode())


class Postmark(Provider):
    name, label = "postmark", "Postmark"

    def default_url(self, a):
        return "https://api.postmarkapp.com/email"

    def request(self, a, key, url, msg):
        body = {"From": _addr(a.sender_name, a.sender), "To": ",".join(a.recipients),
                "Subject": msg["subject"], "TextBody": msg["text"], "HtmlBody": msg["html"],
                "MessageStream": "outbound", "TrackOpens": False, "TrackLinks": "None", "Tag": "flytrap"}
        return ({"X-Postmark-Server-Token": key, "Content-Type": "application/json", "Accept": "application/json"},
                json.dumps(body).encode())


class Resend(Provider):
    name, label = "resend", "Resend"

    def default_url(self, a):
        return "https://api.resend.com/emails"

    def request(self, a, key, url, msg):
        body = {"from": _addr(a.sender_name, a.sender), "to": list(a.recipients), "subject": msg["subject"],
                "text": msg["text"], "html": msg["html"], "tags": [{"name": "app", "value": "flytrap"}]}
        return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, json.dumps(body).encode()


class Mailjet(Provider):
    name, label = "mailjet", "Mailjet"

    def default_url(self, a):
        return "https://api.mailjet.com/v3.1/send"

    def request(self, a, key, url, msg):
        pub, priv = _split_key(key, self.label)
        body = {"Messages": [{"From": {"Email": a.sender, "Name": a.sender_name},
                              "To": [{"Email": t} for t in a.recipients],
                              "Subject": msg["subject"], "TextPart": msg["text"], "HTMLPart": msg["html"],
                              "TrackOpens": "disabled", "TrackClicks": "disabled", "CustomCampaign": "flytrap"}]}
        return {"Authorization": _basic(pub, priv), "Content-Type": "application/json"}, json.dumps(body).encode()


class SES(Provider):
    """Amazon SES v2 SendEmail, signed with AWS Signature Version 4 (no SDK needed)."""
    name, label = "ses", "Amazon SES"

    def default_url(self, a):
        return f"https://email.{a.region or 'eu-west-2'}.amazonaws.com/v2/email/outbound-emails"

    def request(self, a, key, url, msg, now: dt.datetime | None = None):
        akid, secret = _split_key(key, self.label)
        region = a.region or "eu-west-2"
        body = json.dumps({
            "FromEmailAddress": _addr(a.sender_name, a.sender),
            "Destination": {"ToAddresses": list(a.recipients)},
            "Content": {"Simple": {"Subject": {"Data": msg["subject"], "Charset": "UTF-8"},
                                   "Body": {"Text": {"Data": msg["text"], "Charset": "UTF-8"},
                                            "Html": {"Data": msg["html"], "Charset": "UTF-8"}}}},
            "EmailTags": [{"Name": "app", "Value": "flytrap"}],
        }).encode()
        return sigv4_headers(url, body, akid, secret, region, "ses", now), body


def sigv4_headers(url: str, body: bytes, akid: str, secret: str, region: str, service: str,
                  now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    u = urllib.parse.urlparse(url)
    payload_hash = hashlib.sha256(body).hexdigest()
    canonical_headers = f"content-type:application/json\nhost:{u.netloc}\nx-amz-date:{amzdate}\n"
    signed = "content-type;host;x-amz-date"
    canonical = "\n".join(["POST", u.path or "/", u.query, canonical_headers, signed, payload_hash])
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canonical.encode()).hexdigest()])

    def h(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()
    k = h(h(h(h(("AWS4" + secret).encode(), datestamp), region), service), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "X-Amz-Date": amzdate,
            "Authorization": f"AWS4-HMAC-SHA256 Credential={akid}/{scope}, SignedHeaders={signed}, Signature={sig}"}


PROVIDERS: dict[str, Provider] = {p.name: p for p in
                                  (SendGrid(), Brevo(), Mailgun(), Postmark(), Resend(), Mailjet(), SES())}


def api_url(a) -> str:
    p = PROVIDERS.get(a.provider)
    return a.api_url or (p.default_url(a) if p else "")


def api_host(a) -> str:
    return urllib.parse.urlparse(api_url(a)).hostname or ""


ALLOW_FILE = "/run/flytrap/allow/mailapi4"


def allowed_addresses(path: str = ALLOW_FILE) -> list[str]:
    """Addresses flytrap-dnsallow has opened in the firewall for the mail API (empty off-appliance)."""
    try:
        with open(path, encoding="ascii") as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []


def _post_pinned(url: str, addresses: list[str], headers: dict, body: bytes) -> tuple[bool, str]:
    """POST over TLS to one of the firewall-allowed addresses, verifying the certificate against
    the URL's hostname as usual. Avoids a fresh DNS answer pointing somewhere the firewall blocks."""
    import http.client
    import socket
    import ssl
    u = urllib.parse.urlparse(url)
    host, port = u.hostname, u.port or 443
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    ctx = ssl.create_default_context()
    last = "no address"
    for ip in addresses[:6]:
        try:
            raw = socket.create_connection((ip, port), timeout=10)
        except OSError as exc:
            last = f"{ip}: {exc}"
            continue
        try:
            tls = ctx.wrap_socket(raw, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=20, context=ctx)
            conn.sock = tls
            conn.request("POST", path, body=body, headers={**headers, "Host": host})
            resp = conn.getresponse()
            data = resp.read(500)
            conn.close()
            if 200 <= resp.status < 300:
                return True, f"HTTP {resp.status}"
            return False, f"HTTP {resp.status}: {data.decode('utf-8', 'replace')}"
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last = f"{ip}: {exc}"
            try:
                raw.close()
            except OSError:
                pass
    return False, last


class Mailer:
    """Sends through the configured provider; failures are spooled and retried."""

    def __init__(self, cfg):
        self.a = cfg.alerts
        self.key = cfg.mail_key
        self.spool = os.path.join(cfg.state_dir, "outbox")
        os.makedirs(self.spool, exist_ok=True)
        self.provider = PROVIDERS.get(self.a.provider)
        if self.provider is None:
            raise ValueError(f"alerts.provider {self.a.provider!r} unknown; choose from {', '.join(PROVIDERS)}")
        self.url = api_url(self.a)
        if not self.url.startswith(("https://", "http://")):
            raise ValueError("alerts.api_url must be an http(s) URL")
        if not self.key:
            log.error("No %s API key in mail.key: alerts will be spooled, not sent", self.provider.label)
        if not self.a.recipients:
            log.error("No alert recipient configured (alerts.recipients)")
        if not self.a.sender:
            log.error("No sender configured (alerts.sender)")

    def _post(self, msg: dict) -> tuple[bool, str]:
        if not self.key or not self.a.recipients or not self.a.sender:
            return False, "not configured"
        try:
            headers, body = self.provider.request(self.a, self.key, self.url, msg)
        except ValueError as exc:
            return False, str(exc)
        headers["User-Agent"] = USER_AGENT
        pinned = allowed_addresses()
        if pinned and self.url.startswith("https://"):
            return _post_pinned(self.url, pinned, headers, body)
        req = urllib.request.Request(self.url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310: scheme checked in __init__
                return 200 <= resp.status < 300, f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            return False, f"HTTP {exc.code}: {exc.read(500).decode('utf-8', 'replace')}"
        except Exception as exc:
            return False, str(exc)

    async def send(self, subject, text, html_body, spool: bool = True):
        msg = {"subject": subject, "text": text, "html": html_body}
        ok, info = await asyncio.to_thread(self._post, msg)
        self.last_error = "" if ok else info
        if ok:
            log.warning("alert emailed via %s: %s", self.provider.label, subject)
            return True
        if not spool:   # interactive test: report it, don't queue a stale copy for later
            log.error("%s send failed (%s)", self.provider.label, info)
            return False
        log.error("%s send failed (%s); spooling", self.provider.label, info)
        with open(os.path.join(self.spool, f"{time.time():.6f}.json"), "w", encoding="utf-8") as fh:
            json.dump(msg, fh)
        return False

    async def retry_spool(self):
        try:
            files = sorted(os.listdir(self.spool))
        except OSError:
            return
        for name in files[:10]:
            path = os.path.join(self.spool, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    msg = json.load(fh)
                if not {"subject", "text", "html"} <= set(msg):
                    raise ValueError("old spool format")
            except (OSError, ValueError):
                os.remove(path)
                continue
            ok, info = await asyncio.to_thread(self._post, msg)
            if not ok:
                log.warning("spool retry failed: %s", info)
                return
            os.remove(path)
            log.warning("spooled alert delivered: %s", msg.get("subject"))
