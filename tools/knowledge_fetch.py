"""Bounded public-feed transport for the issuer command."""
import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = build_opener(_NoRedirects())
_PATHS = {
    "services.nvd.nist.gov": re.compile(r"/rest/json/cves/2\.0"),
    "api.msrc.microsoft.com": re.compile(r"/cvrf/v3\.0/(?:updates/[0-9]{4}|cvrf/[0-9]{4}-[A-Z][a-z]{2})"),
    "security-tracker.debian.org": re.compile(r"/tracker/data/json"),
}


def fetch_json(url, *, headers=None, limit=24 * 1024 * 1024):
    target = urlsplit(url)
    provider = target.netloc
    route = _PATHS.get(provider)
    if (target.scheme != "https" or route is None or not route.fullmatch(target.path) or target.fragment or
            (target.query and provider != "services.nvd.nist.gov")):
        raise ValueError("Bu rasmiy ma’lumot manzili qo‘llanmaydi.")
    allowed = {"accept", "apikey"} if provider == "services.nvd.nist.gov" else {"accept"}
    if headers and any(name.casefold() not in allowed for name in headers):
        raise ValueError("Rasmiy manba uchun HTTP sarlavhasi qo‘llanmaydi.")
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "ARKON-CVE-Publisher/1", **(headers or {})})
    for attempt in range(3):
        try:
            with _OPENER.open(request, timeout=45) as response:
                length = response.headers.get("Content-Length")
                if length and (not length.isascii() or not length.isdecimal() or int(length) > limit):
                    raise ValueError(f"{provider} javobi hajm chegarasiga mos emas.")
                body = response.read(limit + 1)
            if len(body) > limit:
                raise ValueError(f"{provider} javobi hajm chegarasiga mos emas.")
            try:
                return json.loads(body)
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"{provider} yaroqli JSON qaytarmadi.") from exc
        except HTTPError as exc:
            retry_after = exc.headers.get("Retry-After", "") if exc.headers else ""
            exc.close()
            if attempt == 2 or exc.code not in (429, 500, 502, 503, 504):
                raise ValueError(f"{provider} so‘rovi HTTP {exc.code} bilan tugadi.") from exc
            if retry_after.isdecimal() and len(retry_after) < 4:
                delay = int(retry_after)
                if delay > 30:
                    raise ValueError(f"{provider} {delay} soniyadan keyin qayta so‘rashni talab qildi.") from exc
            else:
                delay = 6 * (attempt + 1)
            time.sleep(delay)
        except (OSError, URLError) as exc:
            raise ValueError(f"{provider} bilan HTTPS ulanishi bajarilmadi.") from exc
