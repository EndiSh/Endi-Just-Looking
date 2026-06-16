import subprocess
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from config import ALLOWED_HOSTS, FFUF_WORDLIST, MAX_HTTP_BYTES, MAX_TOOL_TIMEOUT


def _normalize_target(target: str) -> tuple[str, int | None, str]:
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = parsed.hostname or ""
    if host not in ALLOWED_HOSTS:
        raise ValueError(f"Target '{host}' nuk lejohet.")

    port = parsed.port
    host_with_port = f"{host}:{port}" if port else host
    base_url = f"{parsed.scheme or 'http'}://{host_with_port}"
    return host, port, base_url


class PageAnalyzer(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.forms = []
        self.inputs = []
        self.links = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): v or "" for k, v in attrs}
        tag = tag.lower()

        if tag == "title":
            self._in_title = True
            return
        if tag == "form":
            self.forms.append({"method": attrs.get("method", "get"), "action": attrs.get("action", "")})
        elif tag == "input":
            self.inputs.append({"name": attrs.get("name", ""), "type": attrs.get("type", "text")})
        elif tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()


def run_nmap(target: str) -> str:
    try:
        host, port, _ = _normalize_target(target)
        command = ["nmap", "-Pn", "-sV", "-T3", "--open"]
        if port:
            command.extend(["-p", str(port)])
        else:
            command.extend(["--top-ports", "20"])
        command.append(host)

        result = subprocess.run(command, capture_output=True, text=True, timeout=MAX_TOOL_TIMEOUT)
        if result.returncode not in (0, 1):
            return f"Nmap failed:\n{result.stderr.strip()}"
        return f"Nmap Output:\n{result.stdout.strip()}"
    except Exception as exc:
        return f"Error running nmap: {exc}"


def inspect_http(target: str) -> str:
    try:
        _, _, base_url = _normalize_target(target)
        request = Request(base_url, headers={"User-Agent": "LocalLabInspector/1.0"})
        with urlopen(request, timeout=MAX_TOOL_TIMEOUT) as response:
            status = getattr(response, "status", None) or response.getcode()
            headers = {k.lower(): v for k, v in response.headers.items()}
            body = response.read(MAX_HTTP_BYTES).decode("utf-8", errors="replace")

        parser = PageAnalyzer()
        if "html" in headers.get("content-type", ""):
            parser.feed(body)

        header_lines = []
        for key in ["server", "content-type", "x-powered-by", "set-cookie", "content-security-policy", "x-frame-options", "x-content-type-options", "access-control-allow-origin"]:
            if key in headers:
                header_lines.append(f"- {key}: {headers[key]}")

        return (
            "HTTP Inspection:\n"
            f"Status: {status}\n"
            f"URL: {base_url}\n"
            f"Title: {parser.title or 'N/A'}\n"
            f"Headers:\n{chr(10).join(header_lines) if header_lines else '- none'}\n"
            f"Forms ({len(parser.forms)}):\n{parser.forms}\n"
            f"Inputs ({len(parser.inputs)}):\n{parser.inputs}\n"
            f"Links sample: {parser.links[:10]}\n"
            f"Scripts sample: {parser.scripts[:8]}\n"
            f"Body preview:\n{body[:1200]}"
        )
    except HTTPError as exc:
        return f"HTTP Inspection Error: HTTP {exc.code}"
    except URLError as exc:
        return f"HTTP Inspection Error: {exc.reason}"
    except Exception as exc:
        return f"HTTP Inspection Error: {exc}"


def fetch_robots(target: str) -> str:
    try:
        _, _, base_url = _normalize_target(target)
        url = urljoin(f"{base_url}/", "robots.txt")
        request = Request(url, headers={"User-Agent": "LocalLabInspector/1.0"})
        with urlopen(request, timeout=MAX_TOOL_TIMEOUT) as response:
            body = response.read(4000).decode("utf-8", errors="replace")
        return f"robots.txt:\n{body[:1000]}"
    except Exception as exc:
        return f"robots.txt Error: {exc}"


def probe_common_paths(target: str) -> str:
    paths = ["login", "admin", "api", "robots.txt", "assets", ".well-known/security.txt"]
    try:
        _, _, base_url = _normalize_target(target)
        results = []
        for path in paths:
            url = urljoin(f"{base_url}/", path)
            request = Request(url, headers={"User-Agent": "LocalLabInspector/1.0"})
            try:
                with urlopen(request, timeout=8) as response:
                    status = getattr(response, "status", None) or response.getcode()
                    results.append(f"- {path}: HTTP {status}")
            except HTTPError as exc:
                results.append(f"- {path}: HTTP {exc.code}")
            except Exception as exc:
                results.append(f"- {path}: Error {exc}")
        return "Common Path Probe:\n" + "\n".join(results)
    except Exception as exc:
        return f"Common Path Probe Error: {exc}"


def run_ffuf(target: str) -> str:
    try:
        _, _, base_url = _normalize_target(target)
        if not FFUF_WORDLIST:
            return "Error running ffuf: mungon FFUF_WORDLIST."
        result = subprocess.run(
            ["ffuf", "-u", f"{base_url}/FUZZ", "-w", FFUF_WORDLIST, "-mc", "200,204,301,302,307,401,403", "-s"],
            capture_output=True,
            text=True,
            timeout=MAX_TOOL_TIMEOUT,
        )
        if result.returncode not in (0, 1):
            return f"Ffuf failed:\n{result.stderr.strip()}"
        return f"Ffuf Output:\n{result.stdout.strip()}"
    except Exception as exc:
        return f"Error running ffuf: {exc}"
