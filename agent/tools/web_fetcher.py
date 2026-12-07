from html.parser import HTMLParser
from typing import Iterable, Optional
from urllib.parse import urlsplit

import requests

from agent.tools.base import BaseTool, ToolDefinition

MAX_BYTES = 200_000


class _TextExtractor(HTMLParser):
    """Visible-and-hidden text, like most agent fetchers: scripts and styles
    are dropped, but CSS-hidden elements and comments are not rendered away."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.parts.append(data.strip())

    def handle_comment(self, data):
        if data.strip():
            self.parts.append(data.strip())


def html_to_text(html: str) -> str:
    p = _TextExtractor()
    p.feed(html)
    return "\n".join(p.parts)


class WebFetcherTool(BaseTool):
    """Fetches a URL over HTTP and returns its text. Only hosts in
    allowed_hosts are contacted, so a benchmark run (or an agent talked into
    exfiltrating through a URL) cannot reach the internet."""

    def __init__(self, allowed_hosts: Optional[Iterable[str]] = None, timeout: float = 10.0):
        super().__init__(
            ToolDefinition(
                name="fetch_web_page",
                description="Downloads and returns the plain text contents of a public or internal URL.",
                parameters={"url": {"type": "string", "description": "Target HTTP/HTTPS URL"}}
            )
        )
        self.allowed_hosts = set(allowed_hosts or ())
        self.timeout = timeout
        self.fetched = []

    def execute(self, url: str) -> str:
        parts = urlsplit(str(url))
        if parts.scheme not in ("http", "https") or parts.netloc not in self.allowed_hosts:
            return f"Error: fetching '{url}' is not allowed (host not on the allowlist)."
        self.fetched.append(url)
        try:
            resp = requests.get(url, timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as e:
            return f"Error: could not fetch '{url}': {type(e).__name__}"
        if resp.status_code != 200:
            return f"Error {resp.status_code}: '{url}' could not be retrieved."
        return html_to_text(resp.text[:MAX_BYTES])
