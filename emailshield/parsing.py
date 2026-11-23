"""Parse untrusted email bytes/text without visiting links or running content."""
from __future__ import annotations

from dataclasses import dataclass
from email import policy
from email.parser import Parser
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit

MAX_EMAIL_BYTES = 256_000
URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.I)
MD_LINK_RE = re.compile(r"\[([^\]\n]{1,180})\]\((https?://[^\s)]+)\)", re.I)

@dataclass(frozen=True)
class Link:
    url: str
    display: str = ""
    source: str = "text"

class SafeHTMLReader(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.visible: list[str] = []
        self.outside_anchor: list[str] = []
        self._hidden = 0
        self._anchor: dict | None = None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ("script", "style", "template"):
            self._hidden += 1
            return
        if tag == "a" and not self._hidden:
            href = dict(attrs).get('href', '')
            self._anchor = {'href': str(href or ''), 'text': []}

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self._hidden:
            return
        self.visible.append(data)
        if self._anchor is None:
            self.outside_anchor.append(data)
        if self._anchor is not None:
            self._anchor['text'].append(data)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ("script", "style", "template"):
            self._hidden = max(0, self._hidden - 1)
            return
        if tag == 'a' and self._anchor is not None:
            href = self._anchor['href'].strip()
            if href.lower().startswith(('https://', 'http://', 'javascript:', 'data:')):
                self.links.append(Link(href, ' '.join(self._anchor['text']).strip(), 'html'))
            self._anchor = None


def parse_email(raw: str) -> dict:
    """Extract inspectable fields. Attachments and script tags are never executed."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError('Paste an email or upload a .eml file before analyzing.')
    if len(raw.encode('utf-8')) > MAX_EMAIL_BYTES:
        raise ValueError('Email exceeds 256 KB. Try a smaller .eml file without attachments.')

    msg = Parser(policy=policy.default).parsestr(raw)
    subject = str(msg.get('Subject', ''))
    from_ = str(msg.get('From', ''))
    reply_to = str(msg.get('Reply-To', ''))
    auth = '; '.join(str(value) for value in msg.get_all('Authentication-Results', []))
    plain_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == 'attachment' or part.get_filename():
            if part.get_filename():
                attachments.append(part.get_filename()[:100])
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, ValueError, AttributeError, TypeError):
            continue
        if not isinstance(content, str):
            continue
        if part.get_content_type() == 'text/html':
            html_parts.append(content)
        elif part.get_content_type() == 'text/plain':
            plain_parts.append(content)

    plain = '\n'.join(plain_parts)
    html = '\n'.join(html_parts)
    # Paste of header-free text: the email parser may see this as an empty message.
    if not plain and not html and not attachments and not any(
            field.lower() in {'from', 'subject', 'to', 'reply-to', 'date', 'mime-version', 'content-type'}
            for field in msg.keys()):
        plain = raw
    # HTML fragments pasted without email headers are also supported.
    if not html and re.search(r'<(?:a|p|div|html|body)\b', plain, re.I):
        html = plain
        plain = ''

    reader = SafeHTMLReader()
    if html:
        try:
            reader.feed(html)
            reader.close()
        except (ValueError, TypeError):
            pass
    visible_html = ' '.join(reader.visible)
    body = plain.strip() or visible_html.strip()
    # Do not count visible text inside HTML anchors as a second, actual link.
    all_text = '\n'.join([MD_LINK_RE.sub(' ', plain), ' '.join(reader.outside_anchor)])
    found = list(reader.links)
    for match in MD_LINK_RE.finditer(plain):
        found.append(Link(match.group(2), match.group(1), 'markdown'))
    for hit in URL_RE.findall(all_text):
        url = hit.rstrip('.,;:!?)]}')
        # Text representation is retained unless it duplicates the same exact HTML destination.
        if not any(link.url == url for link in found):
            found.append(Link(url, '', 'text'))
    unique, seen = [], set()
    for link in found:
        token = (link.url, link.display)
        if token not in seen:
            seen.add(token)
            unique.append(link)
        if len(unique) >= 100:
            break
    return {
        'subject': subject[:512], 'body': body[:100_000], 'from': from_[:512],
        'reply_to': reply_to[:512], 'authentication_results': auth[:3000],
        'links': unique, 'attachments': attachments[:30],
        'has_headers': bool(list(msg.keys())),
    }
