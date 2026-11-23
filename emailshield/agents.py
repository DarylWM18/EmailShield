"""Three separate inspectors. Rules describe signals, not proven malicious intent."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from email.utils import parseaddr
import ipaddress
import re
from urllib.parse import urlsplit

from .model import LABELS, get_model

# These are examples for detecting brand impersonation, not an exhaustive allowlist.
KNOWN_ORGANIZATIONS = {
    'microsoft': ('microsoft.com', 'outlook.com', 'live.com', 'office.com'),
    'paypal': ('paypal.com',), 'google': ('google.com',),
    'amazon': ('amazon.com',), 'apple': ('apple.com',),
    'chase': ('chase.com',), 'netflix': ('netflix.com',),
    'ncat': ('ncat.edu',),
}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rebrand.ly', 'tiny.cc'}
CAUTION_TLDS = {'zip', 'click', 'top', 'xyz', 'work'}

# (pattern, points, user-visible evidence-based reason)
PHISH_RULES = [
    (r'\b(?:verify|confirm|validate|reactivate) (?:your |the )?(?:account|identity|password|login|credentials)\b', 25, 'The message asks the reader to verify account information.'),
    (r'\b(?:account|profile|mailbox) (?:has been |is |will be )?(?:suspended|locked|disabled|deactivated)\b', 24, 'The message threatens a locked or disabled account.'),
    (r'\b(?:send|share|enter|provide|reply with) (?:us )?(?:your |the )?(?:password|one.time code|otp|passcode|credentials|security code)\b', 48, 'The message requests a password or security code.'),
    (r'\b(?:act now|immediate action|within 24 hours|urgent action|final warning|last chance to verify)\b', 14, 'The message uses urgent language to pressure the reader.'),
    (r'\b(?:wire transfer|gift cards?|bank details|payment information|routing number)\b', 16, 'The message discusses sensitive payments or financial details.'),
    (r'\b(?:sign in|log in|reset (?:your )?password) (?:now|immediately|to avoid|to unlock)\b', 17, 'The message pushes immediate login or password changes.'),
    (r'\b(?:click (?:this|the|here) (?:link|button)|visit the link) (?:to )?(?:unlock|restore|verify|confirm)\b', 18, 'The message pushes a link for account verification.'),
]
SPAM_RULES = [
    (r'\b(?:limited.time offer|exclusive offer|buy now|special deal|huge savings)\b', 28, 'The message uses promotional sales language.'),
    (r'\b(?:50% off|70% off|free shipping|discount code|flash sale|lowest price)\b', 24, 'The message advertises discounts or a sales promotion.'),
    (r'\b(?:subscribe|unsubscribe|newsletter|promotional offer)\b', 10, 'The message has newsletter or marketing language.'),
    (r'\b(?:winner|claim your prize|cash prize|congratulations you won)\b', 28, 'The message promises a prize or reward.'),
]
NEGATED_RE = re.compile(r"(?:do not|don't|never|avoid|warning against|should not)\s+(?:\w+\s+){0,3}$", re.I)

@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    evidence: str = ''
    points: int = 0

    def to_dict(self):
        return asdict(self)

@dataclass
class AgentVote:
    agent: str
    label: str
    risk: int
    available: bool
    reasons: list[str]
    findings: list[Finding] = field(default_factory=list)
    # A model's raw probabilities are NOT a confidence statement about the final system.
    model_scores: dict = field(default_factory=dict)

    def to_dict(self):
        return {**asdict(self), 'findings': [f.to_dict() for f in self.findings]}


def clean_domain(value: str) -> str:
    domain = value.lower().strip().rstrip('.')
    return domain[4:] if domain.startswith('www.') else domain


def domain_of_address(value: str) -> str:
    email = parseaddr(value)[1]
    return clean_domain(email.rsplit('@', 1)[-1]) if '@' in email else ''


def hostname(url: str) -> str:
    try:
        return clean_domain(urlsplit(url).hostname or '')
    except ValueError:
        return ''


def domain_matches(host: str, trusted: str) -> bool:
    host, trusted = clean_domain(host), clean_domain(trusted)
    return host == trusted or host.endswith('.' + trusted)


def brand_referenced(text: str) -> str:
    for brand in KNOWN_ORGANIZATIONS:
        if re.search(r'(?<![a-z])' + re.escape(brand) + r'(?![a-z])', text.lower()):
            return brand
    return ''


def content_agent(parsed: dict) -> AgentVote:
    text = '\n'.join([parsed['subject'], parsed['body']]).strip()
    if not text:
        return AgentVote('content', 'unavailable', 0, False, ['No readable email body or subject was supplied.'])
    model_scores = get_model().predict(text)
    predicted = max(LABELS, key=lambda key: model_scores[key])
    findings: list[Finding] = []
    phish_points, spam_points = 0, 0
    for pattern, points, reason in PHISH_RULES:
        hit = re.search(pattern, text, re.I)
        if hit:
            context = text[max(0, hit.start() - 38):hit.start()]
            if NEGATED_RE.search(context):
                continue
            phish_points += points
            findings.append(Finding('high' if points >= 35 else 'medium', 'Suspicious wording', reason, hit.group(0)[:100], points))
    for pattern, points, reason in SPAM_RULES:
        hit = re.search(pattern, text, re.I)
        if hit:
            spam_points += points
            findings.append(Finding('low', 'Promotional wording', reason, hit.group(0)[:100], points))

    if phish_points >= 45 or (phish_points >= 22 and predicted == 'phishing'):
        label = 'phishing'
    elif spam_points >= 35 and phish_points < 30:
        label = 'spam'
    elif phish_points <= 15 and spam_points == 0 and max(model_scores.values()) < .48:
        label = 'legitimate'
    else:
        label = predicted

    if label == 'phishing':
        risk = min(96, max(61, 52 + int(phish_points * .55), round(model_scores['phishing'] * 90)))
    elif label == 'spam':
        risk = min(65, max(28, 20 + int(spam_points * .45), round(model_scores['spam'] * 60)))
    else:
        risk = min(27, round((1 - model_scores['legitimate']) * 32))

    if not findings:
        reasons = [('The text classifier found patterns resembling ' + label + ' examples.') if label != 'legitimate'
                   else 'No clear phishing or marketing wording was found.']
    else:
        findings.sort(key=lambda f: f.points, reverse=True)
        reasons = [f.detail for f in findings[:3]]
    return AgentVote('content', label, risk, True, reasons, findings[:8],
                     {k: round(v, 4) for k, v in model_scores.items()})


def _displayed_domain(display: str) -> str:
    display = display.strip()
    if not display:
        return ''
    if not re.match(r'^(?:https?://)?(?:www\.)?[\w.-]+\.[a-z]{2,}(?:[/:?#]|$)', display, re.I):
        return ''
    return hostname(display if display.startswith(('https://', 'http://')) else 'https://' + display)


def _check_link(url: str, display: str) -> tuple[int, list[Finding]]:
    findings, score = [], 0

    def add(points, severity, title, detail, evidence=''):
        nonlocal score
        score += points
        findings.append(Finding(severity, title, detail, evidence[:150], points))

    if url.lower().startswith(('javascript:', 'data:')):
        add(85, 'high', 'Unsafe embedded link', 'An HTML link uses an embedded script or data URL.', url.split(':', 1)[0] + ':')
        return min(score, 100), findings
    host = hostname(url)
    if not host:
        add(45, 'high', 'Unreadable destination', 'A link does not contain a valid destination domain.', url[:100])
        return min(score, 100), findings
    if url.lower().startswith('http://'):
        add(8, 'low', 'Unencrypted link', 'The link uses HTTP rather than HTTPS.', host)
    try:
        ipaddress.ip_address(host)
        add(60, 'high', 'IP-address link', 'The link goes to a numerical IP address instead of a domain.', host)
    except ValueError:
        pass
    if host in SHORTENERS:
        add(24, 'medium', 'Hidden destination', 'A shortened URL hides the final destination.', host)
    if 'xn--' in host or any(ord(c) > 127 for c in host):
        add(42, 'high', 'Internationalized domain', 'A nonstandard encoded domain may imitate a familiar website.', host)
    if host.rsplit('.', 1)[-1] in CAUTION_TLDS:
        add(14, 'low', 'Domain extension', 'This URL uses an extension sometimes seen in abusive messages.', host)
    if len(host.split('.')) >= 5:
        add(18, 'medium', 'Long subdomain chain', 'The link has an unusually long sequence of subdomains.', host)
    if re.search(r'/(?:login|signin|verify|password|update|secure|auth)(?:/|[?._-]|$)', url, re.I):
        add(11, 'low', 'Login-related URL', 'The URL path appears to involve account access or verification.', url[:100])
    try:
        if urlsplit(url).username is not None:
            add(65, 'high', 'Misleading URL structure', 'The URL contains username text before its actual host.', host)
    except ValueError:
        pass
    shown_host = _displayed_domain(display)
    if shown_host and shown_host != host and not domain_matches(host, shown_host):
        # Related site subdomains might differ; exact displayed host mismatch remains relevant.
        add(75, 'high', 'Mismatched link', 'The visible link text names a different site from the actual destination.', f'{shown_host} -> {host}')
    # Impersonation via domain text is a clue, not a live verification of a domain owner.
    host_label = host.replace('-', ' ').replace('.', ' ')
    brand = brand_referenced(host_label)
    if brand and not any(domain_matches(host, item) for item in KNOWN_ORGANIZATIONS[brand]):
        add(60, 'high', 'Possible brand impersonation', f'The domain refers to {brand.title()} but is not one of the expected domains in the local reference list.', host)
    return min(score, 100), findings


def url_agent(parsed: dict) -> AgentVote:
    links = parsed['links']
    if not links:
        return AgentVote('url', 'unavailable', 0, False, ['No links were supplied. The URL agent abstained.'])
    highest, selected = 0, []
    for link in links:
        risk, findings = _check_link(link.url, link.display)
        if risk > highest or (risk == highest and len(findings) > len(selected)):
            highest, selected = risk, findings
    label = 'phishing' if highest >= 55 else 'legitimate'
    if not selected:
        return AgentVote('url', label, highest, True, ['No strong link warning signs were found.'])
    return AgentVote('url', label, highest, True, [item.detail for item in selected[:4]], selected[:6])


def header_agent(parsed: dict) -> AgentVote:
    sender, reply, auth = parsed['from'], parsed['reply_to'], parsed['authentication_results']
    if not sender and not reply and not auth:
        return AgentVote('header', 'unavailable', 0, False, ['No sender headers were supplied. The header agent abstained.'])
    score, findings = 0, []

    def add(points, severity, title, detail, evidence=''):
        nonlocal score
        score += points
        findings.append(Finding(severity, title, detail, evidence[:150], points))

    from_domain, reply_domain = domain_of_address(sender), domain_of_address(reply)
    if from_domain and reply_domain and from_domain != reply_domain:
        add(42, 'medium', 'Sender/reply mismatch', 'The From and Reply-To addresses have different domains.', f'{from_domain} -> {reply_domain}')
    sender_name = parseaddr(sender)[0].lower()
    display_brand = brand_referenced(sender_name)
    if display_brand and from_domain and not any(domain_matches(from_domain, allowed) for allowed in KNOWN_ORGANIZATIONS[display_brand]):
        add(68, 'high', 'Possible sender impersonation', f'The display name mentions {display_brand.title()} but the domain is not in the local reference list.', from_domain)
    failed = [kind.upper() for kind in ('spf', 'dkim', 'dmarc')
              if re.search(r'\b' + kind + r'\s*=\s*(?:fail|softfail|permerror)\b', auth, re.I)]
    if failed:
        add(min(85, 30 * len(failed)), 'high', 'Reported authentication failure',
            'The supplied Authentication-Results header reports ' + ', '.join(failed) + ' failure. The app has not independently verified it.', ', '.join(failed))
    if sender and not from_domain:
        add(30, 'medium', 'Malformed sender', 'The From header does not contain a readable sender address.')
    score = min(score, 100)
    return AgentVote('header', 'phishing' if score >= 55 else 'legitimate', score, True,
                     [f.detail for f in findings[:3]] or ['No strong mismatches were found in the supplied header values.'],
                     findings[:5])
