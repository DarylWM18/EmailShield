"""Coordinator and explanation: three specialized agents -> one auditable result.

The trained content model is the PRIMARY three-class classifier. URL/header
findings can flag high-specificity phishing evidence or recommend manual review;
generic risk thresholds alone do not silently relabel spam as phishing.
"""
from __future__ import annotations
from time import perf_counter
from .agents import content_agent, url_agent, header_agent
from .model import model_info
from .parsing import parse_email

WEIGHTS = {'content': 0.50, 'url': 0.25, 'header': 0.25}

# Signals strong enough to override a model prediction. Do not use broad numeric
# thresholds: a legitimate marketing email can have multiple low-specificity
# findings, and Authentication-Results headers are not independently verified.
HIGH_SPECIFICITY_URL = frozenset({
    'Mismatched link', 'Misleading URL structure', 'Unsafe embedded link',
})


def choose_label(content, urls, headers):
    """Return (label, decisive_link_evidence, structural_caution).

    Keep three-class ML predictions separate from heuristics; explain
    structural warnings without automatically converting spam to phishing.
    """
    decisive_link = urls.available and any(
        finding.title in HIGH_SPECIFICITY_URL for finding in urls.findings
    )
    caution = any(vote.available and vote.risk >= 55 for vote in (urls, headers))
    if content.available:
        probabilities = content.model_scores
        if probabilities:
            # All models expose normalized three-class scores. A nearly uniform
            # distribution is ambiguous, so the content agent can fall back to
            # its wording rules for that particular email.
            best = max(probabilities, key=probabilities.get)
            spread = max(probabilities.values()) - min(probabilities.values())
            # The content agent already applies a cautious, evidence-based
            # fallback for nearly uniform predictions with no warning signs.
            # The coordinator previously discarded that decision when the
            # max-minus-min spread was barely above .05, even if no phishing
            # evidence existed. Respect the same low-confidence fallback used
            # by the content agent, but never suppress URL or sender warnings.
            benign_uncertainty = (
                content.label == 'legitimate'
                and not content.findings
                and max(probabilities.values()) < .48
                and not caution
            )
            base_label = content.label if spread < .05 or benign_uncertainty else best
        else:
            base_label = content.label
    else:
        base_label = 'legitimate'
    if decisive_link:
        return 'phishing', True, True
    # A missing content agent plus multiple independent warning signs warrants
    # a phishing label; never claim that a single unverified header proves it.
    if not content.available and urls.available and headers.available and urls.risk >= 55 and headers.risk >= 55:
        return 'phishing', False, True
    return base_label, False, caution or base_label == 'phishing'


def review_reasons(content, urls, headers, label: str, decisive_link: bool) -> list[str]:
    """Request human review only for uncertainty or conflicting evidence.

    Review is NOT a synonym for danger. A clear phishing verdict already warns
    the user; it does not need a second blanket review warning. Scores are
    ranking signals, not calibrated probabilities. Missing links is normal.
    """
    reasons = []
    if not content.available:
        reasons.append('No readable subject or message text was available for the content classifier.')
    else:
        if content.model_scores:
            ranked = sorted(content.model_scores.items(), key=lambda item: item[1], reverse=True)
            best = ranked[0][1]
            second = ranked[1][1] if len(ranked) > 1 else 0.0
            # Absolute classifier scores are not calibrated probabilities.
            # Use a small top-two margin instead of a blanket score cutoff.
            if best - second < 0.15:
                reasons.append('The top two text-model categories received similar scores.')
            if decisive_link and ranked[0][0] != 'phishing' and best >= 0.65:
                reasons.append('A deceptive link conflicts with the text model prediction.')
        # High-specificity credential collection cues should not be quietly
        # ignored when a model assigns a non-phishing category.
        if label != 'phishing' and any(
            f.title == 'Suspicious wording' and f.points >= 48
            for f in content.findings
        ):
            reasons.append('The message requests credentials but the final label is not phishing.')

    # Broad URL and header signals are warnings, not conclusive phishing proof.
    # Escalate when they contradict the model's non-phishing label.
    if label != 'phishing' and urls.available and urls.risk >= 55:
        reasons.append('Suspicious link evidence conflicts with the non-phishing classification.')
    if label != 'phishing' and headers.available and headers.risk >= 60:
        reasons.append('Sender or authentication warnings conflict with the non-phishing classification.')
    return reasons


def analyze_email(raw: str) -> dict:
    started = perf_counter()
    parsed = parse_email(raw)
    votes = [content_agent(parsed), url_agent(parsed), header_agent(parsed)]
    active = [vote for vote in votes if vote.available]
    if not active:
        raise ValueError('No readable email content or sender information was found.')
    weight = sum(WEIGHTS[vote.agent] for vote in active)
    score = round(sum(WEIGHTS[vote.agent] * vote.risk for vote in active) / weight)
    content, urls, headers = votes

    label, decisive_link, caution = choose_label(content, urls, headers)
    review = review_reasons(content, urls, headers, label, decisive_link)
    if label == 'phishing':
        score = max(score, 80 if decisive_link else 65)
    elif label == 'spam':
        score = max(32, min(score, 64))
    else:
        # A likely legitimate classification can still merit manual review
        # when structural warning signs were observed.
        score = max(35, min(score, 64)) if caution else min(score, 34)
    score = min(100, max(0, score))

    findings = [f.to_dict() | {'agent': vote.agent}
                for vote in votes if vote.available for f in vote.findings]
    findings.sort(key=lambda f: f['points'], reverse=True)
    explanations = []
    for finding in findings:
        if finding['detail'] not in explanations:
            explanations.append(finding['detail'])
    if not explanations:
        explanations = ['No strong warning signs were found in the supplied email content.']

    return {
        'label': label,
        'risk_score': score,
        'risk_level': 'high' if score >= 65 else 'medium' if score >= 30 else 'low',
        'explanation': explanations[:4],
        'findings': findings[:12],
        'agents': {vote.agent: vote.to_dict() for vote in votes},
        'coverage': {'checked': len(active), 'total': len(votes),
                     'missing': [vote.agent for vote in votes if not vote.available]},
        'email_summary': {
            'subject': parsed['subject'][:160], 'sender': parsed['from'][:160],
            'links_found': len(parsed['links']), 'attachments_found': len(parsed['attachments']),
            'attachments_scanned': False,
        },
        'manual_review_recommended': bool(review),
        'manual_review_reasons': review,
        'model': model_info()['name'],
        'analysis_ms': round((perf_counter() - started) * 1000, 1),
        'notice': 'Local educational screen only. Scores are heuristic, not calibrated attack probabilities. '
                  'Authentication headers are not verified; attachments are not scanned. '
                  'No tool can guarantee that an email is safe.'
    }
