"""
C.I.R.A - SOC-Style Log Formatter

Single source of truth for how every log line is rendered for an analyst.
Used by:
  • backend/demo_scenario.py            (generates demo events)
  • backend/connectors/aws/logs.py      (normalises real CloudTrail / CW / VPC)

Design goal: every record reads like a line in a real SIEM (Splunk / Sentinel /
Chronicle / CrowdStrike). An analyst should be able to triage from the message
field alone - who, what, where-from, what-with, did-it-work, why-not.

Examples it produces:
  iam:ConsoleLogin FAILURE  root @ 185.220.101.47 [tor-exit, no-mfa] (UA=python-requests/2.28.0) error=MFATokenVerificationFailed
  iam:AttachUserPolicy SUCCESS  user/backup-svc by root @ 185.220.101.47 [tor-exit] policy=AdministratorAccess
  s3:GetObject SUCCESS  backup-svc -> techcorp-customer-data-2024/customers/records_0001.json.gz (52KB)
  ec2:AuthorizeSecurityGroupIngress SUCCESS  backup-svc on sg-0abc... port=22/tcp src=0.0.0.0/0 [INTERNET-EXPOSED]
  cloudtrail:StopLogging SUCCESS  root -> management-trail [AUDIT-EVASION]

Strictly free / offline - no network calls at format time. IP intel is a small
static IOC table (Tor exit nodes, common mining pools, known C2) plus RFC1918
and CGNAT detection. The Tor list is intentionally tiny - we only tag what we
*know*; everything else is left untagged rather than guessed.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Iterable, List, Optional


# ============================================================================
# IOC TABLE (static, offline)
# ============================================================================
#
# Keep this small and accurate. Adding random IPs here causes false positives
# everywhere downstream. Real threat-intel feeds belong behind a flag, not in
# the formatter.

_TOR_EXIT_NODES = {
    # A handful of long-lived, well-documented Tor exit relays - used by the
    # demo and as a sanity-check IOC for real traffic. Refresh with the live
    # https://check.torproject.org/torbulkexitlist if a feed becomes available.
    '185.220.101.47',
    '185.220.101.33',
    '185.220.102.244',
    '199.249.230.84',
    '204.85.191.30',
    '23.129.64.130',
    '162.247.74.74',
    '109.70.100.65',
}

_KNOWN_MINING_POOLS = {
    '144.76.119.56':  'minexmr.com',
    '139.99.123.196': 'supportxmr.com',
    '195.201.28.85':  'nanopool.org',
}

_KNOWN_C2 = {
    # Demo-only - these are not real C2 IPs, just placeholders the demo
    # scenarios re-use so investigators can pivot consistently.
    '185.220.101.47': 'demo-c2-tor',
    '45.95.169.143':  'demo-c2-vps',
}


# ============================================================================
# IP CLASSIFICATION
# ============================================================================

def classify_ip(ip: Optional[str]) -> List[str]:
    """
    Return a list of analyst-readable tags for an IP.

    Tags are stable, lower-case, hyphen-separated tokens - safe to render in
    a UI badge or pipe through filters. Examples: ``tor-exit``, ``rfc1918``,
    ``cgnat``, ``aws-internal``, ``known-c2``, ``mining-pool``.
    Empty / unparseable IPs return ``[]``.
    """
    if not ip or ip in ('0.0.0.0', '-', 'AWS Internal'):
        return []

    tags: List[str] = []

    if ip in _TOR_EXIT_NODES:
        tags.append('tor-exit')
    if ip in _KNOWN_C2:
        tags.append('known-c2')
    if ip in _KNOWN_MINING_POOLS:
        tags.append('mining-pool')

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return tags

    # Python's `is_private` is too broad - it returns True for documentation
    # ranges (TEST-NET-1/2/3, 192.0.0.0/24, etc). Check the actual RFC1918
    # blocks explicitly so the tag means what an analyst expects it to mean.
    _RFC1918 = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    try:
        for cidr in _RFC1918:
            if addr in ipaddress.ip_network(cidr):
                tags.append('rfc1918')
                break
    except ValueError:
        pass

    if addr.is_loopback:
        tags.append('loopback')
    elif addr.is_link_local:
        tags.append('link-local')
    elif addr.is_multicast:
        tags.append('multicast')

    # CGNAT (100.64.0.0/10)
    try:
        if addr in ipaddress.ip_network('100.64.0.0/10'):
            tags.append('cgnat')
    except ValueError:
        pass

    # IANA-reserved documentation ranges - common in test/lab traffic
    try:
        for cidr in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'):
            if addr in ipaddress.ip_network(cidr):
                tags.append('test-net')
                break
    except ValueError:
        pass

    return tags


def ip_intel_label(ip: Optional[str]) -> str:
    """
    Compact bracket-form intel label for inline use in messages.
    Returns ``""`` when there is nothing useful to say.

      classify_ip('185.220.101.47')  -> '[tor-exit, known-c2]'
      classify_ip('10.0.1.50')       -> '[rfc1918]'
      classify_ip('8.8.8.8')         -> ''
    """
    tags = classify_ip(ip)
    return f"[{', '.join(tags)}]" if tags else ''


# ============================================================================
# PRINCIPAL NORMALISATION
# ============================================================================

def short_principal(principal: Optional[str]) -> str:
    """
    Collapse a noisy principal ARN to the part an analyst actually reads.

      arn:aws:iam::123456789012:user/backup-svc           -> user/backup-svc
      arn:aws:sts::123456789012:assumed-role/Admin/Sess   -> role/Admin (Sess)
      arn:aws:iam::123456789012:root                      -> root
      backup-svc                                           -> backup-svc
    """
    if not principal:
        return 'unknown'

    p = principal.strip()

    if p.endswith(':root') or p == 'root':
        return 'root'

    if p.startswith('arn:aws:iam::') and ':user/' in p:
        return 'user/' + p.split(':user/', 1)[1]

    if p.startswith('arn:aws:sts::') and ':assumed-role/' in p:
        tail = p.split(':assumed-role/', 1)[1]
        if '/' in tail:
            role, session = tail.split('/', 1)
            return f'role/{role} ({session})'
        return f'role/{tail}'

    if p.startswith('arn:aws:iam::') and ':role/' in p:
        return 'role/' + p.split(':role/', 1)[1]

    if p.startswith('arn:aws:iam::') and ':policy/' in p:
        return 'policy/' + p.split(':policy/', 1)[1]

    return p


# ============================================================================
# THE FORMATTER
# ============================================================================

_STATUS_GLYPH = {
    'success': 'SUCCESS',
    'failure': 'FAILURE',
    'unknown': 'UNKNOWN',
}


def format_message(
    *,
    service: str,
    action: str,
    status: str,
    principal: Optional[str] = None,
    src_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    mfa_used: Optional[bool] = None,
    error_code: Optional[str] = None,
    error_message: Optional[str] = None,
    resource_id: Optional[str] = None,
    target_principal: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
    extra_tags: Optional[Iterable[str]] = None,
) -> str:
    """
    Produce a single SOC-style log message line.

    Field order mirrors what an analyst scans for first:
      service:action STATUS  who [from where] (with what) -> target  key=val ...

    Anything ``None`` / empty is omitted - no ``error=None``, no dangling
    parens. The line stays one row even when most fields are blank, so it
    diffs cleanly in a SIEM grid view.
    """
    parts: List[str] = []

    head = f"{service or 'unknown'}:{action or 'Unknown'}"
    parts.append(head)
    parts.append(_STATUS_GLYPH.get((status or 'unknown').lower(), 'UNKNOWN'))

    who = short_principal(principal)
    if who and who != 'unknown':
        parts.append(' ' + who)

    if src_ip:
        intel = ip_intel_label(src_ip)
        parts.append(f"@ {src_ip}{(' ' + intel) if intel else ''}")

    # Inline modifiers
    mods: List[str] = []
    if mfa_used is False:
        mods.append('no-mfa')
    elif mfa_used is True:
        mods.append('mfa')
    if user_agent:
        mods.append(f"UA={user_agent[:80]}")
    if mods:
        parts.append('(' + ', '.join(mods) + ')')

    if target_principal and target_principal != principal:
        parts.append(f"-> {short_principal(target_principal)}")
    elif resource_id:
        rid = resource_id
        if len(rid) > 100:
            rid = rid[:97] + '...'
        parts.append(f"-> {rid}")

    if error_code:
        parts.append(f"error={error_code}")
    elif error_message:
        em = error_message.strip().replace('\n', ' ')
        if len(em) > 140:
            em = em[:137] + '...'
        parts.append(f"error=\"{em}\"")

    if extra:
        for k, v in extra.items():
            if v is None or v == '':
                continue
            sv = str(v)
            if len(sv) > 80:
                sv = sv[:77] + '...'
            parts.append(f"{k}={sv}")

    if extra_tags:
        tag_str = ', '.join(t for t in extra_tags if t)
        if tag_str:
            parts.append(f"[{tag_str}]")

    return ' '.join(parts)


# ============================================================================
# SEVERITY ESCALATION
# ============================================================================

def escalate_severity(base: str, *, src_ip: Optional[str] = None,
                      principal: Optional[str] = None,
                      mfa_used: Optional[bool] = None) -> str:
    """
    Bump severity when the surrounding context makes the event worse than
    the action name alone suggests.

      • Any traffic from a Tor exit / known C2  -> bump up one level
      • Root principal performing the action    -> bump up one level
      • Successful login without MFA            -> bump up one level

    Caps at 'critical'. Returns lowercase severity string.
    """
    levels = ['info', 'low', 'medium', 'high', 'critical']
    base_l = (base or 'info').lower()
    if base_l not in levels:
        return base_l

    idx = levels.index(base_l)

    bumps = 0
    intel = classify_ip(src_ip)
    if 'tor-exit' in intel or 'known-c2' in intel:
        bumps += 1
    if principal and (principal == 'root' or principal.endswith(':root')):
        bumps += 1
    if mfa_used is False:
        bumps += 1

    return levels[min(idx + bumps, len(levels) - 1)]
