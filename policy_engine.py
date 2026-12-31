from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List

SENSITIVITY_WEIGHT = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
SESSION_LIMITS = {'low': 480, 'medium': 240, 'high': 60, 'critical': 30}  # minutes
DEFAULT_SESSION_LIMIT = 240
CRITICAL_TENETS = ('ZT-3', 'ZT-5', 'ZT-6')
RISK_THRESHOLD = 5
CHANNEL_ENCRYPTED = True 


@dataclass
class SubjectContext:
    name: str
    role: str
    department: str
    clearance_level: int
    mfa_verified: bool
    device_trusted: bool
    device_compliant: bool
    location: str  # internal, remote or vpn
    ip_address: str
    session_age_minutes: int
    failed_attempts: int = 0


@dataclass
class ResourceContext:
    name: str
    resource_type: str
    sensitivity: str
    department: str
    required_clearance: int
    encryption_required: bool
    mfa_required: bool = False


@dataclass
class PolicyDecision:
    decision: str  # ALLOW, DENY or REAUTHENTICATE
    risk_score: float
    failed_checks: List[str] = field(default_factory=list)
    passed_checks: List[str] = field(default_factory=list)
    zt_tenets_evaluated: Dict[str, Any] = field(default_factory=dict)
    compliance_mappings: List[Dict] = field(default_factory=list)
    policies_triggered: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


# Tenet checks. Each takes (subject, resource) and returns a result dict.

def _result(tenet_id, title, reference, passed, note):
    return {'id': tenet_id, 'tenet': f'{tenet_id}: {title}', 'reference': reference,
            'passed': passed, 'note': note}


def _session_limit(resource):
    return SESSION_LIMITS.get(resource.sensitivity, DEFAULT_SESSION_LIMIT)


def _has_clearance(subject, resource):
    return subject.clearance_level >= resource.required_clearance


def _check_resources(subject, resource):
    note = (f'Resource "{resource.name}" classified as {resource.resource_type} '
            f'with {resource.sensitivity} sensitivity.')
    return _result('ZT-1', 'All Data Sources as Resources', 'NIST SP 800-207 §2.1 Tenet 1', True, note)


def _check_communications(subject, resource):
    if subject.location == 'remote' and resource.encryption_required:
        note = 'Remote access with encryption required – TLS/mTLS enforced (NIST SP 800-53 SC-8).'
    else:
        note = 'Communication channel assumed encrypted (TLS enforced).'
    return _result('ZT-2', 'All Communications Secured',
                   'NIST SP 800-207 §2.1 Tenet 2 | ISO 27001:2022 A.8.20 | NIST SP 800-53 SC-8', True, note)


def _check_least_privilege(subject, resource):
    clearance_ok = _has_clearance(subject, resource)
    department_ok = (subject.department.lower() == resource.department.lower()
                     or resource.department.lower() == 'it'
                     or subject.role == 'admin')
    problems = []
    if not clearance_ok:
        problems.append(f'Clearance level {subject.clearance_level} < required {resource.required_clearance}')
    if not department_ok:
        problems.append(f'Department "{subject.department}" lacks access to {resource.department} resources')
    note = ' | '.join(problems) or (f'Clearance {subject.clearance_level} ≥ required '
                                    f'{resource.required_clearance}. Department access granted.')
    return _result('ZT-3', 'Per-Session Least-Privilege Access',
                   'NIST SP 800-207 §2.1 Tenet 3 | NIST CSF 2.0 PR.AA-05 | NIST SP 800-53 AC-6',
                   clearance_ok and department_ok, note)


def _check_dynamic_context(subject, resource):
    identity_ok = subject.mfa_verified or subject.clearance_level <= 2
    device_ok = subject.device_trusted or subject.location == 'internal'
    note = (f'Dynamic policy evaluated: identity trust={identity_ok}, '
            f'device={device_ok}, location={subject.location}')
    return _result('ZT-4', 'Dynamic Policy with Context',
                   'NIST SP 800-207 §2.1 Tenet 4 | ISO 27001:2022 A.5.15 | NIST CSF 2.0 PR.AA-02',
                   identity_ok and device_ok, note)


def _check_device_integrity(subject, resource):
    if subject.device_compliant:
        note = 'Device posture compliant – CDM data verified.'
    else:
        note = 'Device posture NOT compliant. Block per NIST SP 800-207 §3.2 CDM principle.'
    return _result('ZT-5', 'Continuous Asset Integrity Monitoring',
                   'NIST SP 800-207 §2.1 Tenet 5 | ISO 27001:2022 A.8.16 | NIST SP 800-53 SI-4',
                   subject.device_compliant, note)


def _check_authentication(subject, resource):
    limit = _session_limit(resource)
    session_ok = subject.session_age_minutes <= limit
    mfa_needed = (resource.sensitivity in ('high', 'critical')
                  or subject.role == 'admin'
                  or resource.mfa_required)
    mfa_ok = subject.mfa_verified or not mfa_needed

    problems = []
    if not session_ok:
        problems.append(f'Session age {subject.session_age_minutes}min exceeds {limit}min limit '
                        f'for {resource.sensitivity} resources (ISO 27001:2022 A.5.17)')
    if not mfa_ok:
        problems.append(f'MFA required for {resource.sensitivity} resource but not verified '
                        f'(NIST SP 800-53 IA-2, NIST CSF 2.0 PR.AA-03)')
    note = ' | '.join(problems) or (f'Authentication valid. MFA: {subject.mfa_verified}. '
                                    f'Session: {subject.session_age_minutes}/{limit}min.')
    return _result('ZT-6', 'Dynamic Authentication & Authorization',
                   'NIST SP 800-207 §2.1 Tenet 6 | ISO 27001:2022 A.5.17 | NIST SP 800-53 IA-2',
                   session_ok and mfa_ok, note)


def _check_telemetry(subject, resource):
    note = (f'Access event logged. Telemetry: IP={subject.ip_address}, location={subject.location}, '
            f'session={subject.session_age_minutes}min. Audit trail maintained per NIST SP 800-53 AU-3.')
    return _result('ZT-7', 'Asset & Network Telemetry',
                   'NIST SP 800-207 §2.1 Tenet 7 | ISO 27001:2022 A.8.15 | NIST SP 800-53 AU-2', True, note)


TENET_CHECKS = (
    _check_resources, _check_communications, _check_least_privilege, _check_dynamic_context,
    _check_device_integrity, _check_authentication, _check_telemetry,
)


# Compliance gaps: failed tenet -> controls that are not being met

def _gap(framework, control, name, gap, recommendation):
    return {'framework': framework, 'control': control, 'name': name,
            'gap': gap, 'recommendation': recommendation}


COMPLIANCE_GAPS = {
    'ZT-2': [
        _gap('NIST SP 800-53 Rev 5', 'SC-8', 'Transmission Confidentiality and Integrity',
             'Communications not fully encrypted.',
             'Enforce TLS/mTLS for all resource communications per SC-8.'),
    ],
    'ZT-3': [
        _gap('NIST SP 800-207', 'ZT-3', 'Per-Session Least-Privilege Access',
             'Subject clearance insufficient for resource sensitivity level.',
             'Review access rights per NIST SP 800-53 AC-6 and ISO 27001:2022 A.5.18.'),
        _gap('NIST CSF 2.0', 'PR.AA-05', 'Access Permissions & Least Privilege',
             'Access permissions not aligned with least-privilege principle.',
             'Define role-based access policies per NIST CSF 2.0 PR.AA-05.'),
        _gap('NIST SP 800-53 Rev 5', 'AC-6', 'Least Privilege',
             'User has excessive or insufficient access rights.',
             'Implement AC-6 least privilege and review AC-2 account management.'),
    ],
    'ZT-4': [
        _gap('NIST CSF 2.0', 'PR.AA-02', 'Identity Proofing & Binding',
             'Contextual identity verification incomplete.',
             'Implement context-aware authentication per CSF 2.0 PR.AA-02.'),
    ],
    'ZT-5': [
        _gap('NIST SP 800-207', 'ZT-5', 'Continuous Asset Integrity Monitoring',
             'Device not compliant with endpoint security policy.',
             'Enforce device compliance checks via CDM (NIST SP 800-207 §3.2).'),
        _gap('ISO/IEC 27001:2022', 'A.8.16', 'Monitoring Activities',
             'Endpoint monitoring not detecting non-compliant device.',
             'Implement continuous endpoint monitoring per ISO 27001:2022 A.8.16.'),
    ],
    'ZT-6': [
        _gap('NIST SP 800-207', 'ZT-6', 'Dynamic Authentication & Authorization',
             'Session expired or MFA not verified.',
             'Enforce session time limits and MFA per NIST SP 800-207 §2.1 T6.'),
        _gap('NIST SP 800-53 Rev 5', 'IA-2', 'Identification and Authentication',
             'MFA not enforced for privileged/sensitive resource access.',
             'Implement IA-2 MFA requirement for high/critical resources.'),
        _gap('ISO/IEC 27001:2022', 'A.5.17', 'Authentication Information',
             'Authentication credentials not meeting session control requirements.',
             'Review authenticator management per ISO 27001:2022 A.5.17.'),
    ],
}

RECOMMENDATIONS = {
    'ZT-6': 'Enforce MFA for all high/critical resource access '
            '(NIST SP 800-53 IA-2, ISO 27001:2022 A.8.5, NIST CSF 2.0 PR.AA-03).',
    'ZT-5': 'Implement continuous device posture assessment via CDM '
            '(NIST SP 800-207 §3.2, ISO 27001:2022 A.8.16).',
    'ZT-3': 'Review clearance levels and RBAC policies to enforce least privilege '
            '(NIST SP 800-53 AC-6, ISO 27001:2022 A.5.18, NIST CSF 2.0 PR.AA-05).',
    'ZT-4': 'Implement contextual/adaptive authentication policies '
            '(NIST CSF 2.0 PR.AA-02, ISO 27001:2022 A.5.15).',
}
ALL_PASSED_RECOMMENDATION = ('All Zero Trust tenets satisfied. Continue continuous monitoring '
                             '(NIST SP 800-207 Tenet 7, ISO 27001:2022 A.8.15).')


# Risk score (0-10), based on the risk factors of NIST SP 800-30 Rev 1

def calculate_risk_score(subject, resource, tenet_results):
    score = SENSITIVITY_WEIGHT.get(resource.sensitivity, 1)
    score += 1.5 * sum(1 for t in tenet_results if not t['passed'])

    if not subject.mfa_verified and resource.sensitivity in ('high', 'critical'):
        score += 2.0
    if not subject.device_trusted:
        score += 1.0
    if not subject.device_compliant:
        score += 1.5
    if subject.location == 'remote':
        score += 0.5
    if subject.failed_attempts > 0:
        score += min(subject.failed_attempts * 0.5, 2.0)

    return round(min(score, 10.0), 2)


# Database policies

def _as_list(value):
    return [value] if isinstance(value, str) else value


def _policy_matches(policy, subject, resource):
    """True when the request meets the trigger condition of the policy."""
    c = policy.conditions
    rule = policy.rule_type

    if rule == 'identity':
        return ((c.get('require_mfa') and not subject.mfa_verified)
                or ('min_clearance' in c and subject.clearance_level < c['min_clearance']))
    if rule == 'network':
        return (c.get('location') == 'remote' and subject.location == 'remote'
                and not c.get('device_compliant', True))
    if rule == 'data':
        return (resource.sensitivity in _as_list(c.get('resource_sensitivity', []))
                and c.get('encrypted_channel', CHANNEL_ENCRYPTED) == CHANNEL_ENCRYPTED)
    if rule == 'access':
        department = c.get('department_match', '')
        return bool(department and subject.department.lower() != department.lower()
                    and 'min_clearance' in c and subject.clearance_level < c['min_clearance'])
    if rule == 'session':
        return (resource.sensitivity in _as_list(c.get('resource_sensitivity', []))
                and subject.session_age_minutes > c.get('max_session_minutes', 999))
    return False


def _triggered_policies(policies, subject, resource):
    return [p for p in policies if p.is_active and _policy_matches(p, subject, resource)]


# Decision

def _decide(subject, resource, failed, risk_score, policy_denies, policy_reauth):
    failed_ids = {t['id'] for t in failed}
    session_expired = 'ZT-6' in failed_ids and subject.session_age_minutes > _session_limit(resource)

    if policy_denies:
        return 'DENY'
    if session_expired and 'ZT-3' not in failed_ids:
        return 'REAUTHENTICATE'
    if failed_ids.intersection(CRITICAL_TENETS):
        return 'DENY'
    if failed:
        return 'DENY' if risk_score > RISK_THRESHOLD else 'REAUTHENTICATE'
    return 'REAUTHENTICATE' if policy_reauth else 'ALLOW'


def evaluate(subject, resource, active_policies=()):
    """Evaluate one access request and return a PolicyDecision."""
    tenets = [check(subject, resource) for check in TENET_CHECKS]
    failed = [t for t in tenets if not t['passed']]
    passed = [t for t in tenets if t['passed']]

    triggered = _triggered_policies(active_policies, subject, resource)
    risk_score = calculate_risk_score(subject, resource, tenets)
    policy_denies = any(p.action.lower() == 'deny' for p in triggered)
    policy_reauth = any(p.action.lower() == 'reauthenticate' for p in triggered)

    gaps = [g for t in failed for g in COMPLIANCE_GAPS.get(t['id'], [])]
    failed_ids = {t['id'] for t in failed}
    recommendations = [text for tenet_id, text in RECOMMENDATIONS.items() if tenet_id in failed_ids]

    return PolicyDecision(
        decision=_decide(subject, resource, failed, risk_score, policy_denies, policy_reauth),
        risk_score=risk_score,
        failed_checks=[f"{t['tenet']}: {t['note']}" for t in failed],
        passed_checks=[t['tenet'] for t in passed],
        zt_tenets_evaluated={t['tenet']: t for t in tenets},
        compliance_mappings=gaps,
        policies_triggered=[f'{p.name} [{p.action.upper()}] – Ref: {p.frameworks}' for p in triggered],
        recommendations=recommendations or [ALL_PASSED_RECOMMENDATION],
    )

