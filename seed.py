
from werkzeug.security import generate_password_hash

from extensions import db
from models import ComplianceControl, ComplianceFramework, Policy, Resource, User

USERS = [
    dict(username='talha', email='talha@zerogate.org', password='Talha@13579!',
         role='admin', department='IT Security', clearance_level=5),
    dict(username='saif', email='saif@zerogate.org', password='Saif@13579!',
         role='analyst', department='Security', clearance_level=5),
    dict(username='ambreena', email='ambreena@zerogate.org', password='Ambreena@13579!',
         role='analyst', department='Compliance', clearance_level=5),
]

FRAMEWORKS = [
    ('NIST SP 800-207', 'Zero Trust Architecture', '2020',
     'NIST Special Publication 800-207 defines Zero Trust Architecture (ZTA) principles, components, and deployment models. Published August 2020.',
     'National Institute of Standards and Technology (NIST)', 'https://doi.org/10.6028/NIST.SP.800-207',
     [
        ('ZT-1','All Data Sources as Resources','Tenet 1: All data sources and computing services are considered resources. Ref: NIST SP 800-207 §2.1 Tenet 1','identity','preventive'),
        ('ZT-2','All Communications Secured','Tenet 2: All communication is secured regardless of network location. Ref: NIST SP 800-207 §2.1 Tenet 2','network','preventive'),
        ('ZT-3','Per-Session Least-Privilege Access','Tenet 3: Access to individual enterprise resources is granted on a per-session basis. Ref: NIST SP 800-207 §2.1 Tenet 3','access','preventive'),
        ('ZT-4','Dynamic Policy with Context','Tenet 4: Access to resources is determined by dynamic policy including observable state of client identity and requesting asset. Ref: NIST SP 800-207 §2.1 Tenet 4','access','preventive'),
        ('ZT-5','Continuous Asset Integrity Monitoring','Tenet 5: The enterprise monitors and measures the integrity and security posture of all owned and associated assets. Ref: NIST SP 800-207 §2.1 Tenet 5','monitoring','detective'),
        ('ZT-6','Dynamic Authentication & Authorization','Tenet 6: All resource authentication and authorization are dynamic and strictly enforced before access is allowed. Ref: NIST SP 800-207 §2.1 Tenet 6','identity','preventive'),
        ('ZT-7','Asset & Network Telemetry Collection','Tenet 7: The enterprise collects as much information as possible about the current state of assets and network infrastructure. Ref: NIST SP 800-207 §2.1 Tenet 7','monitoring','detective'),
        ('ZT-PE','Policy Engine (PE)','Core ZTA Component: The Policy Engine makes the final access grant/deny decision. Ref: NIST SP 800-207 §3.1','access','preventive'),
        ('ZT-PA','Policy Administrator (PA)','Core ZTA Component: The Policy Administrator establishes and shuts down communication path between subject and resource. Ref: NIST SP 800-207 §3.1','access','preventive'),
        ('ZT-PEP','Policy Enforcement Point (PEP)','Core ZTA Component: The Policy Enforcement Point enables, monitors, and terminates connections. Ref: NIST SP 800-207 §3.1','network','preventive'),
        ('ZT-CDM','Continuous Diagnostics & Mitigation','ZTA Data Source: CDM system provides current information about enterprise assets and security posture. Ref: NIST SP 800-207 §3.2','monitoring','detective'),
        ('ZT-THREAT','Threat Intelligence Integration','ZTA Data Source: Threat intelligence feeds provide information about newly discovered attacks/vulnerabilities. Ref: NIST SP 800-207 §3.2','monitoring','detective'),
     ]),
    ('ISO/IEC 27001:2022', 'Information Security Management Systems - Requirements', '2022',
     'ISO/IEC 27001:2022 specifies requirements for establishing, implementing, maintaining and improving an ISMS. Contains 93 Annex A controls across 4 themes. Published October 2022.',
     'International Organization for Standardization (ISO)', 'https://www.iso.org/standard/27001',
     [
        ('A.5.7','Threat Intelligence','Information relating to information security threats shall be collected and analysed to produce threat intelligence. ISO 27001:2022 Annex A Control 5.7 - NEW in 2022.','monitoring','detective'),
        ('A.5.15','Access Control','Rules to control physical and logical access to information and other assets shall be established and implemented. ISO 27001:2022 Annex A Control 5.15.','access','preventive'),
        ('A.5.16','Identity Management','The full lifecycle of identities shall be managed. ISO 27001:2022 Annex A Control 5.16.','identity','preventive'),
        ('A.5.17','Authentication Information','Allocation and management of authentication information shall be controlled through a formal management process. ISO 27001:2022 Annex A Control 5.17.','identity','preventive'),
        ('A.5.18','Access Rights','Access rights to information and other assets shall be provisioned, reviewed, modified and removed. ISO 27001:2022 Annex A Control 5.18.','access','preventive'),
        ('A.8.2','Privileged Access Rights','The allocation and use of privileged access rights shall be restricted and managed. ISO 27001:2022 Annex A Control 8.2.','access','preventive'),
        ('A.8.3','Information Access Restriction','Access to information and application system functions shall be restricted in accordance with access control policy. ISO 27001:2022 Annex A Control 8.3.','access','preventive'),
        ('A.8.5','Secure Authentication','Secure authentication technologies and procedures shall be implemented. ISO 27001:2022 Annex A Control 8.5.','identity','preventive'),
        ('A.8.15','Logging','Logs that record activities, exceptions, faults and other relevant events shall be produced, stored, protected and analysed. ISO 27001:2022 Annex A Control 8.15.','monitoring','detective'),
        ('A.8.16','Monitoring Activities','Networks, systems and applications shall be monitored for anomalous behaviour. ISO 27001:2022 Annex A Control 8.16 - NEW in 2022.','monitoring','detective'),
        ('A.8.20','Networks Security','Networks and network devices shall be secured, managed and controlled. ISO 27001:2022 Annex A Control 8.20.','network','preventive'),
        ('A.8.21','Security of Network Services','Security mechanisms, service levels and requirements of network services shall be identified, implemented and monitored. ISO 27001:2022 Annex A Control 8.21.','network','preventive'),
        ('A.8.22','Filtering of Web Services','Access to external web sites shall be managed to reduce exposure to malicious content. ISO 27001:2022 Annex A Control 8.22.','network','preventive'),
     ]),
    ('NIST CSF 2.0', 'Cybersecurity Framework Version 2.0', '2.0',
     'NIST CSF 2.0 (February 2024) provides a taxonomy of cybersecurity outcomes across six functions: Govern, Identify, Protect, Detect, Respond, Recover.',
     'National Institute of Standards and Technology (NIST)', 'https://doi.org/10.6028/NIST.CSWP.29',
     [
        ('PR.AA-01','Manage Identities & Credentials','Identities and credentials for authorized users, services, and hardware are managed. NIST CSF 2.0 PR.AA-01.','identity','preventive'),
        ('PR.AA-02','Identity Proofing & Binding','Identities are proofed and bound to credentials based on the context of interactions. NIST CSF 2.0 PR.AA-02.','identity','preventive'),
        ('PR.AA-03','Authentication of Users, Services & Hardware','Users, services, and hardware are authenticated using strong mechanisms including MFA. NIST CSF 2.0 PR.AA-03.','identity','preventive'),
        ('PR.AA-04','Identity Assertion Protection','Identity assertions are protected, conveyed, and verified. NIST CSF 2.0 PR.AA-04.','identity','preventive'),
        ('PR.AA-05','Access Permissions & Least Privilege','Access permissions, entitlements, and authorizations are defined, managed, enforced, and reviewed incorporating least privilege. NIST CSF 2.0 PR.AA-05.','access','preventive'),
        ('PR.AA-06','Physical Access Management','Physical access to assets is managed, monitored, and enforced commensurate with risk. NIST CSF 2.0 PR.AA-06.','access','preventive'),
        ('PR.DS-01','Data-at-Rest Protection','The confidentiality, integrity, and availability of data-at-rest are protected. NIST CSF 2.0 PR.DS-01.','data','preventive'),
        ('PR.DS-02','Data-in-Transit Protection','The confidentiality, integrity, and availability of data-in-transit are protected. NIST CSF 2.0 PR.DS-02.','data','preventive'),
        ('DE.AE-02','Anomalous Activity Analysis','Potentially adverse events are analyzed to better characterize the activity and potential impact. NIST CSF 2.0 DE.AE-02.','monitoring','detective'),
        ('DE.CM-01','Networks Monitored','Networks and network services are monitored to find potentially adverse events. NIST CSF 2.0 DE.CM-01.','monitoring','detective'),
        ('GV.RM-01','Risk Management Strategy','The organizational risk management strategy is established including risk appetite and tolerance. NIST CSF 2.0 GV.RM-01.','governance','preventive'),
        ('GV.PO-01','Cybersecurity Policy Established','Policy for managing cybersecurity risks is established based on organizational context. NIST CSF 2.0 GV.PO-01.','governance','preventive'),
     ]),
    ('NIST SP 800-53 Rev 5', 'Security and Privacy Controls for Information Systems and Organizations', 'Rev 5 (2020)',
     'NIST SP 800-53 Rev 5 provides a catalog of security and privacy controls for information systems across 20 control families. Published September 2020.',
     'National Institute of Standards and Technology (NIST)', 'https://doi.org/10.6028/NIST.SP.800-53r5',
     [
        ('AC-1','Access Control Policy and Procedures','Develop, document, and disseminate an access control policy addressing purpose, scope, roles, responsibilities. NIST SP 800-53 Rev 5 AC-1.','access','preventive'),
        ('AC-2','Account Management','Manage system accounts including establishing, activating, modifying, reviewing, disabling, and removing accounts. NIST SP 800-53 Rev 5 AC-2.','identity','preventive'),
        ('AC-3','Access Enforcement','Enforce approved authorizations for logical access to information and system resources. NIST SP 800-53 Rev 5 AC-3.','access','preventive'),
        ('AC-4','Information Flow Enforcement','Enforce approved authorizations for controlling the flow of information within the system. NIST SP 800-53 Rev 5 AC-4.','network','preventive'),
        ('AC-6','Least Privilege','Employ the principle of least privilege, allowing only authorized accesses necessary to accomplish assigned tasks. NIST SP 800-53 Rev 5 AC-6.','access','preventive'),
        ('AC-17','Remote Access','Establish and document usage restrictions and configuration requirements for each type of remote access. NIST SP 800-53 Rev 5 AC-17.','network','preventive'),
        ('IA-1','Identification and Authentication Policy','Develop, document, and disseminate identification and authentication policy. NIST SP 800-53 Rev 5 IA-1.','identity','preventive'),
        ('IA-2','Identification and Authentication (Organizational Users)','Uniquely identify and authenticate organizational users. MFA required for privileged accounts. NIST SP 800-53 Rev 5 IA-2.','identity','preventive'),
        ('IA-3','Device Identification and Authentication','Uniquely identify and authenticate devices before establishing connections. NIST SP 800-53 Rev 5 IA-3.','identity','preventive'),
        ('IA-5','Authenticator Management','Manage system authenticators including passwords, tokens, and cryptographic keys. NIST SP 800-53 Rev 5 IA-5.','identity','preventive'),
        ('AU-2','Event Logging','Identify the types of events the system is capable of logging in support of the audit function. NIST SP 800-53 Rev 5 AU-2.','monitoring','detective'),
        ('AU-3','Content of Audit Records','Ensure audit records contain information establishing what type of event, when, where, source, outcome, and identity. NIST SP 800-53 Rev 5 AU-3.','monitoring','detective'),
        ('SI-4','System Monitoring','Monitor the system to detect attacks and indicators of potential attacks and unauthorized connections. NIST SP 800-53 Rev 5 SI-4.','monitoring','detective'),
        ('CM-7','Least Functionality','Configure the system to provide only essential capabilities, prohibiting functions, ports, and protocols not required. NIST SP 800-53 Rev 5 CM-7.','access','preventive'),
        ('SC-7','Boundary Protection','Monitor and control communications at the external boundary and at key internal boundaries. NIST SP 800-53 Rev 5 SC-7.','network','preventive'),
        ('SC-8','Transmission Confidentiality and Integrity','Implement cryptographic mechanisms to prevent unauthorized disclosure and detect changes during transmission. NIST SP 800-53 Rev 5 SC-8.','data','preventive'),
     ]),
]

RESOURCES = [
    dict(name='HR Database', resource_type='database', sensitivity='high', department='HR',
         description='Employee personal data including payroll & PII', required_clearance=3, encryption_required=True),
    dict(name='Finance API', resource_type='api', sensitivity='critical', department='Finance',
         description='Financial transaction processing endpoint', required_clearance=4, encryption_required=True),
    dict(name='Public Web Server', resource_type='server', sensitivity='low', department='IT',
         description='Customer-facing website', required_clearance=1, encryption_required=False),
    dict(name='Source Code Repo', resource_type='repository', sensitivity='high', department='Engineering',
         description='Proprietary application source code', required_clearance=3, encryption_required=True),
    dict(name='Security Logs', resource_type='storage', sensitivity='critical', department='Security',
         description='SIEM log storage - forensic evidence', required_clearance=5, encryption_required=True),
    dict(name='Employee Portal', resource_type='application', sensitivity='medium', department='HR',
         description='Self-service HR portal', required_clearance=2, encryption_required=True),
]

POLICIES = [
    dict(name='Privileged Access Control', rule_type='identity', action='allow', priority=1,
         description='Enforce MFA and device trust for all privileged account access.',
         condition_json='{"require_mfa": true, "min_clearance": 4}',
         frameworks='NIST SP 800-207:ZT-6,ISO/IEC 27001:2022:A.8.2,NIST SP 800-53:IA-2'),
    dict(name='Remote Access with Device Posture', rule_type='network', action='allow', priority=2,
         description='Remote connections must originate from managed, compliant devices.',
         condition_json='{"location": "remote", "device_compliant": true}',
         frameworks='NIST SP 800-207:ZT-2,ISO/IEC 27001:2022:A.8.20,NIST SP 800-53:AC-17'),
    dict(name='Deny Unencrypted Critical Data Access', rule_type='data', action='deny', priority=3,
         description='Block any access to critical resources over non-encrypted channels.',
         condition_json='{"resource_sensitivity": "critical", "encrypted_channel": false}',
         frameworks='NIST CSF 2.0:PR.DS-02,NIST SP 800-53:SC-8,ISO/IEC 27001:2022:A.8.20'),
    dict(name='Least Privilege - Finance Resources', rule_type='access', action='allow', priority=4,
         description='Only Finance department users with clearance >= 4 may access Finance APIs.',
         condition_json='{"department_match": "Finance", "min_clearance": 4}',
         frameworks='NIST SP 800-207:ZT-3,NIST CSF 2.0:PR.AA-05,NIST SP 800-53:AC-6'),
    dict(name='Session Time Limit - High Sensitivity', rule_type='session', action='reauthenticate', priority=5,
         description='High/critical resources require re-authentication after 30 minutes.',
         condition_json='{"resource_sensitivity": ["high", "critical"], "max_session_minutes": 30}',
         frameworks='NIST SP 800-207:ZT-6,ISO/IEC 27001:2022:A.5.17,NIST SP 800-53:AC-12'),
]


def seed_default_data():

    for data in USERS:
        fields = {k: v for k, v in data.items() if k != 'password'}
        user = User.query.filter_by(email=data['email']).first()
        if user:
            for key, value in fields.items():
                setattr(user, key, value)  # keep demo accounts in sync with USERS
        else:
            db.session.add(User(**fields, password_hash=generate_password_hash(data['password'])))

    if not ComplianceFramework.query.first():
        for name, full_name, version, description, authority, url, controls in FRAMEWORKS:
            framework = ComplianceFramework(name=name, full_name=full_name, version=version,
                                            description=description, authority=authority, url=url)
            framework.controls = [
                ComplianceControl(control_id=cid, name=cname, description=desc, category=cat, control_type=ctype)
                for cid, cname, desc, cat, ctype in controls
            ]
            db.session.add(framework)

    if not Resource.query.first():
        db.session.add_all(Resource(**data) for data in RESOURCES)

    if not Policy.query.first():
        db.session.add_all(Policy(**data) for data in POLICIES)

    db.session.commit()
