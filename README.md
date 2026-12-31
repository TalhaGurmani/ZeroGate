# ZeroGate: A Zero Trust Access Control Simulator with Multi-Framework Compliance Mapping

**ZeroGate** is a web-based Zero Trust Access Control Simulator developed using Python and Flask. It demonstrates Zero Trust security principles by evaluating access requests through identity verification, device posture assessment, contextual security checks, risk scoring, and policy-based access control.

The system generates access decisions, records simulation activities, and maps security controls across multiple cybersecurity compliance frameworks.

## Project Overview

Traditional access control approaches often rely on predefined trust boundaries. Zero Trust follows a different approach by continuously evaluating access requests based on identity, device security, resource sensitivity, and contextual information.

ZeroGate provides an interactive environment for simulating these principles and understanding how security conditions influence access decisions.

## Key Features

- **User Authentication:** Secure login and registration with password hashing.
- **Zero Trust Evaluation:** Implements seven Zero Trust security checks.
- **Policy-Based Access Control:** Evaluates configurable security policies.
- **Risk Assessment:** Calculates contextual risk scores on a scale of 0 to 10.
- **Access Decisions:** Generates ALLOW, DENY, and REAUTHENTICATE outcomes.
- **Resource Management:** Supports multiple resources with different sensitivity levels.
- **Compliance Mapping:** Maps security controls across four cybersecurity frameworks.
- **Simulation Logging:** Records access requests, decisions, and risk scores.
- **Dashboard:** Displays access statistics, risk information, and compliance progress.
- **Architecture Visualization:** Provides a visual representation of the Zero Trust architecture.
- **PDF Reporting:** Generates downloadable simulation and compliance reports.

## Zero Trust Security Checks

ZeroGate evaluates access requests using seven security checks based on the principles of NIST SP 800-207.

| ID | Security Check | Purpose |
|---|---|---|
| ZT-1 | Resource Access | Identifies and evaluates the requested resource. |
| ZT-2 | Secure Communications | Represents secure communication requirements. |
| ZT-3 | Least Privilege | Evaluates clearance and access permissions. |
| ZT-4 | Dynamic Context | Evaluates identity and contextual conditions. |
| ZT-5 | Device Integrity | Checks device compliance status. |
| ZT-6 | Authentication | Evaluates MFA and session validity. |
| ZT-7 | Security Telemetry | Records contextual security information. |

## Access Decision Mechanism

The policy engine evaluates the results of the security checks, calculates a risk score, and considers active security policies.

The system produces one of three outcomes:

- **ALLOW:** The access request satisfies the required security conditions.
- **DENY:** The request violates critical security requirements or a deny policy.
- **REAUTHENTICATE:** Additional authentication or verification is required.

## Compliance Framework Mapping

ZeroGate maps security controls across the following frameworks:

1. NIST SP 800-207 – Zero Trust Architecture
2. ISO/IEC 27001:2022 – Information Security Management
3. NIST Cybersecurity Framework 2.0
4. NIST SP 800-53 Revision 5 – Security and Privacy Controls

The project includes predefined mappings covering **53 security controls** across these four frameworks.

*Note: Compliance coverage represents the implementation status recorded within the simulator. It does not constitute an independent organizational compliance audit.*

## System Architecture

The application follows a modular Flask architecture.

```text
ZeroGate/
│
├── app.py
├── extensions.py
├── models.py
├── seed.py
├── policy_engine.py
├── report_pdf.py
│
├── routes/
│   ├── auth.py
│   ├── dashboard.py
│   ├── simulation.py
│   ├── policies.py
│   ├── compliance.py
│   ├── reports.py
│   └── topology.py
│
├── templates/
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── requirements.txt
├── .env.example
└── .gitignore
```

### Main Components

| Component | Responsibility |
|---|---|
| `app.py` | Initializes and runs the Flask application. |
| `models.py` | Defines database models and relationships. |
| `extensions.py` | Initializes database and authentication extensions. |
| `seed.py` | Populates the database with initial project data. |
| `policy_engine.py` | Performs security checks, risk assessment, and access decisions. |
| `report
