import json
from datetime import datetime

from flask_login import UserMixin
from sqlalchemy import func

from extensions import db


class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(50), default='analyst')
    department = db.Column(db.String(100), default='IT')
    clearance_level = db.Column(db.Integer, default=1)  # 1 (lowest) to 5 (highest)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)


class Resource(db.Model):
    __tablename__ = 'resources'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    resource_type = db.Column(db.String(50))
    sensitivity = db.Column(db.String(20))  # low, medium, high, critical
    department = db.Column(db.String(100))
    description = db.Column(db.Text)
    required_clearance = db.Column(db.Integer, default=1)
    encryption_required = db.Column(db.Boolean, default=False)
    mfa_required = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)


class Policy(db.Model):
    __tablename__ = 'policies'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    rule_type = db.Column(db.String(50))  # identity, access, network, data, session
    condition_json = db.Column(db.Text)
    action = db.Column(db.String(50))     # allow, deny, reauthenticate
    frameworks = db.Column(db.Text)       # comma-separated "framework:control" references
    priority = db.Column(db.Integer, default=10)
    is_active = db.Column(db.Boolean, default=True)

    @property
    def conditions(self):
        try:
            return json.loads(self.condition_json)
        except (TypeError, ValueError):
            return {}

    @property
    def framework_list(self):
        return [f.strip() for f in self.frameworks.split(',')] if self.frameworks else []


class ComplianceFramework(db.Model):
    __tablename__ = 'compliance_frameworks'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    full_name = db.Column(db.String(300))
    version = db.Column(db.String(50))
    description = db.Column(db.Text)
    authority = db.Column(db.String(200))
    url = db.Column(db.String(500))
    controls = db.relationship('ComplianceControl', backref='framework', lazy=True)

    @property
    def implemented_count(self):
        return sum(1 for c in self.controls if c.is_implemented)

    @property
    def coverage_pct(self):
        total = len(self.controls)
        return round(self.implemented_count / total * 100, 1) if total else 0.0


class ComplianceControl(db.Model):
    __tablename__ = 'compliance_controls'

    id = db.Column(db.Integer, primary_key=True)
    framework_id = db.Column(db.Integer, db.ForeignKey('compliance_frameworks.id'), nullable=False)
    control_id = db.Column(db.String(50), nullable=False)  # e.g. AC-2, A.5.15, ZT-3
    name = db.Column(db.String(300), nullable=False)
    description = db.Column(db.Text)
    category = db.Column(db.String(50))      # identity, access, network, data, monitoring, governance
    control_type = db.Column(db.String(50))  # preventive, detective
    is_implemented = db.Column(db.Boolean, default=False)
    implementation_notes = db.Column(db.Text)


class SimulationLog(db.Model):
    __tablename__ = 'simulation_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    subject_name = db.Column(db.String(200))
    subject_role = db.Column(db.String(100))
    subject_clearance = db.Column(db.Integer)
    subject_department = db.Column(db.String(100))
    resource_id = db.Column(db.Integer, db.ForeignKey('resources.id'))
    resource_name = db.Column(db.String(200))
    request_context = db.Column(db.Text)       # JSON
    decision = db.Column(db.String(20))        # ALLOW, DENY, REAUTHENTICATE
    decision_reason = db.Column(db.Text)       # JSON list
    policies_evaluated = db.Column(db.Text)    # JSON list
    zt_tenets_checked = db.Column(db.Text)     # JSON
    compliance_flags = db.Column(db.Text)      # JSON
    risk_score = db.Column(db.Float, default=0.0)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship('User', backref='simulation_logs')
    resource = db.relationship('Resource')

    @staticmethod
    def decision_counts():
        """Number of logged simulations per decision."""
        rows = db.session.query(SimulationLog.decision, func.count()).group_by(SimulationLog.decision).all()
        counts = dict(rows)
        return {d: counts.get(d, 0) for d in ('ALLOW', 'DENY', 'REAUTHENTICATE')}

    @staticmethod
    def average_risk():
        return db.session.query(func.avg(SimulationLog.risk_score)).scalar() or 0.0
