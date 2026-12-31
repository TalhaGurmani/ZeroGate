import os

from dotenv import load_dotenv
from flask import Flask

from extensions import db, login_manager
from models import User
from seed import seed_default_data

load_dotenv()


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def create_app():
    app = Flask(__name__)
    app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-only-change-me')
    app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///zt_simulator.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    db.init_app(app)
    login_manager.init_app(app)

    from routes.auth import auth_bp
    from routes.compliance import compliance_bp
    from routes.dashboard import dashboard_bp
    from routes.policies import policies_bp
    from routes.reports import reports_bp
    from routes.simulation import simulation_bp
    from routes.topology import topology_bp

    for blueprint in (auth_bp, dashboard_bp, policies_bp, simulation_bp,
                      compliance_bp, reports_bp, topology_bp):
        app.register_blueprint(blueprint)

    with app.app_context():
        db.create_all()
        seed_default_data()

    return app


if __name__ == '__main__':
    create_app().run(debug=os.getenv('FLASK_DEBUG') == '1', host='127.0.0.1', port=5000)
