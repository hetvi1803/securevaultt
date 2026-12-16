"""SecureVault Flask Application Factory and Entry Point."""

from __future__ import annotations

import os
from flask import Flask, jsonify, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from config import config_by_name
from routes import load_current_user
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.security import security_bp
from routes.vault import vault_bp

csrf = CSRFProtect()


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the SecureVault Flask application."""
    env_name = config_name or os.environ.get("FLASK_ENV", "default")
    cfg_class = config_by_name.get(env_name, config_by_name["default"])

    app = Flask(__name__)
    app.config.from_object(cfg_class)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    csrf.init_app(app)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(vault_bp)
    app.register_blueprint(security_bp)

    @app.before_request
    def _attach_user():
        load_current_user()

    @app.after_request
    def _apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "script-src 'self' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
                "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
                "img-src 'self' data:; "
                "connect-src 'self';"
            ),
        )
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Security token (CSRF) expired or invalid."}), 400
        return (
            render_template(
                "error.html",
                code=400,
                title="Security Verification Failed",
                message="Your form session expired or CSRF token was missing. Please refresh and try again.",
            ),
            400,
        )

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Endpoint not found."}), 404
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The requested SecureVault resource could not be located.",
            ),
            404,
        )

    @app.errorhandler(403)
    def handle_403(_err):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Forbidden."}), 403
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to perform this action.",
            ),
            403,
        )

    @app.errorhandler(500)
    def handle_500(_err):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Internal server error."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Unexpected Server Error",
                message="An unexpected error occurred. No sensitive data was exposed.",
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=app.config.get("DEBUG", True))
