"""Flask route blueprints for LogTrace."""

from routes.analysis_routes import analysis_bp
from routes.main_routes import main_bp
from routes.report_routes import report_bp
from routes.upload_routes import upload_bp

__all__ = ["analysis_bp", "main_bp", "report_bp", "upload_bp"]
