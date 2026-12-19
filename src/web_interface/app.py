import mimetypes
import os

from flask import Flask
from flask_security import uia_username_mapper

import config

# browsers need this type for `WebAssembly.instantiateStreaming()`: don't depend on the system's mime.types
mimetypes.add_type('application/wasm', '.wasm')
# static files with the version in their path never change
VERSIONED_STATIC_DIRS = ('r2/',)
ONE_YEAR = 365 * 24 * 60 * 60


class ExtendedAutoEscapeFlask(Flask):
    AUTOESCAPE_EXTENSIONS = (
        '.j2',
        '.jhtml',
        '.jinja',
        '.jinja2',
    )

    def select_jinja_autoescape(self, filename: str) -> bool:
        if filename and filename.endswith(self.AUTOESCAPE_EXTENSIONS):
            return True
        return super().select_jinja_autoescape(filename)

    def get_send_file_max_age(self, filename: str | None) -> int | None:
        if filename and filename.startswith(VERSIONED_STATIC_DIRS):
            return ONE_YEAR
        return super().get_send_file_max_age(filename)


def create_app() -> Flask:
    app = ExtendedAutoEscapeFlask(__name__)
    app.config.from_object(__name__)
    app.config['SECRET_KEY'] = os.urandom(24)
    _add_config_to_app(app)
    return app


def _add_config_to_app(app: Flask) -> None:
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SECURITY_PASSWORD_SALT'] = config.frontend.authentication.password_salt.encode()
    app.config['SQLALCHEMY_DATABASE_URI'] = config.frontend.authentication.user_database
    # FIXME fix redirect loop here
    app.config['SECURITY_UNAUTHORIZED_VIEW'] = '/login'
    app.config['LOGIN_DISABLED'] = not config.frontend.authentication.enabled

    # rename session cookie to fix user session problems with other flask apps running on the same system
    app.config['SESSION_COOKIE_NAME'] = 'FACT_session_cookie'

    # As we want to use ONLY usernames and no emails but email is hardcoded in
    # flask-security we change the validation mapper of 'email'.
    # Note that from the perspective of flask-security we still use emails.
    # This means that we do not want to enable SECURITY_USERNAME_ENABLE
    app.config['SECURITY_USER_IDENTITY_ATTRIBUTES'] = [
        {'email': {'mapper': uia_username_mapper, 'case_insensitive': True}}
    ]
