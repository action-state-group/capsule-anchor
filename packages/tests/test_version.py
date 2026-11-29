"""The served API version is the installed package's version."""
from importlib.metadata import version

from capsule_anchor.app import create_app


def test_openapi_version_is_the_package_version():
    assert create_app().openapi()["info"]["version"] == version("capsule-anchor")
