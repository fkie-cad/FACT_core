from pathlib import Path

import pytest

from helperFunctions.install import REPO_ROOT
from plugins.installer import AbstractPluginInstaller

PROJECT_TABLE = '[project]\nname = "fact-plugin-external"\nversion = "0.1.0"\ndependencies = ["some-package"]\n'
TOOL_TABLE_ONLY = '[tool.ruff]\nline-length = 120\n'
REQUIREMENTS = 'some-package==1.0\n'


def _get_installer(base_path: Path) -> AbstractPluginInstaller:
    installer_class = type('Installer', (AbstractPluginInstaller,), {'base_path': base_path})
    return installer_class()


@pytest.fixture
def installed_files(monkeypatch) -> list[Path]:
    installed = []
    monkeypatch.setattr('plugins.installer.uv_pip_install', installed.append)
    return installed


@pytest.mark.parametrize(
    ('files', 'expected'),
    [
        ({}, []),
        ({'requirements.txt': REQUIREMENTS}, ['requirements.txt']),
        ({'pyproject.toml': PROJECT_TABLE}, ['pyproject.toml']),
        ({'pyproject.toml': TOOL_TABLE_ONLY}, []),
        (
            {'requirements.txt': REQUIREMENTS, 'pyproject.toml': PROJECT_TABLE},
            ['requirements.txt', 'pyproject.toml'],
        ),
    ],
)
def test_install_python_packages_of_external_plugin(tmp_path, installed_files, files, expected):
    for name, content in files.items():
        (tmp_path / name).write_text(content)

    _get_installer(tmp_path).install_python_packages()

    assert installed_files == [tmp_path / name for name in expected]


def test_install_python_packages_skips_workspace_member(installed_files):
    # the dependencies of workspace members are installed from uv.lock with the backend
    plugin_dir = REPO_ROOT / 'src' / 'plugins' / 'analysis' / 'linter'
    assert (plugin_dir / 'pyproject.toml').is_file()

    _get_installer(plugin_dir).install_python_packages()

    assert installed_files == []
