import hashlib
import logging
import os
import platform
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from contextlib import suppress
from pathlib import Path
from subprocess import PIPE, STDOUT

import distro

import config
from helperFunctions.install import (
    InstallationError,
    OperateInDirectory,
    apt_install_packages,
    dnf_install_packages,
    install_pip_packages,
    is_virtualenv,
    read_package_list_from_file,
    run_cmd_with_logging,
)
from storage.graphql.util import get_env

DEFAULT_CERT = '.\n.\n.\n.\n.\nexample.com\n.\n\n\n'
INSTALL_DIR = Path(__file__).resolve().parent
PIP_DEPENDENCIES = INSTALL_DIR / 'requirements_frontend.txt'
STATIC_WEB_DIR = INSTALL_DIR.parent / 'web_interface' / 'static'
BUN_VERSION_FILE = INSTALL_DIR / 'bun-version.txt'
BUN_INSTALL_DIR = Path(__file__).resolve().parent.parent / 'bin'
BUN_BINARY = BUN_INSTALL_DIR / 'bun'
CONFIG_DIR = INSTALL_DIR.parent / 'config'
MIME_ICON_DIR = STATIC_WEB_DIR / 'file_icons'
ICON_THEME_INSTALL_PATH = Path('/usr/share/icons/Papirus/24x24')
BUN_SHA256 = {
    'x86_64': '3e730528d89775f03f87f05c06787c4df4099d0a37f3f252e7b829cb23816e18',
    'aarch64': 'efa9813da5ed72423bf847f916e8d2c47c0d776add972354026a75e10da9aa21',
}
# radare2 WebAssembly build (wasi-api) for the in-browser disassembly viewer. The JSON output of r2 changes between
# versions: when updating, run the contract test (test_radare2_wasm.py) and adjust the JS client if necessary.
R2_WASM_VERSION = '6.2.6'
R2_WASM_SHA256 = '03b28b9dd8ee157d9bc841d238ae71d31b2f4502ddaa5c7d8d6f35af8906b05f'
# the version is part of the path so that browsers can cache the file indefinitely
R2_WASM_PATH = STATIC_WEB_DIR / 'r2' / R2_WASM_VERSION / 'radare2.wasm'


def execute_commands_and_raise_on_return_code(commands: list[str], error: str | None = None) -> None:
    for command in commands:
        bad_return = error or f'execute {command}'
        cmd_process = subprocess.run(command, shell=True, stdout=PIPE, stderr=STDOUT, text=True, check=False)  # noqa: S602
        if cmd_process.returncode != 0:
            raise InstallationError(f'Failed to {bad_return}\n{cmd_process.stdout}')


def _create_directory_for_authentication() -> None:
    logging.info('Creating directory for authentication')

    dburi = config.frontend.authentication.user_database

    factauthdir = '/'.join(dburi.split('/')[:-1])[10:]  # FIXME this should be beautified with pathlib

    mkdir_process = subprocess.run(  # noqa: S602
        f'sudo mkdir -p --mode=0744 {factauthdir}', shell=True, stdout=PIPE, stderr=STDOUT, text=True, check=False
    )
    chown_process = subprocess.run(  # noqa: S602
        f'sudo chown {os.getuid()}:{os.getgid()} {factauthdir}',
        shell=True,
        stdout=PIPE,
        stderr=STDOUT,
        text=True,
        check=False,
    )

    if not all(return_code == 0 for return_code in [mkdir_process.returncode, chown_process.returncode]):
        raise InstallationError(
            'Error in creating directory for authentication database.\n{}'.format(
                '\n'.join((mkdir_process.stdout, mkdir_process.stdout))
            )
        )


def _install_nginx() -> None:
    if distro.id() != 'fedora':
        apt_install_packages('nginx')
    else:
        dnf_install_packages('nginx')
    _generate_and_install_certificate()
    _configure_nginx()
    if distro.id() == 'fedora':
        execute_commands_and_raise_on_return_code(
            [
                'sudo restorecon -v /etc/nginx/fact.*',
                'sudo semanage fcontext -at httpd_log_t "/var/log/fact(/.*)?" || true',
                'sudo restorecon -v -R /var/log/fact',
            ],
            error='restore selinux context',
        )
    if not Path('/run/nginx.pid').exists():
        proc = subprocess.run('sudo service nginx restart', shell=True, capture_output=True, text=True, check=False)  # noqa: S602, S607
        if proc.returncode != 0:
            raise InstallationError(f'Failed to start nginx\n{proc.stderr}')
    nginx_process = subprocess.run('sudo nginx -s reload', shell=True, capture_output=True, text=True, check=False)  # noqa: S602, S607
    if nginx_process.returncode != 0:
        raise InstallationError(f'Failed to start nginx\n{nginx_process.stderr}')


def _generate_and_install_certificate() -> None:
    logging.info('Generating self-signed certificate')
    execute_commands_and_raise_on_return_code(
        [
            'openssl genrsa -out fact.key 4096',
            f'echo "{DEFAULT_CERT}" | openssl req -new -key fact.key -out fact.csr',
            'openssl x509 -req -days 730 -in fact.csr -signkey fact.key -out fact.crt',
            'sudo mv fact.key fact.csr fact.crt /etc/nginx',
        ],
        error='generate SSL certificate',
    )


def _configure_nginx() -> None:
    logging.info('Configuring nginx')
    with OperateInDirectory(CONFIG_DIR):
        execute_commands_and_raise_on_return_code(
            [
                'sudo cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak',
                'sudo rm /etc/nginx/nginx.conf',
                # copy is better on redhat to respect selinux context
                'sudo install -m 644 $PWD/nginx.conf /etc/nginx/nginx.conf',
                '(sudo mkdir /etc/nginx/error || true)',
                '(cd ../web_interface/templates/ '
                '&& sudo ln -s $PWD/maintenance.html /etc/nginx/error/maintenance.html) || true',
            ],
            error='configure nginx',
        )


def _install_docker_images() -> None:
    # pull pdf report container
    logging.info('Pulling pdf report container')
    docker_process = subprocess.run(  # noqa: S602
        f'docker pull {config.frontend.pdf_report_image}',
        shell=True,
        stdout=PIPE,
        stderr=STDOUT,
        text=True,
        check=False,
    )
    if docker_process.returncode != 0:
        raise InstallationError(f'Failed to pull pdf report container:\n{docker_process.stdout}')


def _copy_mime_icons() -> None:
    # copy mime icons to the static folder so that they can be used by the web server
    for source, target in [
        ('mimetypes', 'mimetypes'),
        ('devices/audio-card.svg', 'firmware.svg'),
        ('devices/media-floppy.svg', 'filesystem.svg'),
        ('places/folder-brown.svg', 'folder.svg'),
        ('status/dialog-error.svg', 'not_analyzed.svg'),
        ('emblems/emblem-symbolic-link.svg', 'mimetypes/inode-symlink.svg'),
        ('apps/tux.svg', 'linux.svg'),
    ]:
        run_cmd_with_logging(f'cp -rL {ICON_THEME_INSTALL_PATH / source} {MIME_ICON_DIR / target}')


def _extract_file_from_zip(url: str, expected_sha256: str, file_name: str, target: Path) -> None:
    """
    Download the zip archive from `url`, verify its checksum and extract the file named `file_name` to `target`.
    The file is written to a temporary file first so that `target` is never left incomplete.
    """
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / 'download.zip'
        urllib.request.urlretrieve(url, zip_path)  # noqa: S310

        sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        if sha256.lower() != expected_sha256.lower():
            raise InstallationError(f'SHA256 checksum mismatch for {url}')

        with zipfile.ZipFile(zip_path) as archive:
            file = next(name for name in archive.namelist() if Path(name).name == file_name)
            tmp_target = target.with_name(f'{target.name}.part')
            with archive.open(file) as source, tmp_target.open('wb') as output:
                shutil.copyfileobj(source, output)
            tmp_target.replace(target)


def extract_bun_bin(version: str, expected_sha256: str, asset: str) -> None:
    url = f'https://github.com/oven-sh/bun/releases/download/bun-v{version}/{asset}.zip'
    _extract_file_from_zip(url, expected_sha256, 'bun', BUN_BINARY)
    BUN_BINARY.chmod(0o755)


def _install_bun() -> None:
    logging.info('Installing bun')
    bun_version = BUN_VERSION_FILE.read_text(encoding='utf-8').strip()

    arch = platform.machine()

    asset = {
        'x86_64': 'bun-linux-x64',
        'aarch64': 'bun-linux-aarch64',
    }.get(arch)

    if not asset:
        raise InstallationError(f'Unsupported architecture: {arch}')

    if not BUN_BINARY.exists():
        extract_bun_bin(
            version=bun_version,
            expected_sha256=BUN_SHA256[arch],
            asset=asset,
        )

    run_cmd_with_logging(
        f'{BUN_BINARY} install --frozen-lockfile',
        cwd=STATIC_WEB_DIR,
    )


def _install_radare2_wasm() -> None:
    if R2_WASM_PATH.is_file():
        return
    logging.info(f'Installing radare2 {R2_WASM_VERSION} (WebAssembly)')
    url = (
        f'https://github.com/radareorg/radare2/releases/download/{R2_WASM_VERSION}/'
        f'radare2-{R2_WASM_VERSION}-wasi-api.zip'
    )
    _extract_file_from_zip(url, R2_WASM_SHA256, 'radare2.wasm', R2_WASM_PATH)
    # remove other (outdated) versions
    for path in R2_WASM_PATH.parent.parent.iterdir():
        if path.is_dir() and path != R2_WASM_PATH.parent:
            shutil.rmtree(path)


def _init_hasura() -> None:
    with OperateInDirectory(INSTALL_DIR.parent / 'storage' / 'graphql' / 'hasura'):
        run_cmd_with_logging('docker compose up -d', env=get_env())
        run_cmd_with_logging('python3 init_hasura.py')


def main(skip_docker: bool, nginx: bool, skip_hasura: bool) -> int:
    if distro.id() != 'fedora':
        pkgs = read_package_list_from_file(INSTALL_DIR / 'apt-pkgs-frontend.txt')
        apt_install_packages(*pkgs)
    else:
        pkgs = read_package_list_from_file(INSTALL_DIR / 'dnf-pkgs-frontend.txt')
        dnf_install_packages(*pkgs)

    # flask-security is not maintained anymore and replaced by flask-security-too.
    # Since python package naming conflicts are not resolved automatically, we remove flask-security manually.
    pip = 'pip' if is_virtualenv() else 'sudo -EH pip3'
    run_cmd_with_logging(f'{pip} uninstall -y flask-security')

    install_pip_packages(PIP_DEPENDENCIES)

    _install_bun()
    _install_radare2_wasm()

    # create user database
    _create_directory_for_authentication()

    if nginx:
        _install_nginx()

    if not skip_docker:
        _install_docker_images()

    if not skip_hasura:
        _init_hasura()

    if not MIME_ICON_DIR.is_dir():
        MIME_ICON_DIR.mkdir()
        _copy_mime_icons()

    with OperateInDirectory(INSTALL_DIR.parent.parent):
        with suppress(FileNotFoundError):
            Path('start_fact_frontend').unlink()
        Path('start_fact_frontend').symlink_to('src/start_fact_frontend.py')

    return 0
