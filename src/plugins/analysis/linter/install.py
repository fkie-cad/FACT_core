#!/usr/bin/env python3


import logging
from pathlib import Path

try:
    from helperFunctions.docker import pull_docker_image
    from helperFunctions.install import run_cmd_with_logging
    from plugins.installer import AbstractPluginInstaller
except ImportError:
    import sys

    SRC_PATH = Path(__file__).absolute().parent.parent.parent.parent
    sys.path.append(str(SRC_PATH))

    from helperFunctions.docker import pull_docker_image
    from helperFunctions.install import run_cmd_with_logging
    from plugins.installer import AbstractPluginInstaller


class LinterInstaller(AbstractPluginInstaller):
    base_path = Path(__file__).resolve().parent

    def install_other_packages(self) -> None:
        run_cmd_with_logging('sudo luarocks install argparse')
        run_cmd_with_logging('sudo luarocks install luacheck')
        run_cmd_with_logging('sudo luarocks install luafilesystem')

    def install_docker_images(self) -> None:
        for image in (
            'crazymax/linguist',
            'cytopia/eslint',
            'ghcr.io/phpstan/phpstan',
            'pipelinecomponents/rubocop',
        ):
            pull_docker_image(image)


# Alias for generic use
Installer = LinterInstaller

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    Installer().install()
