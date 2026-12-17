#!/usr/bin/env python3

import logging
from pathlib import Path

try:
    from helperFunctions.docker import pull_docker_image
    from plugins.installer import AbstractPluginInstaller
except ImportError:
    import sys

    SRC_PATH = Path(__file__).absolute().parent.parent.parent.parent
    sys.path.append(str(SRC_PATH))

    from plugins.installer import AbstractPluginInstaller


class InputVectorsInstaller(AbstractPluginInstaller):
    base_path = Path(__file__).resolve().parent

    def install_docker_images(self) -> None:
        self._build_docker_image('input-vectors:latest', self.base_path)
        pull_docker_image('fkiecad/radare-web-gui')


# Alias for generic use
Installer = InputVectorsInstaller

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    Installer().install()
