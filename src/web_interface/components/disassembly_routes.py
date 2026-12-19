from __future__ import annotations

from http import HTTPStatus

from flask import render_template, url_for

from install.frontend import R2_WASM_PATH, STATIC_WEB_DIR
from web_interface.components.component_base import GET, AppRoute, ComponentBase
from web_interface.security.decorator import roles_accepted
from web_interface.security.privileges import PRIVILEGES


class DisassemblyRoutes(ComponentBase):
    # radare2 runs in the browser on the downloaded file: the viewer needs the download privilege
    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/disassembly/<uid>', GET)
    def show_disassembly(self, uid: str) -> str | tuple[str, int]:
        file_object = self.db.frontend.get_object(uid, analysis_filter=[])
        if file_object is None:
            return render_template('uid_not_found.html', uid=uid), HTTPStatus.NOT_FOUND
        return render_template(
            'disassembly.html',
            uid=uid,
            file_name=file_object.file_name,
            wasm_url=url_for('static', filename=R2_WASM_PATH.relative_to(STATIC_WEB_DIR).as_posix()),
            file_url=url_for('download_binary', uid=uid),
        )
