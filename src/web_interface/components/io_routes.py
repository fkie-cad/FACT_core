from __future__ import annotations

import json
import logging
from http import HTTPStatus
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from flask import Response, make_response, render_template, request, url_for
from werkzeug.exceptions import BadRequestKeyError

import config
from helperFunctions import magic
from helperFunctions.database import get_shared_session
from helperFunctions.pdf import build_pdf_report
from helperFunctions.task_conversion import convert_analysis_task_to_fw_obj, create_analysis_task
from helperFunctions.uid import create_uid
from install.frontend import R2_WASM_PATH, R2_WASM_VERSION, STATIC_WEB_DIR
from web_interface.components.component_base import GET, POST, AppRoute, ComponentBase
from web_interface.disassembly import get_raw_defaults, sort_by_file_count
from web_interface.security.decorator import roles_accepted
from web_interface.security.privileges import PRIVILEGES

if TYPE_CHECKING:
    from objects.file import FileObject


class IORoutes(ComponentBase):
    # ---- upload

    @roles_accepted(*PRIVILEGES['submit_analysis'])
    @AppRoute('/upload', POST)
    def post_upload(self) -> str:
        try:
            file_contents = request.files['file'].read()
            uid = create_uid(file_contents)
            analysis_task = create_analysis_task(request, uid)
        except BadRequestKeyError as error:
            # we don't want this to fail silently; we want to know what's wrong with the request
            logging.warning(f'Received invalid upload request: Key {KeyError.__str__(error)} is missing!')
            raise
        fw = convert_analysis_task_to_fw_obj(analysis_task)
        success = self.intercom.store_file(file_contents, uid)
        if not success:
            return render_template('error.html', message='Error: Storing the uploaded file failed.')
        self.intercom.add_analysis_task(fw)
        return render_template('upload/upload_successful.html', uid=analysis_task['uid'])

    @roles_accepted(*PRIVILEGES['submit_analysis'])
    @AppRoute('/upload', GET)
    def get_upload(self) -> str:
        with get_shared_session(self.db.frontend) as frontend_db:
            device_class_list = frontend_db.get_device_class_list()
            vendor_list = frontend_db.get_vendor_list()
            device_name_dict = frontend_db.get_device_name_dict()
        analysis_plugins = {
            k: t[:3] for k, t in self.intercom.get_available_analysis_plugins().items() if k != 'unpacker'
        }
        return render_template(
            'upload/upload.html',
            device_classes=device_class_list,
            vendors=vendor_list,
            analysis_presets=list(config.frontend.analysis_preset),
            device_names=json.dumps(device_name_dict, sort_keys=True),
            analysis_plugin_dict=analysis_plugins,
            selected_preset='default',
        )

    # ---- file download

    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/download/<uid>', GET)
    def download_binary(self, uid: str) -> tuple[str, int] | Response:
        return self._prepare_file_download(uid)

    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/tar-download/<uid>', GET)
    def download_tar(self, uid: str) -> tuple[str, int] | Response:
        return self._prepare_file_download(uid, packed=True)

    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/recursive-tar-download/<uid>', GET)
    def download_recursive_tar(self, uid: str) -> tuple[str, int] | Response:
        return self._prepare_file_download(uid, packed=True, recursive=True)

    def _prepare_file_download(
        self, uid: str, packed: bool = False, recursive: bool = False
    ) -> tuple[str, int] | Response:
        # error pages need an error status: the disassembly viewer fetches files from here
        with get_shared_session(self.db.frontend) as frontend_db:
            if not (frontend_db.exists(uid)):
                return render_template('uid_not_found.html', uid=uid), HTTPStatus.NOT_FOUND
            if packed and recursive and not frontend_db.is_firmware(uid):
                message = 'Recursive tar download is only available for firmware'
                return render_template('error.html', message=message), HTTPStatus.BAD_REQUEST
            file_name = frontend_db.get_file_name(uid)

        if packed:
            file_name = f'{file_name}.tar.gz'
            if recursive:
                contents = self.intercom.get_recursively_repacked_file(uid)
            else:
                contents = self.intercom.get_repacked_file(uid)
        else:
            contents = self.intercom.get_file_contents(uid)
        if contents is None:
            return render_template('error.html', message='timeout'), HTTPStatus.GATEWAY_TIMEOUT
        if contents == b'':
            return render_template('error.html', message='file not found'), HTTPStatus.NOT_FOUND

        response = make_response(contents)
        response.headers['Content-Disposition'] = f'attachment; filename={file_name}'
        response.headers['Content-Type'] = 'application/gzip' if packed else self._get_file_download_mime(contents, uid)
        return response

    # ---- disassembly viewer (radare2 runs in the browser on the downloaded file: needs the download privilege)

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
            r2_version=R2_WASM_VERSION,
            wasm_url=url_for('static', filename=R2_WASM_PATH.relative_to(STATIC_WEB_DIR).as_posix()),
            file_url=url_for('download_binary', uid=uid),
            raw_defaults=self._get_raw_defaults(file_object),
        )

    def _get_raw_defaults(self, file_object: FileObject) -> dict | None:
        """
        Defaults for mapping the file as raw blob: from the cpu_architecture result of the file or, as raw blobs
        rarely have one, from the most common one in its firmware.
        """
        analysis = self.db.frontend.get_analysis(file_object.uid, 'cpu_architecture') or {}
        architectures = analysis.get('result', {}).get('architectures', [])
        if defaults := get_raw_defaults(entry['value'] for entry in architectures):
            return {**defaults, 'from_firmware': False}
        for root_uid in sorted(file_object.parent_firmware_uids):
            root = self.db.frontend.get_object(root_uid, analysis_filter=['cpu_architecture'])
            summary = self.db.frontend.get_summary(root, 'cpu_architecture') if root else None
            if defaults := get_raw_defaults(sort_by_file_count(summary or {})):
                return {**defaults, 'from_firmware': True}
        return None

    def _get_file_download_mime(self, binary: bytes, uid: str) -> str:
        type_analysis = self.db.frontend.get_analysis(uid, 'file_type')
        mime = type_analysis.get('mime') if type_analysis is not None else None
        return mime or magic.from_buffer(binary, mime=True)

    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/ida-download/<compare_id>', GET)
    def download_ida_file(self, compare_id: str) -> Response | str:
        # FixMe: IDA comparison plugin must not add binary strings to the result (not JSON compatible)
        result = self.db.comparison.get_comparison_result(compare_id)
        if result is None:
            return render_template('error.html', message=f'Comparison with ID {compare_id} not found')
        binary = result['plugins']['Ida_Diff_Highlighting']['idb_binary']
        response = make_response(binary)
        response.headers['Content-Disposition'] = f'attachment; filename={compare_id[:8]}.idb'
        return response

    @roles_accepted(*PRIVILEGES['download'])
    @AppRoute('/pdf-download/<uid>', GET)
    def download_pdf_report(self, uid: str) -> str:
        with get_shared_session(self.db.frontend) as frontend_db:
            object_exists = frontend_db.exists(uid)
            if not object_exists:
                return render_template('uid_not_found.html', uid=uid)

            firmware = frontend_db.get_complete_object_including_all_summaries(uid)

        try:
            with TemporaryDirectory(dir=config.frontend.docker_mount_base_dir) as folder:
                pdf_path = build_pdf_report(firmware, Path(folder))
                binary = pdf_path.read_bytes()
        except RuntimeError as error:
            return render_template('error.html', message=str(error))

        response = make_response(binary)
        response.headers['Content-Disposition'] = f'attachment; filename={pdf_path.name}'

        return response
