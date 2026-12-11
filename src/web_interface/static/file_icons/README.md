# File tree icons

The icons in this directory are taken from the [Papirus icon theme](https://github.com/PapirusDevelopmentTeam/papirus-icon-theme)
(release `20260801`, `Papirus/24x24`).

Copyright (C) Papirus Development Team (see their
[AUTHORS](https://github.com/PapirusDevelopmentTeam/papirus-icon-theme/blob/20260801/AUTHORS)).
The icons are licensed under the GNU General Public License, version 3 only (GPL-3.0-only), without any warranty; see
the [`LICENSE`](../../../../LICENSE) file of FACT. Every logo in the icons is owned by the respective trademark holder.

In December 2026, a subset of the icons was selected for FACT and some icons were renamed; the icons themselves are
unchanged.

## Selection

The file tree finds the icon for a MIME type by its file name in `mimetypes/` (see
`src/web_interface/file_tree/file_tree.py`). Only icons the file tree can show are included:

- icons named after a MIME type that libmagic (the magic files of `file` 5.41 and later) or FACT's own magic files in
  `src/bin` can output (`type/subtype` → `type-subtype.svg`),
- icons referenced in `file_tree.py`,
- icons for text files guessed from the file extension (the first of `text-<ext>`, `text-x-<ext>`,
  `application-<ext>` and `application-x-<ext>` that exists) if `<ext>` is the extension of a text format in the
  freedesktop.org shared MIME database.

Not included are icons that look the same as the icon the file tree shows without them (e.g. `image-x-generic.svg`
for `image/png`), icons for file types FACT does not store (device files, FIFOs, sockets) and icons for formats of
game consoles, retro computers and desktop applications that are unlikely in firmware.

Icons with identical content are symbolic links to one of them. These icons are taken from other Papirus folders:

| Papirus (`Papirus/24x24/...`)      | Here                          |
|------------------------------------|-------------------------------|
| `devices/audio-card.svg`           | `firmware.svg`                |
| `devices/media-floppy.svg`         | `filesystem.svg`              |
| `places/folder-brown.svg`          | `folder.svg`                  |
| `status/dialog-error.svg`          | `not_analyzed.svg`            |
| `emblems/emblem-symbolic-link.svg` | `mimetypes/inode-symlink.svg` |
| `apps/tux.svg`                     | `linux.svg`                   |
