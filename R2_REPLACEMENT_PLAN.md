# Plan: replace the radare2 web UI integration with an in-browser r2 (WASM) viewer

This file tracks the work on the `r2-replacement` branch.
It is deleted in the last commit before the final PR to `master`.

## Background

The current "View in radare" integration starts r2 instances with their HTTP web UI in a separate
container (`fkiecad/radare-web-gui`, built from `fact_radare_viewer` and `docker-radare-web-gui`)
and redirects the browser to them. It depends on the unmaintained r2webui, exposes unauthenticated
r2 HTTP servers (including command execution) and is effectively broken on current r2 versions.

The replacement is a read-only disassembly viewer inside the FACT UI. The official radare2
`wasi-api` WebAssembly build (an upstream release artifact since r2 5.9.6) runs in a Web Worker in
the user's browser on files the user can already download. Scope: jump to addresses reported by
analysis plugins (e.g. cwe_checker), follow calls/jumps, show xrefs-to and strings; raw blobs with
a user-supplied architecture/base address. Out of scope: running r2 commands, patching, debugging,
decompiling.

## Process

- All work is collected on `r2-replacement`; each chunk below is one PR onto it (≤ 500 reviewed
  lines, vendored/downloaded files excluded).
- Once all chunks are merged, one atomic PR `r2-replacement` → `master`.

## Analysis defaults

- Files with loader information ≤ 4 MB: `aa; aac; aar`, button for full analysis (`aaa`).
- Larger than 4 MB: `aa; aac`, buttons for `aar` and `aaa`.
- Raw blobs: `af @ <entries>; aac; aar`, optional prelude search (`aap`).

## Chunks

1. Remove the legacy integration: route, button and JS, `--no-radare`/`-R` flags, compose and nginx
   files, docker install step, nginx `/radare/` location, tests, docs. Keep accepting `radare2-url`
   in the config (ignored, with a deprecation warning), as `Frontend` uses `extra='forbid'`.
2. r2 runtime: pinned `radare2-<ver>-wasi-api` download (version + sha256) in `install/frontend.py`,
   following the bun installation pattern; `@bjorn3/browser_wasi_shim` via bun; cache headers;
   pytest contract test running the wasm via `wasmtime` and checking the JSON fields we use.
3. Web Worker and JS client: fetch via `/download/<uid>`; open, map and analyse; JSON command API;
   progress reporting; analysis levels.
4. Viewer core: `/disassembly/<uid>?addr=…` with function list, listing, followable targets,
   back/previous/next and go-to.
5. Viewer references: xrefs-to panel, strings tab, filter.
6. Entry points: "Disassembly" button on the analysis page; structured cwe_checker addresses with
   "view at" links.
7. Raw blobs: mapping form pre-filled from `cpu_architecture`, executable mapping, defaults above.
8. Docs (INSTALL.md, about/changelog, wiki), delete this file, open the final PR. Afterwards archive
   `fact_radare_viewer` and `docker-radare-web-gui`.

## Status

- [x] 1 Remove legacy integration
- [ ] 2 r2 runtime
- [ ] 3 Worker and client
- [ ] 4 Viewer core
- [ ] 5 Viewer references
- [ ] 6 Entry points
- [ ] 7 Raw blobs
- [ ] 8 Docs and final PR
