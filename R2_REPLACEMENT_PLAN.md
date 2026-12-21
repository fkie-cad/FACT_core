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
- Build CI only runs automatically for PRs onto `master`: start it per chunk branch via
  `workflow_dispatch` (pre-commit runs on every PR and lints all changed files with the full ruff
  rule set, so pre-existing findings in touched files are fixed in a separate `chore` commit).
- Bot commits are authored as `fact-agent <366909553+fact-agent@users.noreply.github.com>`; the
  account's real address is rejected by GitHub's email privacy push protection.

## Analysis defaults

- Files with loader information ≤ 4 MB: `aa; aac; aar`, button for full analysis (`aaa`).
- Larger than 4 MB: `aa; aac`, buttons for `aar` and `aaa`.
- Raw blobs: `af @ <entries>; aac; aar`, optional prelude search (`aap`).

## Evaluation notes (r2 6.2.6, December 2026)

- Build: `radare2-<ver>-wasi-api.zip` from the radare2 GitHub releases contains one `radare2.wasm`
  (47 MB, 19 MB gzipped). It is a WASI reactor: call `_initialize` (or the shim's `initialize`),
  then `r_core_new()`; commands go through `r_core_cmd_str(core, cstr)`, strings are passed with
  the exported `malloc`/`free` and read as NUL-terminated UTF-8 from `memory`. Only
  `wasi_snapshot_preview1` imports are needed. Released with every r2 version since 5.9.6 (except
  6.2.4); plain `wasi.zip` builds since 2021; self-build fallback: `sys/wasi.sh`.
- Browser: `@bjorn3/browser_wasi_shim` 0.4.2 (MIT/Apache-2.0) with the file as an in-memory
  `File` in a `PreopenDirectory('/work', …)`, then `o /work/<name>`. Not used: `radareorg/r2web`
  (single-maintainer terminal UI with heavy dependencies) and the `wasi-browser` build (CLI
  oriented, needs extra `r2.*` imports). Rizin ships no WASM artifacts.
- Results match native r2 6.2.6 (function counts, `pdfj`, `axtj`). `aaa` timings (Chromium /
  Node / native): MIPS static 676 KB 2.1 / 2.4 / 2.7 s; busybox x86-64 2 MB 6.9 / 7.9 / 12.0 s;
  python3 x86-64 8 MB 13.3 / 15.1 / 21.5 s. Module load and init ≈ 0.2 s. Wasm memory ≈ 25× the
  file size (187 MiB for 8 MB). Analysis blocks its thread → run r2 in a Web Worker.
- Raw blobs: `o /work/<name> <base>`, `e asm.arch=…`, `e asm.bits=…`, then `omp <mapid> r-x`
  before `af`; without an executable map `af` silently finds nothing.
- JSON output changes between r2 major versions (e.g. `pdfj` ops use `offset` in 4.x, `addr` in
  6.x): pin the version and cover the fields we use with the contract test.
- Use `e scr.color=0` and prefer the `j` commands; plain-text output may still contain ANSI codes.
- `omj` names the map id `map` (needed for `omp`). Analysis state survives `o-*`: use a fresh core
  (or wasm instance) per file.
- Runtime (chunk 2): installed to `static/r2/<version>/radare2.wasm` (constants `R2_WASM_*` in
  `install/frontend.py`), served with a one-year max-age; nginx gzips `application/wasm`. The contract
  test (`test/integration/web_interface/test_radare2_wasm.py`) uses the Python `wasmtime` package and
  documents the commands and fields the client may rely on.
- Worker and client (chunk 3): `static/js/disassembly/` with `r2_core.js` (r2 on one file, analysis
  levels `default`/`refs`/`full`/`preludes`, `pendingLevels()` for the buttons), `r2_worker.js` (module
  worker, one request at a time, download progress) and `r2_client.js` (Promise API, usage in its
  header). Files are opened as `/work/file`: no file names in r2 commands; raw blob options are
  validated. `/download/<uid>` errors now have error status codes; redirects (expired session) count as
  failures. The shim logs debug output unless `{debug: false}` is passed.
- JS tests: `bun test` (`test/integration/web_interface/js/`) run by `test_r2_client.py`, with the files
  served by `Bun.serve`. In bun 1.4, `expect(promise).rejects` hangs on promises settled by worker
  messages: use the `rejectsWith` helper.
- Viewer core (chunk 4): route in `IORoutes` (`/disassembly/<uid>?addr=…`, download privilege),
  `templates/disassembly.html`, `js/disassembly/viewer.js` (page) and `listing.js` (helpers, tested with
  bun). `r2_core.js` sets `cfg.json.num=hex`: addresses are hex strings (64 bit values don't fit JS
  numbers, use `BigInt`); some small numbers (e.g. `bits`) stay numbers. Navigation uses the browser
  history (`?addr=` is updated). `addr` and the go-to field take addresses or names; names are limited to
  `[a-z0-9_.$]` as they end up in r2 commands. Text from r2 is only inserted with `textContent`.
- Viewer references (chunk 5): tabs for functions and strings (`izj`) with a shared filter (at most 500
  entries shown); references panel (`axtj`) below the listing: callers of the current function, or of the
  address outside functions; a click on an instruction address or a string shows the references to it.
  Panels scroll with `scrollTo()` in `viewer.js`: `scrollIntoView` also scrolls the page.
- Entry points (chunk 6): "Disassembly" button in the analysis group for all files (disabled without the
  download privilege or above 50 MiB: larger files are rarely embedded firmware; the route itself has no
  limit). Also for files with included files: executables can contain them (self-extracting archives,
  firmware embedded in an executable). cwe_checker 1.2.0 stores `warning_details` (description,
  hex addresses) per CWE; the view links them to `/disassembly/<uid>?addr=`. The addresses are taken
  from the warnings' `tids` (`instr_0x001012b9_2`): cwe_checker 0.9 outputs `addresses` as decimal
  numbers. Ghidra loads ELF files linked at 0 at 0x100000 (64 bit) / 0x10000 (32 bit): this offset is
  subtracted (checked against r2 on x86-64, ARM and MIPS files). Old results keep the plain warnings.
- More entry points (chunk 6b): macro `disassembly_link` in `templates/macros.html` (plain text without
  the download privilege), used by the cwe_checker, input_vectors and elf_analysis views. input_vectors'
  call sites (r2 6.2.0 in its image) match r2 6.2.6 (checked: 45 call sites in 3 files). elf_analysis:
  entry point (0 for shared objects: no link) and exported functions (imports have address 0); on 32 bit
  ARM (`machine_type` `arm`) the Thumb bit is cleared for the link. Not on x86: functions can start at odd
  addresses there.
- Raw blobs (chunk 7): mapping form in the viewer (architecture, bits, endianness, base address, entry
  points), opened automatically if r2 finds no file format (`ij` without `bin`; r2's default architecture
  in this build is `wasm`) and by the "Raw mapping" button. The mapping is kept in the URL (`arch`,
  `bits`, `endian`, `base`, `entries`), submitting reloads the page. Defaults: the cpu_architecture
  result of the file or, mostly for raw blobs, the most common one in its firmware
  (`web_interface/disassembly.py`; only the metadata detection `(M)` names bits and endianness).
  The architectures come from `Laj`: the wasm build only has 6502, arm, bf, bpf, dalvik, mips, ppc, pyc,
  riscv, wasm, x86 and z80 (no SPARC, SuperH, Xtensa, AVR, m68k, ARC). r2 ignores unknown `asm.arch`
  values: `r2_core.js` reads it back. `cfg.bigendian` for big endian blobs.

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
6b. More entry points, view only: "view at" links for the call sites of `input_vectors` (hex addresses
   from r2's `axtj`; check that the base address of its older r2 matches the viewer's for PIE files)
   and for the entry point and exported functions of `elf_analysis` (imports usually have address 0:
   no link). Not `ipc_analyzer`: it and `input_vectors` overlap and need rethinking anyway.
6c. TODO (after `r2-replacement` is merged, as a PR onto master, to keep this one smaller): file offsets
   as entry points. The viewer gets `?offset=…`, converted with r2's `?P <offset>` (works in the wasm
   build); links for `crypto_hints` (constants such as S-boxes; the references panel then shows the
   functions using them) and `software_components` (code around version strings). Not `strings`,
   `binwalk`, `crypto_material`: they point at data.
7. Raw blobs: mapping form pre-filled from `cpu_architecture`, executable mapping, defaults above.
8. Docs (INSTALL.md, about/changelog, wiki), delete this file, open the final PR. Before deleting
   it, move the open TODOs (6c) to a GitHub issue. Remove the leftover `docker pull
   fkiecad/radare-web-gui` from `input_vectors/install.py` (its image is built from `radare/radare2`),
   or the installer fails once the image is gone. Afterwards archive `fact_radare_viewer` and
   `docker-radare-web-gui`.

## Status

- [x] 1 Remove legacy integration
- [x] 2 r2 runtime
- [x] 3 Worker and client
- [x] 4 Viewer core
- [x] 5 Viewer references
- [x] 6 Entry points
- [x] 6b More entry points (input_vectors, elf_analysis)
- [ ] 6c File offsets: TODO after the merge, onto master
- [x] 7 Raw blobs
- [ ] 8 Docs and final PR
