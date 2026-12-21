/* jshint esversion: 11, module: true, browser: true, devel: true */
/* globals WebAssembly */
// radare2 (WebAssembly build) on a single file: opening, mapping, analysis and commands.
// The commands and JSON fields used here and by the viewer are checked by test_radare2_wasm.py.
import {
    ConsoleStdout,
    File,
    OpenFile,
    PreopenDirectory,
    WASI,
} from "../../node_modules/@bjorn3/browser_wasi_shim/dist/index.js";

// the file is always opened under this name: file names from the database never end up in r2 commands
export const FILE_PATH = "/work/file";
// files larger than this get no reference analysis (aar) by default
export const LARGE_FILE_SIZE = 4 * 1024 * 1024;
export const ANALYSIS_LEVELS = ["default", "refs", "full", "preludes"];

const ARCH_REGEX = /^[a-z0-9._-]+$/;
const VALID_BITS = [8, 16, 32, 64];
const VALID_ENDIANS = ["little", "big"];
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toAddress(value) {
    // accepts numbers and (hex) strings, returns a hex string that is safe to use in commands
    let address = -1n;
    try {
        address = BigInt(value);
    } catch {
        // handled below
    }
    if (address < 0n) {
        throw new Error(`invalid address: ${value}`);
    }
    return `0x${address.toString(16)}`;
}

function validateRawOptions({ arch, bits, endian = "little", base = 0, entries = null }) {
    if (!ARCH_REGEX.test(arch)) {
        throw new Error(`invalid architecture: ${arch}`);
    }
    if (!VALID_BITS.includes(Number(bits))) {
        throw new Error(`invalid bits: ${bits}`);
    }
    if (!VALID_ENDIANS.includes(endian)) {
        throw new Error(`invalid endianness: ${endian}`);
    }
    const baseAddress = toAddress(base);
    return {
        arch,
        bits: Number(bits),
        endian,
        base: baseAddress,
        entries: (entries?.length ? entries : [baseAddress]).map(toAddress),
    };
}

export class R2Core {
    // `module`: the compiled radare2 wasm, `data`: the file contents (Uint8Array),
    // `raw`: null for files r2 can load or {arch, bits, endian, base, entries} for raw blobs (see `architectures()`
    // for the supported values; endian defaults to "little", entries (analysed as functions) to the base address).
    // Raw blobs are mapped executable at the base address.
    // Each file needs its own instance: r2 keeps analysis results when files are closed.
    static async create(module, data, raw = null) {
        const rawOptions = raw === null ? null : validateRawOptions(raw);
        const core = await R2Core.instantiate(module, data, rawOptions);
        core.open();
        return core;
    }

    // the architectures of this radare2 build for raw blobs: {name: [bits, ...]}, sorted by name (no file needed)
    static async architectures(module) {
        const core = await R2Core.instantiate(module, new Uint8Array(0), null);
        const result = {};
        for (const plugin of core.cmdj("Laj") ?? []) {
            if (plugin.arch === "none") {
                continue;
            }
            const bits = (plugin.bits ?? []).map(Number).filter((value) => VALID_BITS.includes(value));
            result[plugin.arch] = [...new Set([...(result[plugin.arch] ?? []), ...bits])].sort((a, b) => a - b);
        }
        return Object.fromEntries(Object.entries(result).sort(([a], [b]) => a.localeCompare(b)));
    }

    static async instantiate(module, data, rawOptions) {
        const workDir = new PreopenDirectory("/work", new Map([["file", new File(data)]]));
        const fds = [
            new OpenFile(new File([])),
            // r2 logs its progress (INFO) to stderr: only useful for debugging
            ConsoleStdout.lineBuffered((line) => console.debug(`r2: ${line}`)),
            ConsoleStdout.lineBuffered((line) => console.debug(`r2: ${line}`)),
            workDir,
        ];
        // debug logging of the shim is enabled unless disabled explicitly
        const wasi = new WASI([], [], fds, { debug: false });
        const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: wasi.wasiImport });
        wasi.initialize(instance);
        return new R2Core(instance.exports, data.length, rawOptions);
    }

    constructor(exports, size, raw) {
        this.exports = exports;
        this.size = size;
        this.raw = raw;
        this.done = new Set();
        this.core = exports.r_core_new();
    }

    cmd(command) {
        const { malloc, free, memory, r_core_cmd_str } = this.exports;
        const bytes = encoder.encode(`${command}\0`);
        const commandPtr = malloc(bytes.length);
        new Uint8Array(memory.buffer).set(bytes, commandPtr);
        const resultPtr = r_core_cmd_str(this.core, commandPtr);
        free(commandPtr);
        // get a new view: the memory may have grown during the command
        const view = new Uint8Array(memory.buffer);
        const result = decoder.decode(view.subarray(resultPtr, view.indexOf(0, resultPtr)));
        free(resultPtr);
        return result;
    }

    cmdj(command) {
        const output = this.cmd(command).trim();
        return output === "" ? null : JSON.parse(output);
    }

    open() {
        this.cmd("e scr.color=0");
        // addresses as hex strings in JSON: JS numbers can't hold 64 bit values (use BigInt)
        this.cmd("e cfg.json.num=hex");
        if (this.raw === null) {
            this.cmd(`o ${FILE_PATH}`);
        } else {
            this.cmd(`o ${FILE_PATH} ${this.raw.base}`);
            this.cmd(`e asm.arch=${this.raw.arch}`);
            // r2 ignores unknown architectures (and keeps the previous one)
            if (this.cmd("e asm.arch").trim() !== this.raw.arch) {
                throw new Error(`architecture not supported by this radare2 build: ${this.raw.arch}`);
            }
            this.cmd(`e asm.bits=${this.raw.bits}`);
            this.cmd(`e cfg.bigendian=${this.raw.endian === "big"}`);
            // without an executable map, function analysis silently finds nothing
            for (const map of this.cmdj("omj") ?? []) {
                this.cmd(`omp ${map.map} r-x`);
            }
        }
        if ((this.cmdj("omj") ?? []).length === 0) {
            throw new Error("r2 could not open the file");
        }
    }

    analysisCommands(level) {
        switch (level) {
            case "default":
                if (this.raw !== null) {
                    return [...this.raw.entries.map((entry) => `af @ ${entry}`), "aac", "aar"];
                }
                return this.size <= LARGE_FILE_SIZE ? ["aa", "aac", "aar"] : ["aa", "aac"];
            case "refs":
                return ["aar"];
            case "full":
                return ["aaa"];
            case "preludes":
                return ["aap"];
            default:
                throw new Error(`unknown analysis level: ${level}`);
        }
    }

    // run the commands of an analysis level one after another and call `onStep` before each one
    analyse(level, onStep = () => null) {
        const commands = this.analysisCommands(level);
        commands.forEach((command, index) => {
            onStep({ level, command, step: index + 1, steps: commands.length });
            this.cmd(command);
        });
        this.done.add(level);
        return this.pendingLevels();
    }

    // the analysis levels that can still add something (offered as buttons in the viewer)
    pendingLevels() {
        if (!this.done.has("default")) {
            return ["default"];
        }
        if (this.done.has("full")) {
            return [];
        }
        const levels = [];
        if (this.raw !== null && !this.done.has("preludes")) {
            levels.push("preludes");
        }
        if (this.raw === null && this.size > LARGE_FILE_SIZE && !this.done.has("refs")) {
            levels.push("refs");
        }
        levels.push("full");
        return levels;
    }
}
