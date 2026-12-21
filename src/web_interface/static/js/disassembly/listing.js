/* jshint esversion: 11, module: true */
/* globals URLSearchParams */
// Helpers of the disassembly viewer that don't need r2 or the page.

// r2 outputs addresses as hex strings (cfg.json.num=hex), small numbers may stay numbers
export function toAddress(value) {
    return BigInt(value);
}

export function formatAddress(address) {
    return `0x${address.toString(16).padStart(8, "0")}`;
}

// input of the go-to field or the `addr` parameter: an address or a symbol / function name.
// Names end up in r2 commands, so only characters that have no meaning in r2 commands or expressions are allowed.
export function parseLocation(input) {
    const value = input.trim();
    if (/^(0x[0-9a-f]+|[0-9]+)$/i.test(value)) {
        return { address: BigInt(value) };
    }
    if (/^[a-z_.$][a-z0-9_.$]*$/i.test(value)) {
        return { name: value };
    }
    throw new Error(`not an address or a name: ${value}`);
}

// the target an instruction can be followed to (jumps and calls)
export function getTarget(op) {
    return op.jump === undefined ? null : toAddress(op.jump);
}

// `functions`: aflj output sorted by address; `direction`: 1 (next) or -1 (previous)
export function getNeighbourFunction(functions, address, direction) {
    if (direction > 0) {
        return functions.find((fcn) => toAddress(fcn.addr) > address) ?? null;
    }
    return functions.findLast((fcn) => toAddress(fcn.addr) < address) ?? null;
}

export function sortFunctions(functions) {
    return [...functions].sort((a, b) => {
        const difference = toAddress(a.addr) - toAddress(b.addr);
        return difference === 0n ? 0 : difference > 0n ? 1 : -1;
    });
}

// the items whose text contains `query` (ignoring case), at most `limit` of them
export function filterItems(items, query, getText, limit) {
    const needle = query.trim().toLowerCase();
    const matches = needle === "" ? items : items.filter((item) => getText(item).toLowerCase().includes(needle));
    return { shown: matches.slice(0, limit), total: matches.length };
}

// raw blob mapping (see R2Core.create) in the URL parameters of the page: null if the file is not mapped as raw blob.
// The values are validated when the file is opened.
const RAW_PARAMS = ["arch", "bits", "endian", "base", "entries"];

export function parseRawOptions(params) {
    if (!params.get("arch")) {
        return null;
    }
    const entries = (params.get("entries") ?? "")
        .split(",")
        .map((entry) => entry.trim())
        .filter((entry) => entry !== "");
    return {
        arch: params.get("arch"),
        bits: Number(params.get("bits") ?? 32),
        endian: params.get("endian") ?? "little",
        base: params.get("base") || "0",
        entries,
    };
}

// the URL parameters for `raw` (null: none), other parameters are kept; the address is removed (it may not exist in
// the new mapping)
export function setRawOptions(params, raw) {
    const result = new URLSearchParams(params);
    for (const name of [...RAW_PARAMS, "addr"]) {
        result.delete(name);
    }
    if (raw !== null) {
        result.set("arch", raw.arch);
        result.set("bits", String(raw.bits));
        result.set("endian", raw.endian);
        result.set("base", raw.base);
        if (raw.entries.length > 0) {
            result.set("entries", raw.entries.join(","));
        }
    }
    return result;
}
