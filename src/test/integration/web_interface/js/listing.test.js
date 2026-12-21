/* jshint esversion: 11, module: true */
/* globals URLSearchParams */
import { expect, test } from "bun:test";
import {
    filterItems,
    formatAddress,
    getNeighbourFunction,
    getTarget,
    parseLocation,
    parseRawOptions,
    setRawOptions,
    sortFunctions,
    toAddress,
} from "../../../../web_interface/static/js/disassembly/listing.js";

test("addresses", () => {
    expect(toAddress("0xffffffff81000000")).toBe(0xffffffff81000000n);
    expect(toAddress(64)).toBe(64n);
    expect(formatAddress(0x64an)).toBe("0x0000064a");
    expect(formatAddress(0xffffffff81000000n)).toBe("0xffffffff81000000");
});

test("locations", () => {
    expect(parseLocation(" 0x64A ")).toEqual({ address: 0x64an });
    expect(parseLocation("1610")).toEqual({ address: 1610n });
    expect(parseLocation("sym.imp.printf")).toEqual({ name: "sym.imp.printf" });
    ["", "main;o-*", "main @ 0", "a-b", "`x`", "0x", "-1"].forEach((invalid) => {
        expect(() => parseLocation(invalid)).toThrow("not an address or a name");
    });
});

test("targets", () => {
    expect(getTarget({ type: "call", jump: "0x520" })).toBe(0x520n);
    expect(getTarget({ type: "push" })).toBeNull();
});

test("functions", () => {
    const functions = sortFunctions([
        { name: "c", addr: "0x30" },
        { name: "a", addr: "0x10" },
        { name: "b", addr: "0x20" },
    ]);
    expect(functions.map((fcn) => fcn.name)).toEqual(["a", "b", "c"]);
    expect(getNeighbourFunction(functions, 0x20n, 1).name).toBe("c");
    expect(getNeighbourFunction(functions, 0x20n, -1).name).toBe("a");
    expect(getNeighbourFunction(functions, 0x15n, 1).name).toBe("b");
    expect(getNeighbourFunction(functions, 0x10n, -1)).toBeNull();
    expect(getNeighbourFunction(functions, 0x30n, 1)).toBeNull();
});

test("filter", () => {
    const items = ["main", "sym.imp.printf", "sym.imp.puts", "entry0"];
    const name = (item) => item;
    expect(filterItems(items, "", name, 10)).toEqual({ shown: items, total: 4 });
    expect(filterItems(items, " IMP ", name, 10)).toEqual({ shown: ["sym.imp.printf", "sym.imp.puts"], total: 2 });
    expect(filterItems(items, "imp", name, 1)).toEqual({ shown: ["sym.imp.printf"], total: 2 });
    expect(filterItems(items, "nothing", name, 10)).toEqual({ shown: [], total: 0 });
});

test("raw options in the URL", () => {
    expect(parseRawOptions(new URLSearchParams("addr=0x10"))).toBeNull();
    expect(parseRawOptions(new URLSearchParams("arch=mips"))).toEqual({
        arch: "mips",
        bits: 32,
        endian: "little",
        base: "0",
        entries: [],
    });
    const raw = { arch: "arm", bits: 16, endian: "big", base: "0x8000", entries: ["0x8000", "0x8100"] };
    const params = setRawOptions(new URLSearchParams("addr=0x8004&other=1"), raw);
    expect(params.toString()).toBe("other=1&arch=arm&bits=16&endian=big&base=0x8000&entries=0x8000%2C0x8100");
    expect(parseRawOptions(params)).toEqual(raw);
    expect(parseRawOptions(new URLSearchParams("arch=arm&entries= 0x1, ,0x2"))?.entries).toEqual(["0x1", "0x2"]);
    // back to the file format detected by r2
    expect(setRawOptions(params, null).toString()).toBe("other=1");
});
