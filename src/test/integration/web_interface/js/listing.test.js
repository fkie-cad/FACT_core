/* jshint esversion: 11, module: true */
import { expect, test } from "bun:test";
import {
    formatAddress,
    getNeighbourFunction,
    getTarget,
    parseLocation,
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
