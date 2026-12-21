/* jshint esversion: 11, module: true, node: true, browser: true */
/* globals Bun */
// Run by test_r2_client.py (bun test): R2Client with the real worker and radare2 wasm.
// Env: R2_WASM_PATH, R2_TEST_DIR (with test_executable, large_executable and blob.bin, see test_r2_client.py)
import { afterAll, afterEach, expect, test } from "bun:test";
import { R2Client } from "../../../../web_interface/static/js/disassembly/r2_client.js";

const TIMEOUT = 60000;

// like FACT: missing files get 404 and an expired session redirects to the login page
const server = Bun.serve({
    port: 0,
    async fetch(request) {
        const path = new URL(request.url).pathname;
        if (path === "/radare2.wasm") {
            return new Response(Bun.file(process.env.R2_WASM_PATH));
        }
        if (path === "/login") {
            return new Response("<html>login</html>");
        }
        if (path === "/download/logged-out") {
            return Response.redirect("/login", 302);
        }
        const file = Bun.file(`${process.env.R2_TEST_DIR}/${path.replace("/download/", "")}`);
        return (await file.exists()) ? new Response(file) : new Response("not found", { status: 404 });
    },
});
afterAll(() => server.stop(true));

const wasmUrl = new URL("/radare2.wasm", server.url).href;
const fileUrl = (name) => new URL(`/download/${name}`, server.url).href;
const RAW = { arch: "x86", bits: 64, base: 0x1000 };

let client = null;
let progress = [];

function newClient() {
    progress = [];
    client = new R2Client((update) => progress.push(update));
    return client;
}

afterEach(() => client?.terminate());

// (expect(promise).rejects does not work with promises settled by worker messages in bun 1.4)
async function rejectsWith(promise, message) {
    let error = null;
    try {
        await promise;
    } catch (caught) {
        error = caught;
    }
    expect(error?.message).toContain(message);
}

test(
    "open and analyse a file r2 can load",
    async () => {
        const r2 = newClient();
        const { info, pendingLevels } = await r2.open({ wasmUrl, fileUrl: fileUrl("test_executable") });
        expect(info.bin.arch).toBe("x86");
        expect(pendingLevels).toEqual(["default"]);
        const stages = new Set(progress.map((update) => update.stage));
        expect([...stages]).toEqual(expect.arrayContaining(["download-r2", "compile-r2", "download-file", "open"]));
        const lastFileUpdate = progress.findLast((update) => update.stage === "download-file");
        expect(lastFileUpdate).toEqual({ stage: "download-file", loaded: 8304, total: 8304 });

        expect(await r2.analyse("default")).toEqual(["full"]);
        const steps = progress.filter((update) => update.stage === "analysis");
        expect(steps.map((step) => [step.command, step.step, step.steps])).toEqual([
            ["aa", 1, 3],
            ["aac", 2, 3],
            ["aar", 3, 3],
        ]);
        const functions = await r2.cmdj("aflj");
        expect(functions.map((fcn) => fcn.name)).toContain("main");
        expect(await r2.cmd("pi 1 @ main")).toBe("push rbp\n");

        expect(await r2.analyse("full")).toEqual([]);
    },
    TIMEOUT,
);

test(
    "large files get no reference analysis by default",
    async () => {
        const r2 = newClient();
        await r2.open({ wasmUrl, fileUrl: fileUrl("large_executable") });
        await r2.analyse("default");
        expect(progress.filter((update) => update.stage === "analysis").map((step) => step.command)).toEqual([
            "aa",
            "aac",
        ]);
        expect(await r2.pendingLevels()).toEqual(["refs", "full"]);
        expect(await r2.analyse("refs")).toEqual(["full"]);
    },
    TIMEOUT,
);

test(
    "raw blob",
    async () => {
        const r2 = newClient();
        const { pendingLevels } = await r2.open({ wasmUrl, fileUrl: fileUrl("blob.bin"), raw: RAW });
        expect(pendingLevels).toEqual(["default"]);
        expect(await r2.analyse("default")).toEqual(["preludes", "full"]);
        const functions = await r2.cmdj("aflj");
        expect(functions.map((fcn) => fcn.addr).sort()).toEqual(["0x1000", "0x100f"]);
        expect(await r2.analyse("preludes")).toEqual(["full"]);
        expect((await r2.cmd("e cfg.bigendian")).trim()).toBe("false");
    },
    TIMEOUT,
);

test(
    "raw blob options",
    async () => {
        const r2 = newClient();
        await r2.open({ wasmUrl, fileUrl: fileUrl("blob.bin"), raw: { ...RAW, arch: "mips", endian: "big" } });
        expect((await r2.cmd("e asm.arch")).trim()).toBe("mips");
        expect((await r2.cmd("e cfg.bigendian")).trim()).toBe("true");
        // r2 ignores unknown architectures: they are rejected instead
        await rejectsWith(
            r2.open({ wasmUrl, fileUrl: fileUrl("blob.bin"), raw: { ...RAW, arch: "sparc" } }),
            "architecture not supported by this radare2 build: sparc",
        );
    },
    TIMEOUT,
);

test(
    "architectures",
    async () => {
        // no file needed (e.g. after a raw blob failed to open)
        const architectures = await newClient().architectures({ wasmUrl });
        expect(architectures.mips).toEqual([16, 32, 64]);
        expect(architectures.x86).toEqual([16, 32, 64]);
        expect(Object.keys(architectures)).not.toContain("none");
        expect(Object.keys(architectures)).toEqual(Object.keys(architectures).sort());
    },
    TIMEOUT,
);

test(
    "a second file in the same worker starts without analysis results",
    async () => {
        const r2 = newClient();
        await r2.open({ wasmUrl, fileUrl: fileUrl("test_executable") });
        await r2.analyse("default");
        // without waiting: requests are handled one after another
        r2.open({ wasmUrl, fileUrl: fileUrl("blob.bin"), raw: RAW });
        expect(await r2.cmdj("aflj")).toEqual([]);
        expect(progress.filter((update) => update.stage === "compile-r2").length).toBe(1);
    },
    TIMEOUT,
);

test(
    "invalid input is rejected",
    async () => {
        const r2 = newClient();
        await rejectsWith(r2.cmd("i"), "no file opened");
        await rejectsWith(r2.call("terminate"), "unknown method: terminate");
        for (const [raw, message] of [
            [{ ...RAW, arch: "x86;o-*" }, "invalid architecture"],
            [{ ...RAW, bits: 12 }, "invalid bits"],
            [{ ...RAW, endian: "middle" }, "invalid endianness"],
            [{ ...RAW, base: "0x10 ;o-*" }, "invalid address"],
            [{ ...RAW, entries: [-1] }, "invalid address"],
        ]) {
            await rejectsWith(r2.open({ wasmUrl, fileUrl: fileUrl("blob.bin"), raw }), message);
        }
        await rejectsWith(r2.open({ wasmUrl, fileUrl: fileUrl("missing") }), "(status 404)");
        await rejectsWith(r2.open({ wasmUrl, fileUrl: fileUrl("logged-out") }), "failed");
        await rejectsWith(r2.analyse("everything"), "no file opened");
        await r2.open({ wasmUrl, fileUrl: fileUrl("test_executable") });
        await rejectsWith(r2.analyse("everything"), "unknown analysis level");
    },
    TIMEOUT,
);
