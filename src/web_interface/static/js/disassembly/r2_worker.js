/* jshint esversion: 11, module: true, worker: true, browser: true */
/* globals WebAssembly */
// Web Worker running radare2: analysis blocks the thread for seconds, so it must not run on the page.
// Requests: {id, method, args}, answers: {id, result} or {id, error}, progress: {progress: {...}}.
import { R2Core } from "./r2_core.js";

let modulePromise = null;
let r2 = null;

function reportProgress(progress) {
    self.postMessage({ progress });
}

async function download(url, stage) {
    const response = await fetch(url, { credentials: "same-origin" });
    // a redirect means the session ended (login page)
    if (!response.ok || response.redirected) {
        // release the connection (without waiting for it)
        response.body?.cancel().catch(() => null);
        throw new Error(`download of ${url} failed (status ${response.status})`);
    }
    // the content length is missing (or the compressed size) for compressed responses
    const encoded = response.headers.get("Content-Encoding");
    const length = Number(response.headers.get("Content-Length"));
    const total = !encoded && length > 0 ? length : null;
    const chunks = [];
    let loaded = 0;
    const reader = response.body.getReader();
    for (;;) {
        const { done, value } = await reader.read();
        if (done) {
            break;
        }
        chunks.push(value);
        loaded += value.length;
        reportProgress({ stage, loaded, total });
    }
    const data = new Uint8Array(loaded);
    let offset = 0;
    for (const chunk of chunks) {
        data.set(chunk, offset);
        offset += chunk.length;
    }
    return data;
}

function loadModule(wasmUrl) {
    // the compiled module is kept for all files opened by this worker
    if (modulePromise === null) {
        modulePromise = download(wasmUrl, "download-r2").then((bytes) => {
            reportProgress({ stage: "compile-r2" });
            return WebAssembly.compile(bytes);
        });
        modulePromise.catch(() => {
            modulePromise = null;
        });
    }
    return modulePromise;
}

function getCore() {
    if (r2 === null) {
        throw new Error("no file opened");
    }
    return r2;
}

const methods = {
    async open({ wasmUrl, fileUrl, raw = null }) {
        r2 = null;
        const [module, data] = await Promise.all([loadModule(wasmUrl), download(fileUrl, "download-file")]);
        reportProgress({ stage: "open" });
        r2 = await R2Core.create(module, data, raw);
        return { info: r2.cmdj("ij"), pendingLevels: r2.pendingLevels() };
    },
    analyse(level) {
        return getCore().analyse(level, (step) => reportProgress({ stage: "analysis", ...step }));
    },
    pendingLevels() {
        return getCore().pendingLevels();
    },
    async architectures({ wasmUrl }) {
        return R2Core.architectures(await loadModule(wasmUrl));
    },
    cmd(command) {
        return getCore().cmd(command);
    },
    cmdj(command) {
        return getCore().cmdj(command);
    },
};

async function handle({ id, method, args }) {
    try {
        if (!Object.hasOwn(methods, method)) {
            throw new Error(`unknown method: ${method}`);
        }
        self.postMessage({ id, result: await methods[method](...args) });
    } catch (error) {
        self.postMessage({ id, error: error.message ?? String(error) });
    }
}

// one request at a time: commands sent while a file is still downloading wait for it
let queue = Promise.resolve();
self.onmessage = ({ data }) => {
    queue = queue.then(() => handle(data));
};
