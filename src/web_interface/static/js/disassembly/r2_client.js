/* jshint esversion: 11, module: true, browser: true */
// Promise based client for r2_worker.js. Calls are answered in order (the worker handles one at a time).
//
//   const r2 = new R2Client((progress) => console.log(progress));
//   const { info, pendingLevels } = await r2.open({ wasmUrl, fileUrl: `/download/${uid}` });
//   await r2.analyse("default");
//   const functions = await r2.cmdj("aflj");
//
// Progress stages: download-r2 and download-file ({loaded, total}, total is null if unknown), compile-r2,
// open and analysis ({level, command, step, steps}).
export class R2Client {
    constructor(onProgress = () => null) {
        this.worker = new Worker(new URL("./r2_worker.js", import.meta.url), { type: "module" });
        this.pending = new Map();
        this.nextId = 0;
        this.worker.onmessage = ({ data }) => this.handleMessage(data, onProgress);
        this.worker.onerror = (event) => this.failAll(event.message ?? "worker error");
    }

    handleMessage(data, onProgress) {
        if (data.progress !== undefined) {
            onProgress(data.progress);
            return;
        }
        const request = this.pending.get(data.id);
        this.pending.delete(data.id);
        if (data.error !== undefined) {
            request.reject(new Error(data.error));
        } else {
            request.resolve(data.result);
        }
    }

    failAll(message) {
        for (const request of this.pending.values()) {
            request.reject(new Error(message));
        }
        this.pending.clear();
    }

    call(method, ...args) {
        const id = this.nextId++;
        return new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
            this.worker.postMessage({ id, method, args });
        });
    }

    // `raw`: null for files r2 can load or {arch, bits, endian, base, entries} for raw blobs (see R2Core.create)
    open({ wasmUrl, fileUrl, raw = null }) {
        return this.call("open", { wasmUrl, fileUrl, raw });
    }

    // level: one of ANALYSIS_LEVELS in r2_core.js; returns the levels that can still be run afterwards
    analyse(level = "default") {
        return this.call("analyse", level);
    }

    pendingLevels() {
        return this.call("pendingLevels");
    }

    // {name: [bits, ...]}: the architectures for raw blobs (no file needed)
    architectures({ wasmUrl }) {
        return this.call("architectures", { wasmUrl });
    }

    cmd(command) {
        return this.call("cmd", command);
    }

    cmdj(command) {
        return this.call("cmdj", command);
    }

    terminate() {
        this.worker.terminate();
        this.failAll("worker terminated");
    }
}
