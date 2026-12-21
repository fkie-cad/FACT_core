/* jshint esversion: 11, module: true, browser: true, devel: true */
// Disassembly viewer page (templates/disassembly.html). Text from r2 (e.g. names from the binary) is only ever
// inserted with textContent.
import { R2Client } from "./r2_client.js";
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
} from "./listing.js";

// instructions shown for addresses outside of functions
const LINEAR_OPS = 100;
// entries shown in the function and string lists (the filter finds the others)
const LIST_LIMIT = 500;
const STAGES = {
    "download-r2": "Downloading radare2",
    "compile-r2": "Preparing radare2",
    "download-file": "Downloading the file",
    open: "Opening the file",
    analysis: "Analysing",
};
const LEVELS = {
    default: "Analyse",
    refs: "Analyse references (aar)",
    full: "Full analysis (aaa)",
    preludes: "Search function preludes (aap)",
};

const byId = (id) => document.getElementById(id);

// scroll `container` (only it: scrollIntoView would also scroll the page) so that `child` is visible
function scrollTo(container, child, center) {
    const offset = child.getBoundingClientRect().top - container.getBoundingClientRect().top;
    if (center) {
        container.scrollTop += offset - container.clientHeight / 2;
    } else if (offset < 0 || offset > container.clientHeight - child.offsetHeight) {
        container.scrollTop += offset;
    }
}

function option(value, text) {
    const node = element("option", "", String(text));
    node.value = String(value);
    return node;
}

function element(tag, className = "", text = "") {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = text;
    return node;
}

class DisassemblyViewer {
    // `raw`: the raw blob mapping from the URL (null: the format detected by r2), `rawDefaults`: suggestions for the
    // mapping form from the cpu_architecture plugin ({arch, bits, endian, source, from_firmware} or null)
    constructor(wasmUrl, fileUrl, raw, rawDefaults) {
        this.wasmUrl = wasmUrl;
        this.fileUrl = fileUrl;
        this.raw = raw;
        this.rawDefaults = rawDefaults;
        this.architectures = {};
        this.r2 = new R2Client((progress) => this.showProgress(progress));
        this.functions = [];
        this.strings = [];
        this.current = null; // {address, functionAddress}
        this.renderCount = 0;
        this.xrefsCount = 0;
    }

    async start(location) {
        // without waiting: the requests to r2 are handled one after another
        this.setupRawForm();
        try {
            const { info } = await this.r2.open({ wasmUrl: this.wasmUrl, fileUrl: this.fileUrl, raw: this.raw });
            if (this.raw === null && !info?.bin) {
                // r2 would disassemble it with its default architecture (wasm in this build): useless
                this.showRawForm();
                this.setStatus("radare2 could not detect the file format: map it as raw binary below", "warning");
                return;
            }
            await this.analyse("default");
            this.strings = (await this.r2.cmdj("izj")) ?? [];
            this.renderStrings();
            if (this.raw === null && !info.bin.arch) {
                this.setStatus("radare2 could not detect the architecture", "warning");
            }
            this.bindControls();
            const start = await this.getStartLocation();
            try {
                await this.goTo(location ?? start, "replace");
            } catch (error) {
                await this.goTo(start, "replace");
                this.setStatus(error.message, "warning");
            }
        } catch (error) {
            this.setStatus(`Error: ${error.message}`, "danger");
            if (this.raw !== null) {
                this.showRawForm();
            }
        }
    }

    // the form for mapping raw blobs: filled with the current mapping or the defaults, submitting it reloads the
    // page with the mapping in the URL (so it is kept in the history and in links)
    async setupRawForm() {
        const values = this.raw ?? this.rawDefaults ?? {};
        try {
            this.architectures = await this.r2.architectures({ wasmUrl: this.wasmUrl });
        } catch (error) {
            this.setRawHint(`Error: ${error.message}`);
            return;
        }
        const names = Object.keys(this.architectures);
        const arch = byId("dis-raw-arch");
        arch.replaceChildren(...names.map((name) => option(name, name)));
        arch.value = names.includes(values.arch) ? values.arch : names.includes("arm") ? "arm" : names[0];
        arch.onchange = () => this.fillBits(values.bits);
        this.fillBits(values.bits);
        byId("dis-raw-endian").value = values.endian ?? "little";
        byId("dis-raw-base").value = this.raw?.base ?? "";
        byId("dis-raw-entries").value = (this.raw?.entries ?? []).join(", ");

        if (this.rawDefaults === null) {
            this.setRawHint("cpu_architecture has no result for this file or its firmware: no defaults");
        } else {
            const { source, arch: defaultArch } = this.rawDefaults;
            const origin = this.rawDefaults.from_firmware ? "the most common result in the firmware" : "this file";
            const support = names.includes(defaultArch) ? "" : ` (${defaultArch} is not supported by this radare2 build)`;
            this.setRawHint(`Defaults from cpu_architecture (${origin}): ${source}${support}`);
        }

        byId("dis-raw-form").onsubmit = (event) => {
            event.preventDefault();
            const raw = {
                arch: arch.value,
                bits: Number(byId("dis-raw-bits").value),
                endian: byId("dis-raw-endian").value,
                base: byId("dis-raw-base").value.trim() || "0",
                entries: byId("dis-raw-entries")
                    .value.split(",")
                    .map((entry) => entry.trim())
                    .filter((entry) => entry !== ""),
            };
            window.location.search = setRawOptions(new URLSearchParams(window.location.search), raw).toString();
        };
        const reset = byId("dis-raw-reset");
        reset.classList.toggle("d-none", this.raw === null);
        reset.onclick = () => {
            window.location.search = setRawOptions(new URLSearchParams(window.location.search), null).toString();
        };
    }

    fillBits(preferred) {
        const bits = this.architectures[byId("dis-raw-arch").value] ?? [];
        const select = byId("dis-raw-bits");
        select.replaceChildren(
            ...bits.map((value) => option(value, byId("dis-raw-arch").value === "arm" && value === 16 ? "16 (Thumb)" : value)),
        );
        select.value = bits.includes(Number(preferred)) ? preferred : bits.includes(32) ? 32 : bits[0];
    }

    setRawHint(text) {
        byId("dis-raw-hint").textContent = text;
    }

    showRawForm() {
        byId("dis-raw").classList.add("show");
        byId("dis-raw-toggle").setAttribute("aria-expanded", "true");
    }

    bindControls() {
        byId("dis-back").onclick = () => history.back();
        byId("dis-forward").onclick = () => history.forward();
        byId("dis-previous").onclick = () => this.goToNeighbour(-1);
        byId("dis-next").onclick = () => this.goToNeighbour(1);
        byId("dis-goto").onsubmit = (event) => {
            event.preventDefault();
            this.goTo(byId("dis-goto-input").value).catch((error) => this.setStatus(error.message, "warning"));
        };
        window.onpopstate = (event) => this.show(toAddress(event.state?.address ?? this.current.address));
        byId("dis-filter").oninput = () => {
            this.renderFunctions();
            this.renderStrings();
        };
        for (const id of ["dis-back", "dis-forward", "dis-previous", "dis-next", "dis-goto-input", "dis-filter"]) {
            byId(id).disabled = false;
        }
    }

    showProgress({ stage, loaded, total, command, step, steps }) {
        let text = STAGES[stage] ?? stage;
        if (stage === "analysis") {
            text += ` (${step}/${steps}: ${command})`;
        } else if (loaded !== undefined) {
            const megabytes = (loaded / 1024 / 1024).toFixed(1);
            text += total ? ` (${Math.round((loaded / total) * 100)} %)` : ` (${megabytes} MB)`;
        }
        this.setStatus(`${text} …`, "info");
    }

    setStatus(text, level = null) {
        const status = byId("dis-status");
        status.textContent = text;
        status.className = level ? `alert alert-${level} py-1 mb-2` : "d-none";
    }

    async analyse(level) {
        const buttons = byId("dis-analysis");
        buttons.querySelectorAll("button").forEach((button) => (button.disabled = true));
        const pending = await this.r2.analyse(level);
        this.setStatus(null);
        this.functions = sortFunctions((await this.r2.cmdj("aflj")) ?? []);
        this.renderFunctions();
        buttons.replaceChildren(
            ...pending.map((pendingLevel) => {
                const button = element("button", "btn btn-outline-secondary btn-sm ml-1", LEVELS[pendingLevel]);
                button.onclick = () => this.reanalyse(pendingLevel);
                return button;
            }),
        );
    }

    async reanalyse(level) {
        try {
            await this.analyse(level);
            await this.show(this.current.address);
        } catch (error) {
            this.setStatus(`Error: ${error.message}`, "danger");
        }
    }

    async getStartLocation() {
        if (this.raw !== null) {
            return formatAddress(toAddress(this.raw.entries[0] ?? this.raw.base));
        }
        const main = this.functions.find((fcn) => fcn.name === "main");
        if (main) {
            return formatAddress(toAddress(main.addr));
        }
        const entries = (await this.r2.cmdj("iej")) ?? [];
        const start = entries[0]?.vaddr ?? this.functions[0]?.addr ?? 0;
        return formatAddress(toAddress(start));
    }

    // `location`: address or name (see parseLocation); `mode`: how to record it in the browser history
    async goTo(location, mode = "push") {
        const address = await this.resolve(location);
        this.setStatus(null);
        const url = new URL(window.location);
        url.searchParams.set("addr", formatAddress(address));
        const state = { address: address.toString() };
        if (mode === "push") {
            history.pushState(state, "", url);
        } else {
            history.replaceState(state, "", url);
        }
        await this.show(address);
    }

    async resolve(location) {
        const { address, name } = parseLocation(location);
        if (address !== undefined) {
            return address;
        }
        const fcn = this.functions.find((candidate) => candidate.name === name);
        if (fcn) {
            return toAddress(fcn.addr);
        }
        const value = toAddress((await this.r2.cmd(`?v ${name}`)).trim() || 0);
        if (value === 0n) {
            throw new Error(`unknown name: ${name}`);
        }
        return value;
    }

    goToNeighbour(direction) {
        const reference = this.current.functionAddress ?? this.current.address;
        const fcn = getNeighbourFunction(this.functions, reference, direction);
        if (fcn) {
            this.goTo(formatAddress(toAddress(fcn.addr)));
        }
    }

    async show(address) {
        const renderId = ++this.renderCount;
        const hex = formatAddress(address);
        const fcn = ((await this.r2.cmdj(`afij @ ${hex}`)) ?? [])[0];
        const ops = await this.loadOps(fcn, hex);
        if (renderId !== this.renderCount) {
            return; // the user navigated elsewhere in the meantime
        }
        this.current = { address, functionAddress: fcn ? toAddress(fcn.addr) : null };
        byId("dis-title").textContent = fcn ? `${fcn.name} (${formatAddress(toAddress(fcn.addr))})` : hex;
        byId("dis-goto-input").value = hex;
        this.renderListing(ops, address);
        this.highlightFunction();
        // inside a function: who calls it, otherwise: references to the address
        const fcnLabel = fcn ? `${fcn.name} (${formatAddress(this.current.functionAddress)})` : hex;
        await this.showXrefs(this.current.functionAddress ?? address, fcnLabel);
    }

    async showXrefs(address, label) {
        const xrefsId = ++this.xrefsCount;
        const xrefs = (await this.r2.cmdj(`axtj @ ${formatAddress(address)}`)) ?? [];
        if (xrefsId !== this.xrefsCount) {
            return;
        }
        byId("dis-xrefs-title").textContent = `References to ${label}: ${xrefs.length}`;
        byId("dis-xrefs").replaceChildren(
            ...xrefs.map((xref) => {
                const from = toAddress(xref.from);
                const where = xref.fcn_name ? `${xref.fcn_name} ` : "";
                const text = `${formatAddress(from)}  ${(xref.type ?? "").padEnd(5)} ${where}${xref.opcode ?? ""}`;
                return this.link("list-group-item list-group-item-action py-0 px-2 dis-xref", from, text);
            }),
        );
    }

    async loadOps(fcn, hex) {
        if (fcn) {
            return (await this.r2.cmdj(`pdfj @ ${formatAddress(toAddress(fcn.addr))}`))?.ops ?? [];
        }
        return (await this.r2.cmdj(`pdj ${LINEAR_OPS} @ ${hex}`)) ?? [];
    }

    // a link that navigates to `address` inside the viewer
    link(className, address, ...children) {
        const anchor = element("a", className);
        anchor.href = `?addr=${formatAddress(address)}`;
        anchor.title = `go to ${formatAddress(address)}`;
        anchor.append(...children);
        anchor.onclick = (event) => {
            event.preventDefault();
            this.goTo(formatAddress(address));
        };
        return anchor;
    }

    // one instruction: a click on the address shows the references to it, jump and call targets are links
    renderOp(op) {
        const address = toAddress(op.addr);
        const addressCell = element("span", "dis-addr", formatAddress(address));
        addressCell.title = "show the references to this address";
        addressCell.onclick = () => this.showXrefs(address, formatAddress(address));
        const target = getTarget(op);
        const text = op.disasm ?? "invalid";
        const row = element("div", "dis-op");
        row.append(
            addressCell,
            element("span", "dis-bytes", op.bytes ?? ""),
            target === null ? element("span", "dis-disasm", text) : this.link("dis-disasm", target, text),
        );
        return row;
    }

    renderListing(ops, address) {
        const listing = byId("dis-listing");
        const rows = [];
        let targetRow = null;
        for (const op of ops) {
            for (const flag of op.flags ?? []) {
                rows.push(element("div", "dis-flag", `${flag}:`));
            }
            const row = this.renderOp(op);
            if (toAddress(op.addr) === address) {
                row.classList.add("dis-current");
                targetRow = row;
            }
            rows.push(row);
        }
        if (rows.length === 0) {
            rows.push(element("div", "text-muted", "no instructions at this address"));
        }
        listing.replaceChildren(...rows);
        listing.scrollTop = 0;
        if (targetRow !== null) {
            scrollTo(listing, targetRow, true);
        }
    }

    // render the entries of `items` matching the filter into the list `listId`
    renderList(listId, countId, items, getText, renderItem) {
        const { shown, total } = filterItems(items, byId("dis-filter").value, getText, LIST_LIMIT);
        const entries = shown.map(renderItem);
        if (total > shown.length) {
            entries.push(element("div", "list-group-item py-1 px-2 text-muted", `${total - shown.length} more: filter`));
        }
        byId(listId).replaceChildren(...entries);
        byId(countId).textContent = total === items.length ? `${total}` : `${total}/${items.length}`;
    }

    renderFunctions() {
        this.renderList("dis-functions", "dis-function-count", this.functions, (fcn) => fcn.name, (fcn) => {
            const address = toAddress(fcn.addr);
            const item = this.link(
                "list-group-item list-group-item-action py-1 px-2 dis-function",
                address,
                element("span", "", fcn.name),
                element("small", "text-muted ml-2", formatAddress(address)),
            );
            item.dataset.address = address.toString();
            return item;
        });
        if (this.current !== null) {
            this.highlightFunction();
        }
    }

    // a click on a string shows where it is used (it is data: there is nothing to disassemble)
    renderStrings() {
        this.renderList("dis-strings", "dis-string-count", this.strings, (string) => string.string ?? "", (string) => {
            const address = toAddress(string.vaddr);
            const item = element("button", "list-group-item list-group-item-action py-1 px-2 dis-string");
            item.title = `${string.string}\n${formatAddress(address)} (${string.section ?? ""}): show references`;
            item.append(element("span", "", string.string), element("small", "text-muted ml-2", formatAddress(address)));
            item.onclick = () => {
                byId("dis-strings").querySelectorAll(".active").forEach((active) => active.classList.remove("active"));
                item.classList.add("active");
                this.showXrefs(address, `"${string.string}"`);
            };
            return item;
        });
    }

    highlightFunction() {
        const active = this.current.functionAddress?.toString();
        for (const item of byId("dis-functions").children) {
            const isActive = item.dataset.address === active;
            item.classList.toggle("active", isActive);
            if (isActive) {
                scrollTo(byId("dis-functions"), item, false);
            }
        }
    }
}

export function initViewer({ wasmUrl, fileUrl, rawDefaults }) {
    const params = new URLSearchParams(window.location.search);
    new DisassemblyViewer(wasmUrl, fileUrl, parseRawOptions(params), rawDefaults).start(params.get("addr"));
}
