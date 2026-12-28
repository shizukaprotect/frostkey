// Built from extension/popup.ts by scripts/extension.mjs. Source: https://github.com/shizukaprotect/frostkey
(() => {
"use strict";
const m0 = (() => {

"use strict";
const api = (globalThis.browser ?? globalThis.chrome);
const say = (name) => api.i18n.getMessage(name);
const list = document.getElementById("list");
document.documentElement.lang = api.i18n.getUILanguage();
for (const el of document.querySelectorAll("[data-say]"))
    el.textContent = say(el.dataset["say"]);
async function draw() {
    const { off } = await api.storage.local.get(["off"]), sites = Array.isArray(off) ? off.filter((x) => typeof x === "string").sort() : [];
    document.getElementById("none").hidden = sites.length > 0;
    list.replaceChildren(...sites.map((site) => {
        const item = document.createElement("li"), b = Object.assign(document.createElement("button"), { type: "button", textContent: say("turnOn") });
        b.setAttribute("aria-label", `${say("turnOn")}: ${site}`);
        b.addEventListener("click", () => { void api.storage.local.set({ off: sites.filter((x) => x !== site) }).then(draw); });
        item.append(site || say("thisPage"), b);
        return item;
    }));
}
void draw();

return {  };
})();
})();
