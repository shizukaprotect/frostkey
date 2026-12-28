// The little window behind the icon: where the guard is off, and a way to turn it on again.
interface Storage { get(keys: string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> }
interface Extension { i18n: { getMessage(name: string): string; getUILanguage(): string }; storage: { local: Storage } }
const api = ((globalThis as { browser?: Extension }).browser ?? (globalThis as unknown as { chrome: Extension }).chrome);
const say = (name: string): string => api.i18n.getMessage(name);
const list = document.getElementById("list")!;

document.documentElement.lang = api.i18n.getUILanguage();
for (const el of document.querySelectorAll<HTMLElement>("[data-say]")) el.textContent = say(el.dataset["say"]!);
async function draw(): Promise<void> {
  const { off } = await api.storage.local.get(["off"]), sites = Array.isArray(off) ? off.filter((x): x is string => typeof x === "string").sort() : [];
  document.getElementById("none")!.hidden = sites.length > 0;
  list.replaceChildren(...sites.map((site) => {
    const item = document.createElement("li"), b = Object.assign(document.createElement("button"), { type: "button", textContent: say("turnOn") });
    b.setAttribute("aria-label", `${say("turnOn")}: ${site}`);
    b.addEventListener("click", () => { void api.storage.local.set({ off: sites.filter((x) => x !== site) }).then(draw); });
    item.append(site || say("thisPage"), b);
    return item;
  }));
}
void draw();
