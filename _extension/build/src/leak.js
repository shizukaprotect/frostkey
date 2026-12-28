// Finds keys, tokens and passwords in a text. The same rules, checks and classifier as HushHound
// (github.com/shizukaprotect/hushhound, by the same author), written again for the browser and compared with it.
import model from "./leak-model.js";
import rules, {} from "./leak-rules.js";
export const GUESSED = "ml-secret";
// ---------- what a value looks like ----------
const utf8 = new TextEncoder();
const HAS_WIDE = /[^\u0000-\u007f]/;
/** One character per byte of UTF-8. The classifier was trained on bytes. */
const asBytes = (s) => (HAS_WIDE.test(s) ? Array.from(utf8.encode(s), (b) => String.fromCharCode(b)).join("") : s);
const fromBytes = (s) => (HAS_WIDE.test(s) ? new TextDecoder().decode(Uint8Array.from(s, (c) => c.charCodeAt(0))) : s);
const lowerAscii = (s) => s.replace(/[A-Z]+/g, (x) => x.toLowerCase());
/** Bits of information per character, from how often each one occurs. */
const entropy = (value) => entropyOfBytes(asBytes(value));
function entropyOfBytes(v) {
    const counts = new Map();
    for (const c of v)
        counts.set(c, (counts.get(c) ?? 0) + 1);
    let h = 0;
    for (const n of counts.values())
        h -= (n / v.length) * Math.log2(n / v.length);
    return h;
}
const EXAMPLES = ("example sample dummy placeholder changeme change_me your_ your- yourkey yoursecret insert replace redacted xxxx **** .... todo fixme test notreal not_real fake test1234 password123 secret123 " +
    "< > ${ {{ %( process.env os.environ getenv env( env. vault:").split(" ");
const FAKES = new Set("password passwd pass secret pwd admin root user username 123456 12345678 qwerty letmein hunter2 foobar foo bar pa55word p@ssw0rd p@ssword postgres mysql guest".split(" "));
/** A template, a variable or an example instead of a secret. */
export function isExample(v) {
    const l = v.toLowerCase();
    if (FAKES.has(l) || EXAMPLES.some((w) => l.includes(w)))
        return true;
    if (v && [...v].every((c) => c === v[0]))
        return true;
    for (let size = 2; size <= 12 && size * 3 <= v.length; size++) {
        const times = Math.floor(v.length / size);
        if (v.slice(0, size).repeat(times) === v.slice(0, times * size))
            return true;
    }
    return false;
}
const classes = (v) => Number(/[a-z]/.test(v)) + Number(/[A-Z]/.test(v)) + Number(/[0-9]/.test(v)) + Number(/[^A-Za-z0-9]/.test(v));
const isHex = (v) => /^[0-9A-Fa-f]*$/.test(v);
function looksRandom(value) {
    const v = asBytes(value);
    if (v.length < 16 || isExample(value))
        return false;
    const h = entropy(value);
    return isHex(v) ? v.length >= 32 && h >= 3 : h >= 3.5 && classes(v) >= 2;
}
/** How often letters and digits change between small, capital and digit: often in random text, seldom in words. */
function classChanges(v) {
    let before = -1, steps = 0, changes = 0;
    for (const c of v) {
        const now = c >= "a" && c <= "z" ? 0 : c >= "A" && c <= "Z" ? 1 : c >= "0" && c <= "9" ? 2 : -1;
        if (now < 0)
            continue;
        if (before >= 0) {
            steps++;
            if (now !== before)
                changes++;
        }
        before = now;
    }
    return steps ? changes / steps : 0;
}
const strongPassword = (value) => {
    const v = asBytes(value);
    return v.length >= 8 && v.length <= 64 && !/[ \t]/.test(v) && !isExample(value) && classes(v) >= 3 && entropy(value) >= 2.5;
};
// ---------- checks of single rules ----------
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/** GitHub and npm put a checksum at the end of their tokens, so made-up ones can be told apart. */
export function tokenChecksum(body) {
    let c = 0xffffffff;
    for (let i = 0; i < body.length; i++) {
        c ^= body.charCodeAt(i);
        for (let k = 0; k < 8; k++)
            c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    let n = ~c >>> 0, out = "";
    for (let i = 0; i < 6; i++, n = Math.floor(n / 62))
        out = BASE62[n % 62] + out;
    return out;
}
const hasChecksum = (v) => { const body = v.slice(4); return body.length === 36 && tokenChecksum(body.slice(0, 30)) === body.slice(30); };
const WORDS = /^[A-Za-z]+(?:[-_./|:][A-Za-z]*)*$/, CONSTANT = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/, HEX_GROUPS = /^[0-9a-fA-F]+(?:-[0-9a-fA-F]+)+$/;
const STORED_HASH = /^(?:pbkdf2_sha\d+\$|bcrypt(?:_sha256)?\$|argon2|scrypt\$|md5\$|sha1\$|crypt\$|\$2[abxy]?\$|\$argon2|\$[156]\$|\$y\$|\{SSHA\}|\{SHA\})/;
function plausible(v) {
    if (/^(\/|\.\/|\.\.\/|~\/)/.test(v) || v.includes("://") || /^(gh[pousr]_|npm_)/.test(v))
        return false;
    if (WORDS.test(v) || CONSTANT.test(v) || HEX_GROUPS.test(v) || STORED_HASH.test(v))
        return false;
    return classChanges(v) >= 0.3 && /[0-9]/.test(v) && /[A-Za-z]/.test(v);
}
function plausibleSql(v) {
    if (isExample(v) || /^[$<{%:@?*]/.test(v) || STORED_HASH.test(v) || (WORDS.test(v) && v.length < 10))
        return false;
    return /[0-9!#&+\-_.,^~]/.test(v) || classChanges(v) >= 0.3;
}
function userAndPassword(v) {
    let text;
    try {
        const body = v.replace(/=+$/, "");
        if (body.length % 4 === 1)
            return false;
        text = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(body), (c) => c.charCodeAt(0)));
    }
    catch {
        return false;
    }
    const cut = text.indexOf(":"), password = text.slice(cut + 1);
    if (text === "Aladdin:open sesame")
        return false; // the example of RFC 7617
    return cut > 0 && utf8.encode(password).length >= 4 && !isExample(password);
}
const notVariable = (v) => !isExample(v) && !v.startsWith("$");
const CHECKS = {
    "github-pat": hasChecksum, "npm-token": hasChecksum, "aws-access-key-id": (v) => !v.endsWith("EXAMPLE"),
    "sql-password": plausibleSql, "sql-password-quoted": plausibleSql, "url-credentials": notVariable, "curl-user-password": notVariable,
    "basic-auth-header": userAndPassword, "docker-config-auth": userAndPassword, "bearer-token-header": (v) => plausible(v) && !v.startsWith("eyJ"),
    "npmrc-auth": (v) => !v.startsWith("npm_"), "generic-secret": plausible,
};
/** Cheap tests of the line, before the slower pattern runs. */
const BEFORE = {
    "salesforce-access-token": (l) => l.includes("!"),
    "nats-nkey-seed": (l) => /S[UAONCX]A/.test(l),
    "generic-secret": (line) => {
        const l = line.toLowerCase();
        for (const n of ["secret", "token", "passw", "pwd", "key", "auth", "cred"])
            for (let i = l.indexOf(n); i >= 0; i = l.indexOf(n, i + n.length)) {
                const at = i + n.length, sign = l.slice(at, at + 25).search(/[=:]/);
                if (sign >= 0 && l.length - (at + sign) > 16)
                    return true;
            }
        return false;
    },
};
const READY = rules.map((r) => ({ ...r, pattern: new RegExp(r.find, r.i ? "dgsi" : "dgs"), not: r.reject ? new RegExp(r.reject, "i") : null }));
/** Rules by their words, so that a line without any of them costs little. */
const BY_WORD = new Map();
READY.forEach((r, i) => { for (const w of r.words)
    BY_WORD.set(w, [...(BY_WORD.get(w) ?? []), i]); });
const ALL_WORDS = [...BY_WORD.keys()];
const NAME_WORDS = "pass pw secret token cred apikey priv auth key salt session sid cookie otp totp bearer jwt nonce seed pin sig hmac".split(" ");
const NAME_WORD = new RegExp(NAME_WORDS.join("|"), "i");
function match(r, line, from, to) {
    const part = line.slice(from, to), hits = [];
    if (BEFORE[r.id]?.(part) === false)
        return { hits, edge: false };
    for (const m of part.matchAll(r.pattern)) {
        const [a, b] = m.indices[0];
        if ((a === 0 && from > 0) || (b === part.length && to < line.length))
            return { hits: [], edge: true };
        if (r.glued && from + a > 0 && r.glued.includes(line[from + a - 1]))
            continue;
        const at = m.indices[1], value = m[1];
        if (!at || !value)
            continue;
        if (r.not?.test(m[0]) || (r.random && !looksRandom(value)) || CHECKS[r.id]?.(value) === false)
            continue;
        if (r.least !== undefined && (isExample(value) || entropy(value) < r.least))
            continue;
        hits.push({ rule: r.id, about: r.about, high: r.high, start: from + at[0], value });
    }
    return { hits, edge: false };
}
const LONG = 4096;
/** In a very long line only the surroundings of a rule's words are searched. */
function matchLong(r, line, lower) {
    if (line.length <= LONG)
        return match(r, line, 0, line.length).hits;
    const parts = [];
    for (const w of r.words)
        for (let i = lower.indexOf(w); i >= 0; i = lower.indexOf(w, i + w.length))
            parts.push([Math.max(0, i - 1024), Math.min(line.length, i + w.length + 8192)]);
    parts.sort((x, y) => x[0] - y[0]);
    const joined = [];
    for (const [a, b] of parts) {
        const last = joined.at(-1);
        if (last && a <= last[1])
            last[1] = Math.max(last[1], b);
        else
            joined.push([a, b]);
    }
    const out = [];
    for (const [a, b] of joined) {
        const { hits, edge } = match(r, line, a, b);
        if (edge)
            return match(r, line, 0, line.length).hits;
        out.push(...hits);
    }
    return out;
}
const STEMS = "password passwd passphrase secret token credential apikey privatekey privkey authorization passcode".split(" ");
const SHORT = new Set("pass pwd pw key keys auth cred creds salt session sessionid sid cookie otp totp bearer jwt nonce seed pin signature sig hmac private".split(" "));
const NOT_SECRET = new Set("magic handshake example sample dummy fake placeholder mock".split(" "));
function secretName(name) {
    const parts = name.replace(/([a-z])(?=[A-Z])/g, "$1 ").toLowerCase().split(/[^a-z0-9]+/).filter((p) => p && p.length <= 64);
    if (parts.some((p) => NOT_SECRET.has(p)))
        return false;
    if (parts.some((p) => SHORT.has(p)))
        return true;
    return name.length <= 128 && STEMS.some((w) => name.toLowerCase().includes(w));
}
const PUBLIC_HASH = /^(?:(?:sha1|sha224|sha256|sha384|sha512|md5|h1|blake2b?)[:-]|pbkdf2|\$(?:2[aby]|argon2i?d?|[1567]|apr1|y|gy|sha1|md5)\$|\{S?SHA)/;
const NAME_CHAR = /[A-Za-z0-9_.$@-]/;
const isSpace = (c) => c === " " || c === "\t";
/** Trims like Go does; the line is bytes, so the spaces of Unicode are looked for in the decoded text. */
const padded = (v) => { const s = fromBytes(v); return /^[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]|[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]$/.test(s); };
function valueAfter(line, at, kind) {
    const n = line.length;
    let j = at, op;
    if (kind === "xml") {
        if (line[j] !== ">")
            return null;
        let k = j + 1;
        while (k < n && line[k] !== "<" && k - j <= 300)
            k++;
        return k >= n || k - j - 1 < 4 ? null : { kind, op: ">", start: j + 1, value: line.slice(j + 1, k), quoted: false };
    }
    if (kind === "flag") {
        if (line[j] !== " " && line[j] !== "=")
            return null;
        op = "--";
        j++;
    }
    else {
        while (j < n && "\"']\\".includes(line[j]))
            j++;
        while (isSpace(line[j]))
            j++;
        if (j >= n)
            return null;
        const two = line.slice(j, j + 2);
        if (two === ":=" || two === "=>" || two === "->") {
            op = two;
            j += 2;
        }
        else if (line[j] === "=" || line[j] === ":") {
            if (line[j + 1] === "=" || line[j + 1] === ":")
                return null; // a comparison or a scope
            op = line[j++];
        }
        else if (line[j] === "(") {
            kind = "call";
            op = "(";
            j++;
        }
        else
            return null;
    }
    while (isSpace(line[j]))
        j++;
    if (j >= n)
        return null;
    if (line[j] === "\\" && (line[j + 1] === '"' || line[j + 1] === "'")) { // JSON inside a string
        const k = line.slice(j + 2).indexOf(`\\${line[j + 1]}`), v = line.slice(j + 2, j + 2 + k);
        return k < 4 || k > 300 || padded(v) ? null : { kind, op, quoted: true, start: j + 2, value: v };
    }
    const q = line[j];
    if (q === '"' || q === "'" || q === "`") {
        const k = line.indexOf(q, j + 1) - j - 1, v = line.slice(j + 1, j + 1 + k);
        return k < 4 || k > 300 || padded(v) ? null : { kind, op, quoted: true, start: j + 1, value: v };
    }
    if (kind === "call")
        return null; // only literal arguments
    let k = j;
    while (k < n && k - j < 300 && !" \t\"'`,;()[]{}".includes(line[k]))
        k++;
    if (k - j < 4 || line[k] === "(" || line[k] === "[")
        return null;
    return { kind, op, quoted: false, start: j, value: line.slice(j, k) };
}
function candidates(line) {
    const out = [];
    if (line.length > 4000)
        return out;
    for (let i = 0; i < line.length;) {
        const word = NAME_WORDS.find((w) => lowerAscii(line.slice(i, i + w.length)) === w);
        if (!word) {
            i++;
            continue;
        }
        let s = i, e = i + word.length;
        while (s > 0 && s > i - 60 && NAME_CHAR.test(line[s - 1]))
            s--;
        while (e < line.length && e < i + word.length + 60 && NAME_CHAR.test(line[e]))
            e++;
        i = e;
        let name = line.slice(s, e), kind = "assign";
        if (name.startsWith("-") && (s === 0 || isSpace(line[s - 1]))) {
            kind = "flag";
            name = name.replace(/^-+/, "");
        }
        else if (line[s - 1] === "<")
            kind = "xml";
        name = name.replace(/[.-]+$/, "");
        if (!secretName(name))
            continue;
        let c = valueAfter(line, e, kind);
        if (!c)
            continue;
        if (name.toLowerCase() === "key" && c.quoted) { // <add key="DbPassword" value="..."/>
            const end = c.start + c.value.length + 1, v = lowerAscii(line.slice(end)).indexOf("value");
            if (v < 0 || v > 4)
                continue;
            const other = valueAfter(line, end + v + 5, "assign");
            if (!other || !secretName(c.value))
                continue;
            name = c.value;
            c = other;
            i = c.start + c.value.length;
        }
        if (!PUBLIC_HASH.test(c.value))
            out.push({ ...c, name });
    }
    return out;
}
const ends = (path, list) => { const file = path.slice(path.lastIndexOf("/") + 1), dot = file.lastIndexOf("."); return dot >= 0 && list.split(" ").includes(file.slice(dot + 1).toLowerCase()); };
const TEST_PATH = /(^|\/)(tests?|__tests__|specs?|testdata|test-data|testing|fixtures?|__fixtures__|__mocks__|mocks?|e2e)\/|(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|_test\.py|_spec\.rb|tests?\.(java|kt|cs))$|(^|\/)test_[^/]+\.py$/;
/** What the model looks at, in its order. */
function features(c, line, file) {
    const v = c.value, n = v.length, count = (re) => v.match(re)?.length ?? 0, has = (s, ...words) => words.some((w) => s.includes(w));
    const small = count(/[a-z]/g), capital = count(/[A-Z]/g), digit = count(/[0-9]/g), other = n - small - capital - digit;
    const letters = small + capital, longest = Math.max(0, ...(v.match(/[A-Za-z]+/g) ?? []).map((r) => r.length));
    const h = entropyOfBytes(v), name = c.name.toLowerCase(), path = file.toLowerCase(), all = line.toLowerCase(), base = path.slice(path.lastIndexOf("/") + 1);
    const start = line.replace(/^[\t-\r ]+/, ""), count2 = v.split(v.slice(0, 2)).length - 1;
    const value = fromBytes(v);
    return [
        n, Math.log1p(n), h, h / Math.max(1, Math.log2(n + 1)), classChanges(v),
        small / n, capital / n, digit / n, other / n, Number(small > 0) + Number(capital > 0) + Number(digit > 0) + Number(other > 0),
        /^[0-9a-fA-F]+$/.test(v), /^[A-Za-z0-9+/_-]+={0,2}$/.test(v), UUID.test(v), digit === n, /[%+]/.test(v), longest, letters ? count(/[aeiou]/gi) / letters : 0,
        isExample(value), WORDS.test(v), CONSTANT.test(v), v.startsWith("/") || v.startsWith("./") || v.includes("://"),
        /^\$|\$\{|\{\{|%\(|^@|process\.env|os\.environ|getenv|\.get\(|System\./.test(v), /[()]/.test(v), n >= 4 && ([...v].every((x) => x === v[0]) || count2 === Math.floor(n / 2)),
        c.quoted, c.op === ":", c.op === "=" || c.op === ":=", c.op === "=>" || c.op === "->", c.kind === "call", c.kind === "flag", c.kind === "xml",
        has(name, "pass", "pwd"), has(name, "secret"), has(name, "token"), has(name, "key"), has(name, "auth"), has(name, "api"), has(name, "private"), has(name, "salt"), has(name, "session", "cookie"),
        has(name, "client"), has(name, "hash", "sign", "nonce"), has(name, "id"), has(name, "user", "login"), has(name, "url", "uri", "host", "endpoint"), has(name, "file", "path", "dir"),
        has(name, "type", "name", "len", "size", "count", "field"), name.length,
        TEST_PATH.test(path), has(path, "/doc", "docs/", "readme"), has(path, "example", "sample", "demo", "tutorial"),
        ends(path, "go py js ts jsx tsx java kt cs rb php c cc cpp h rs swift scala m sh ps1 groovy"), ends(path, "yml yaml json ini cfg conf toml properties xml config tf hcl"), ends(path, "md txt rst adoc html ipynb"),
        base.startsWith(".env") || ends(path, "env"), /^(\/\/|#|\*|\/\*|<!--)/.test(start), has(all, "example", "sample", "dummy", "fake", "todo", "changeme", "your_", "xxxx"), Math.log1p(line.length),
        lowerAscii(v) === lowerAscii(c.name),
    ].map(Number);
}
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
function score(x) {
    let sum = model.init;
    for (const [feature, limit, left, right, value] of model.trees) {
        let n = 0;
        while (feature[n] >= 0)
            n = x[feature[n]] <= limit[n] ? left[n] : right[n];
        sum += model.rate * value[n];
    }
    return 1 / (1 + Math.exp(-sum));
}
const LOCKS = new Set(("package-lock.json yarn.lock pnpm-lock.yaml uv.lock poetry.lock pipfile.lock cargo.lock go.sum composer.lock gemfile.lock podfile.lock pubspec.lock packages.lock.json bun.lock flake.lock mix.lock").split(" "));
function classify(line, file, hits) {
    if (LOCKS.has(file.slice(file.lastIndexOf("/") + 1).toLowerCase()))
        return;
    const bytes = asBytes(line), found = new Set(hits.map((h) => asBytes(h.value))), docs = ends(file, "md markdown rst txt adoc html htm");
    for (const c of candidates(bytes)) {
        if ([...found].some((f) => f.includes(c.value) || c.value.includes(f)))
            continue;
        const value = fromBytes(c.value);
        if (isExample(value))
            continue;
        const p = score(features(c, bytes, file));
        if (p < model.threshold)
            continue;
        const strong = (p >= model.medium && looksRandom(value)) || (p >= 0.9 && strongPassword(value));
        if (!strong || UUID.test(value) || docs || /^[ \t]*(#|\/\/|\*|\/\*|--|;)/.test(line))
            continue;
        found.add(c.value);
        hits.push({ rule: GUESSED, about: "Secret-looking value", high: false, start: fromBytes(bytes.slice(0, c.start)).length, value, sure: Math.round(p * 100) / 100 });
    }
}
/** The findings on one line, as HushHound has them. */
export function scanLine(line, file = "") {
    if (line.length < 8)
        return [];
    const lower = lowerAscii(line), chosen = new Set();
    for (const w of ALL_WORDS)
        if (lower.includes(w))
            for (const i of BY_WORD.get(w))
                chosen.add(i);
    let hits = [...chosen].sort((a, b) => a - b).flatMap((i) => matchLong(READY[i], line, lower));
    const special = hits.filter((h) => h.rule !== "generic-secret");
    hits = hits.filter((h) => h.rule !== "generic-secret" || !special.some((s) => h.value.includes(s.value)));
    if (NAME_WORD.test(lower))
        classify(line, file, hits);
    return hits;
}
/** Goes through a text line by line and says how far it is, so that the caller can take breaks. */
function* walk(text, file) {
    const out = [];
    let at = 0, number = 0, keyUntil = -1;
    for (const raw of text.split("\n")) {
        const line = raw.replace(/\r$/, "");
        number++;
        if (at >= keyUntil)
            for (const h of scanLine(line, file)) {
                let start = at + h.start, end = start + h.value.length;
                if (h.rule === "private-key" || h.rule === "putty-private-key") { // the rule sees the first line; the key is what follows
                    const rest = text.slice(start), close = h.rule === "private-key" ? /-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/.exec(rest) : /Private-MAC: \S*/.exec(rest);
                    end = close ? start + close.index + close[0].length : h.rule === "private-key" ? start + /^.*(?:(?:\\n|\s)*[A-Za-z0-9+/=:,. -]{16,})*/.exec(rest)[0].length : text.length;
                    keyUntil = end;
                }
                out.push({ rule: h.rule, about: h.about, high: h.high, start, end, line: number, ...(h.sure !== undefined ? { sure: h.sure } : {}) });
            }
        at += raw.length + 1;
        yield at / text.length;
    }
    return out.sort((a, b) => a.start - b.start || b.end - a.end);
}
/** Everything in a text, by place, at once. */
export function findLeaksNow(text, file = "") {
    const steps = walk(text, file);
    for (;;) {
        const step = steps.next();
        if (step.done)
            return step.value;
    }
}
/** The same for long texts. `pause` is called now and then, so that a page stays alive. */
export async function findLeaks(text, file = "", pause) {
    const steps = walk(text, file);
    for (let clock = Date.now();;) {
        const step = steps.next();
        if (step.done)
            return step.value;
        if (pause && Date.now() - clock > 40) {
            await pause(step.value);
            clock = Date.now();
        }
    }
}
/** The text with every finding blacked out. */
export function redact(text, leaks, label) {
    let out = "", at = 0;
    // the same value elsewhere goes too, also where no rule would see it
    const spans = [];
    for (const value of new Set(leaks.map((l) => text.slice(l.start, l.end))))
        for (let i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + value.length))
            spans.push([i, i + value.length]);
    for (const [a, b] of spans.sort((x, y) => x[0] - y[0] || y[1] - x[1])) {
        if (b <= at)
            continue;
        if (a >= at)
            out += text.slice(at, a) + label;
        at = b;
    }
    return out + text.slice(at);
}
