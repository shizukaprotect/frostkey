import { test } from "node:test";
import assert from "node:assert/strict";
import { fromBase32, toBase32 } from "../src/base32.ts";
import { codeFor, counterAt, hotp, otpLink, parseOtp, type OtpHash } from "../src/otp.ts";

const ascii = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(s, (c) => c.charCodeAt(0));

test("Base32: the examples of RFC 4648 section 10, and every length back and forth", () => {
  for (const [plain, coded] of [["", ""], ["f", "MY======"], ["fo", "MZXQ===="], ["foo", "MZXW6==="], ["foob", "MZXW6YQ="], ["fooba", "MZXW6YTB"], ["foobar", "MZXW6YTBOI======"]] as const) {
    assert.equal(toBase32(ascii(plain), true), coded);
    assert.deepEqual(fromBase32(coded), ascii(plain));
  }
  for (let n = 0; n < 60; n++) {
    const bytes = crypto.getRandomValues(new Uint8Array(n));
    assert.deepEqual(fromBase32(toBase32(bytes)), bytes);
  }
  assert.deepEqual(fromBase32("mzxw 6ytb-oi"), ascii("foobar"));
  for (const wrong of ["M", "MZX", "MZXW61", "MZ", "MZXW6=YQ", "mzxw6é"]) assert.equal(fromBase32(wrong), null, wrong);
});

test("HOTP: the table in RFC 4226 appendix D", async () => {
  const codes = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
  for (const [i, code] of codes.entries()) assert.equal(await hotp(ascii("12345678901234567890"), i, 6, "SHA-1"), code);
});

test("TOTP: the table in RFC 6238 appendix B", async () => {
  const keys: Record<OtpHash, string> = { "SHA-1": "12345678901234567890", "SHA-256": "12345678901234567890123456789012", "SHA-512": "1234567890123456789012345678901234567890123456789012345678901234" };
  const table: [number, string, string, string][] = [
    [59, "94287082", "46119246", "90693936"], [1111111109, "07081804", "68084774", "25091201"], [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"], [2000000000, "69279037", "90698825", "38618901"], [20000000000, "65353130", "77737706", "47863826"],
  ];
  for (const [time, ...codes] of table) for (const [i, hash] of (["SHA-1", "SHA-256", "SHA-512"] as const).entries()) {
    const otp = parseOtp(`otpauth://totp/x?secret=${toBase32(ascii(keys[hash]))}&digits=8&algorithm=${hash.replace("-", "")}`);
    assert.equal(await codeFor(otp, counterAt(otp, time)), codes[i], `${hash} at ${time}`);
  }
});

test("otpauth links: read, written and read again", () => {
  const otp = parseOtp("otpauth://totp/ACME%20Co:john@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60");
  assert.deepEqual({ ...otp, secret: otp.secret.length }, { secret: 20, hash: "SHA-256", digits: 8, period: 60, counter: 0, issuer: "ACME Co", account: "john@example.com" });
  assert.deepEqual(parseOtp(otpLink(otp)), otp);
  const counted = parseOtp("otpauth://hotp/x?secret=MZXW6YTB&counter=7");
  assert.deepEqual([counted.period, counted.counter, counterAt(counted, 1e9)], [null, 7, 7]);
  assert.deepEqual(parseOtp(otpLink(counted)), counted);
  assert.equal(parseOtp("  hxdm vjec-JJWS ").digits, 6);
});

test("what is not such a secret is refused, with the reason", () => {
  for (const [text, reason] of [
    ["", /secret first/], ["hello 018", /Base32/], ["https://example.com/?secret=MZXW6YTB", /not for two-step/], ["otpauth://steam/x?secret=MZXW6YTB", /not for two-step/],
    ["otpauth://totp/x?issuer=y", /Base32/], ["otpauth://totp/x?secret=MZXW6YTB&digits=4", /unusual/], ["otpauth://totp/x?secret=MZXW6YTB&period=0", /unusual/],
    ["otpauth://totp/x?secret=MZXW6YTB&algorithm=MD5", /unusual/], ["otpauth-migration://offline?data=x", /Google Authenticator/],
  ] as const) assert.throws(() => parseOtp(text), reason, text);
});
