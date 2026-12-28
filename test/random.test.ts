import { test } from "node:test";
import assert from "node:assert/strict";
import { uuid4, uuid7 } from "../src/random.ts";
import { fold } from "../src/i18n.ts";

test("UUIDs have the version and variant of RFC 9562", () => {
  const seen = new Set<string>();
  for (let i = 0; i < 500; i++) {
    const [a, b] = [uuid4(), uuid7(1_798_000_000_000 + i)];
    assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.match(b, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    seen.add(a).add(b);
  }
  assert.equal(seen.size, 1000);
  assert.ok(uuid7(1_798_000_000_000) < uuid7(1_798_000_000_001));
  assert.ok(uuid7(0x017f22e279b0).startsWith("017f22e2-79b0-7"), "the time in the example of RFC 9562 A.6");
});

test("the search treats Turkish letters like plain ones", () => {
  for (const word of ["Şifre", "ŞİFRE", "SIFRE", "şıfre"]) assert.equal(fold(word), "sifre");
});
