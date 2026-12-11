// Offline check run before every publish: loads the SDK and checks hashing and code formatting.
const assert = require("assert");
const DS = require("..");
(async () => {
  assert.strictEqual(typeof DS.create, "function");
  assert.strictEqual(typeof DS.verify, "function");
  assert.strictEqual(await DS.sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const c = DS.formatCode("b03f3ebc78d6a50b");
  assert.ok(/^DS-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/.test(c), c);
  console.log("selftest ok", c);
})().catch(e => { console.error(e); process.exit(1); });
