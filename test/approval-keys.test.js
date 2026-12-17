const test = require("node:test");
const assert = require("node:assert/strict");
const { registerApprovalKeys } = require("../app/controls/approval-keys");

function keyboard(taken = []) {
  const registered = new Map();
  return {
    registered,
    register(key, callback) {
      if (taken.includes(key) || registered.has(key)) return false;
      registered.set(key, callback);
      return true;
    },
    unregister(key) {
      registered.delete(key);
    },
  };
}

test("Num Lock approves and Numpad Divide cancels only the current pending action", () => {
  const keys = keyboard();
  const calls = [];
  const unregister = registerApprovalKeys(keys, {
    approve: () => calls.push("approve"),
    cancel: () => calls.push("cancel"),
  });

  assert.deepEqual([...keys.registered.keys()], ["NumLock", "numdiv"]);
  keys.registered.get("numdiv")();
  keys.registered.get("NumLock")();
  assert.deepEqual(calls, ["cancel", "approve"]);
  unregister();
  assert.equal(keys.registered.size, 0);
});

test("unavailable approval keys warn without disabling the other key", () => {
  const keys = keyboard(["NumLock"]);
  const warnings = [];
  const unregister = registerApprovalKeys(
    keys,
    { approve() {}, cancel() {} },
    (message) => warnings.push(message),
  );

  assert.deepEqual([...keys.registered.keys()], ["numdiv"]);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /Num Lock/);
  unregister();
});
