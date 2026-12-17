const keys = [
  { accelerator: "NumLock", action: "approve", label: "Num Lock" },
  { accelerator: "numdiv", action: "cancel", label: "Numpad Divide" },
];

function registerApprovalKeys(globalShortcut, actions, warn = console.warn) {
  const registered = [];
  for (const { accelerator, action, label } of keys) {
    try {
      if (globalShortcut.register(accelerator, actions[action]))
        registered.push(accelerator);
      else
        warn(
          `Could not register ${label}; another app or the operating system may use it.`,
        );
    } catch (error) {
      warn(`Could not register ${label}: ${error.message}`);
    }
  }
  let active = true;
  return () => {
    if (!active) return;
    active = false;
    for (const key of registered) globalShortcut.unregister(key);
  };
}

module.exports = { registerApprovalKeys };
