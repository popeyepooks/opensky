const rules = [
  {
    id: "recursive-delete",
    reason:
      "Recursive or force deletion targets a root, system directory, or broad wildcard.",
    pattern:
      /\brm\b(?=[^;&|]*\s-[a-z]*r[a-z]*(?:\s|$))(?=[^;&|]*\s-[a-z]*f[a-z]*(?:\s|$))[^;&|]*(?:\s\/(?:\*|$|\s)|\s[a-z]:\/(?:$|windows\/(?:system32|syswow64)(?:\/|$))|\s\S*\*)/i,
  },
  {
    id: "recursive-delete",
    reason: "Recursive forced Windows deletion is blocked.",
    pattern: /\b(?:del|erase)\b(?=[^;&|]*\/f)(?=[^;&|]*\/s)(?=[^;&|]*\/q)/i,
  },
  {
    id: "recursive-delete",
    reason: "Recursive forced Windows directory deletion is blocked.",
    pattern: /\b(?:rd|rmdir)\b(?=[^;&|]*\/s)(?=[^;&|]*\/q)/i,
  },
  {
    id: "recursive-delete",
    reason: "Recursive forced PowerShell deletion is blocked.",
    pattern: /\bremove-item\b(?=[^;&|]*-recurse)(?=[^;&|]*-force)/i,
  },
  {
    id: "disk-partition",
    reason: "Disk partitioning tools can irreversibly change a drive.",
    pattern: /\bdiskpart\b/i,
  },
  {
    id: "disk-format",
    reason: "Disk and volume formatting commands are blocked.",
    pattern: /\b(?:format(?:\.com)?|mkfs(?:\.[a-z0-9_-]+)?|clear-disk)\b/i,
  },
  {
    id: "boot-configuration",
    reason: "Boot configuration changes are blocked.",
    pattern: /\bbcdedit\b/i,
  },
  {
    id: "system-registry",
    reason: "Deleting system registry keys is blocked.",
    pattern: /\breg(?:\.exe)?\s+delete\b[^;&|]*\bhklm\b/i,
  },
  {
    id: "system-directory",
    reason: "Writing to Windows system directories is blocked.",
    pattern:
      /\b(?:copy|move|del|erase|remove-item|set-content|out-file|new-item|rename-item|takeown|icacls)\b[^;&|]*[a-z]:\/windows\/(?:system32|syswow64)(?:\/|$)/i,
  },
  {
    id: "security-disable",
    reason: "Disabling Defender or the Windows firewall is blocked.",
    pattern:
      /\b(?:set-mppreference\b[^;&|]*-disablerealtimemonitoring\s+(?:\$true|1)|netsh\s+advfirewall\b[^;&|]*\bstate\s+off|set-netfirewallprofile\b[^;&|]*-enabled\s+\$false|set-service\b[^;&|]*(?:windefend|mpssvc)\b[^;&|]*-startuptype\s+disabled|sc(?:\.exe)?\s+(?:config|stop)\s+(?:windefend|mpssvc)\b[^;&|]*disabled|reg(?:\.exe)?\s+add\b[^;&|]*\bhklm\b[^;&|]*(?:defender|firewall)[^;&|]*(?:disable|enabled)|\bufw\s+disable\b|systemctl\s+disable\b[^;&|]*(?:firewalld|ufw))/i,
  },
  {
    id: "mass-process-kill",
    reason: "Mass forced process termination is blocked.",
    pattern: /\btaskkill\b(?=[^;&|]*\/f)(?=[^;&|]*\/im\s+\*)/i,
  },
  {
    id: "critical-process-kill",
    reason: "Terminating a critical Windows process is blocked.",
    pattern:
      /\b(?:taskkill\b(?=[^;&|]*\/f)[^;&|]*\/im\s+(?:explorer|csrss|winlogon|services|lsass|smss|wininit)\.exe|stop-process\b(?=[^;&|]*-force)[^;&|]*-name\s+(?:explorer|csrss|winlogon|services|lsass|smss|wininit)(?:\.exe)?|(?:pkill|killall)\b[^;&|]*\b(?:systemd|init|csrss|winlogon|lsass|explorer)\b)/i,
  },
  {
    id: "host-process-kill",
    reason: "Terminating the assistant host process is blocked.",
    pattern:
      /\b(?:taskkill\b(?=[^;&|]*\/f)[^;&|]*\/im\s+(?:electron|opensky)(?:\.exe)?|stop-process\b(?=[^;&|]*-force)[^;&|]*-name\s+(?:electron|opensky)(?:\.exe)?|stop-process\b(?=[^;&|]*-force)[^;&|]*-id\s+\$pid|(?:pkill|killall)\b[^;&|]*\b(?:electron|opensky)\b|kill\b[^;&|]*\s(?:\$\$|\$ppid))/i,
  },
  {
    id: "mass-process-kill",
    reason: "Mass forced process termination is blocked.",
    pattern:
      /\b(?:stop-process\b(?=[^;&|]*-force)[^;&|]*-name\s+\*|pkill\b[^;&|]*-f\s+\*|killall\b[^;&|]*\*)/i,
  },
  {
    id: "critical-process-kill",
    reason: "Terminating a critical Unix process is blocked.",
    pattern: /\bkill\b[^;&|]*\s-(?:9|kill)\s+(?:1|0)\b/i,
  },
  {
    id: "remote-pipe-execution",
    reason: "Blindly piping downloaded content to a shell is blocked.",
    pattern: /\b(?:curl|wget)\b[^;&|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i,
  },
  {
    id: "remote-pipe-execution",
    reason: "Evaluating content fetched from the network is blocked.",
    pattern:
      /\b(?:invoke-expression|iex)\b[^;&|]*\b(?:invoke-webrequest|iwr|downloadstring)\b/i,
  },
  {
    id: "privilege-escalation",
    reason: "Privilege escalation commands are blocked.",
    pattern:
      /\b(?:sudo|doas|pkexec|su\s+-c|runas(?:\.exe)?|start-process\b[^;&|]*-verb\s+runas)\b/i,
  },
];

function normalizeCommand(command) {
  return String(command)
    .toLowerCase()
    .replace(/["'`^]/g, "")
    .replace(/\\\s*\r?\n/g, " ")
    .replace(/--recursive\b/g, "-r")
    .replace(/--force\b/g, "-f")
    .replace(/\\/g, "/")
    .replace(/\s+/g, " ")
    .trim();
}

function inspectCommand(command) {
  const normalized = normalizeCommand(command);
  for (const { id, reason, pattern } of rules)
    if (pattern.test(normalized))
      return { ok: false, code: "COMMAND_BLOCKED", rule: id, reason };
  return { ok: true };
}

class CommandBlockedError extends Error {
  constructor(result) {
    super(`Blocked by local safety rule "${result.rule}": ${result.reason}`);
    this.name = "CommandBlockedError";
    this.code = result.code;
    this.rule = result.rule;
    this.result = result;
  }
}

function assertSafeCommand(command) {
  const result = inspectCommand(command);
  if (!result.ok) throw new CommandBlockedError(result);
  return result;
}

module.exports = {
  CommandBlockedError,
  assertSafeCommand,
  inspectCommand,
  normalizeCommand,
};
