#!/usr/bin/env -S node --
// Launcher for the platform-native canter binary bundled in this package.
// It never logs arguments or environment: credential paths pass through it.
// The `--` keeps Node from consuming CLI flags that collide with its own
// runtime options (e.g. --env-file naming a file connect has not written yet).

import { spawn } from "node:child_process";
import { constants } from "node:os";
import { fileURLToPath } from "node:url";

const SUPPORTED = new Set([
  "darwin-x64",
  "darwin-arm64",
  "linux-x64",
  "linux-arm64",
  "win32-x64",
  "win32-arm64",
]);

const tuple = `${process.platform}-${process.arch}`;
if (!SUPPORTED.has(tuple)) {
  console.error(`canter: no prebuilt binary for ${tuple} (supported: ${[...SUPPORTED].join(", ")})`);
  process.exit(1);
}

const executable = process.platform === "win32" ? "canter.exe" : "canter";
const binary = fileURLToPath(new URL(`../native/${tuple}/${executable}`, import.meta.url));

const child = spawn(binary, process.argv.slice(2), { stdio: "inherit", shell: false });

// Forward termination so the child is never orphaned when this wrapper dies.
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    child.kill(signal);
  });
}

child.on("error", (error) => {
  console.error(`canter: failed to start the bundled binary: ${error.message}`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal === null) {
    process.exit(code === null ? 1 : code);
  }
  // Reflect the child's signal as our own termination reason.
  for (const handled of ["SIGINT", "SIGTERM"]) {
    process.removeAllListeners(handled);
  }
  try {
    process.kill(process.pid, signal);
  } catch {
    process.exit(128 + (constants.signals[signal] ?? 0));
  }
});
