// Post-install smoke test for the packed @canter/cli tarball. Run from a clean
// consumer directory after `npm install --ignore-scripts <tgz>`; not shipped
// in the package (files only includes bin/ and native/).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

// Exercise the real installed shim: the cmd shim on Windows, the posix
// symlink elsewhere — never Git Bash's view of .bin on Windows.
const exe = process.platform === "win32" ? ".\\node_modules\\.bin\\canter.cmd" : "./node_modules/.bin/canter";
const run = (args) =>
  spawnSync(exe, args, { shell: process.platform === "win32", encoding: "utf8" });

const expectedVersion = JSON.parse(readFileSync("node_modules/@canter/cli/package.json", "utf8")).version;
const version = run(["version"]);
assert.equal(version.error, undefined);
assert.equal(version.status, 0);
assert.equal(version.stdout.trim(), expectedVersion);

const help = run(["help"]);
assert.equal(help.status, 0);
assert.match(help.stdout, /connect/);
assert.match(help.stdout, /bootstrap/);
for (const command of ["auth whoami", "sandbox list", "ci status", "ci inspect", "login", "logout", "vps connect"]) {
  assert.ok(help.stdout.includes(command), `help is missing ${command}`);
}
assert.doesNotMatch(help.stdout, /operator/i);
assert.doesNotMatch(help.stdout, /canter (apply|destroy|host)/);

const bogus = run(["bogus-command"]);
assert.equal(bogus.status, 1);

// The Go binary must see --env-file: a missing file is its own exit 1 error,
// not the Node launcher's exit 9 for a nonexistent --env-file.
const whoami = run(["whoami", "--env-file", "nonexistent-file.env"]);
assert.equal(whoami.status, 1);
assert.ok(whoami.stderr.startsWith("canter:"));
assert.ok(whoami.stderr.includes("nonexistent-file.env"));

console.log(`test-installed: all checks passed on ${process.platform}-${process.arch}`);
