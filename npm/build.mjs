// Pack-time builder for @canter/cli. Compiles one stripped, VCS-stamped binary
// per supported platform tuple into native/, bundles toolchain/dependency
// licenses, and refuses to package anything whose embedded provenance does not
// match this checkout's HEAD. Runs only during `npm pack`/`npm publish` via
// prepack; consumers never execute it and no Go toolchain is needed at install.

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const npmDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(npmDir, "..");
const pkg = JSON.parse(readFileSync(join(npmDir, "package.json"), "utf8"));

const TUPLES = [
  { tuple: "darwin-x64", goos: "darwin", goarch: "amd64" },
  { tuple: "darwin-arm64", goos: "darwin", goarch: "arm64" },
  { tuple: "linux-x64", goos: "linux", goarch: "amd64" },
  { tuple: "linux-arm64", goos: "linux", goarch: "arm64" },
  { tuple: "win32-x64", goos: "windows", goarch: "amd64" },
  { tuple: "win32-arm64", goos: "windows", goarch: "arm64" },
];

function fail(message) {
  console.error(`build.mjs: ${message}`);
  process.exit(1);
}

function run(command, args, options = {}) {
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      ...options,
    }).trim();
  } catch (error) {
    fail(`${command} ${args.join(" ")} failed: ${error.message}`);
  }
}

// Windows checkouts do not preserve Unix executable modes on tar members;
// the consumer side still supports Windows.
if (process.platform !== "linux" && process.platform !== "darwin") {
  fail("pack from a Linux or macOS checkout to preserve Unix executable modes");
}

// The published version must equal the canonical CLI version constant.
const mainGo = readFileSync(join(repoRoot, "cmd/canter/main.go"), "utf8");
const declared = /const version = "([^"]+)"/.exec(mainGo)?.[1];
if (declared !== pkg.version) {
  fail(`cmd/canter/main.go const version is ${declared ?? "missing"}, package.json wants ${pkg.version}`);
}

const head = run("git", ["-C", repoRoot, "rev-parse", "HEAD"]);
if (!/^[0-9a-f]{40}$/.test(head)) {
  fail(`git rev-parse HEAD returned ${JSON.stringify(head)}`);
}

// Never package over a stale tree; refuse rather than delete files we did not
// create this run.
const nativeDir = join(npmDir, "native");
if (existsSync(nativeDir)) {
  const stale = readdirSync(nativeDir);
  if (stale.length > 0) {
    fail(`native/ is not empty (${stale.join(", ")}); remove it manually before packing`);
  }
}
mkdirSync(nativeDir, { recursive: true });

const goEnv = {
  ...process.env,
  GOWORK: "off",
  GOFLAGS: "",
  CGO_ENABLED: "0",
};

const created = new Set();
for (const { tuple, goos, goarch } of TUPLES) {
  const directory = join(nativeDir, tuple);
  mkdirSync(directory, { recursive: true });
  const name = goos === "windows" ? "canter.exe" : "canter";
  const output = join(directory, name);
  run(
    "go",
    ["build", "-trimpath", "-buildvcs=true", "-ldflags=-s -w", "-o", output, "./cmd/canter"],
    { cwd: repoRoot, env: { ...goEnv, GOOS: goos, GOARCH: goarch } },
  );
  created.add(`${tuple}/${name}`);

  const info = run("go", ["version", "-m", output]);
  const revision = /\bvcs\.revision=([0-9a-f]+)/.exec(info)?.[1];
  const modified = /\bvcs\.modified=(true|false)/.exec(info)?.[1];
  if (revision !== head || modified !== "false") {
    fail(`${tuple} provenance mismatch: vcs.revision=${revision ?? "missing"} (HEAD ${head}), vcs.modified=${modified ?? "missing"}`);
  }
}

// The host tuple must run and report the exact package version.
const hostTuple = `${process.platform}-${process.arch}`;
const host = TUPLES.find((t) => t.tuple === hostTuple);
if (host) {
  const name = host.goos === "windows" ? "canter.exe" : "canter";
  const reported = run(join(nativeDir, hostTuple, name), ["version"]);
  if (reported !== pkg.version) {
    fail(`host binary reports version ${JSON.stringify(reported)}, expected ${pkg.version}`);
  }
}

// Bundle toolchain and pinned dependency licenses beside the binaries. Some
// toolchains (e.g. Homebrew) keep the license at the formula root beside the
// real GOROOT, so check both.
const goroot = run("go", ["env", "GOROOT"], { env: goEnv });
const goLicense = [join(goroot, "LICENSE"), join(goroot, "..", "LICENSE")].find(existsSync);
if (!goLicense) {
  fail(`Go toolchain license not found under ${goroot}`);
}
copyFileSync(goLicense, join(nativeDir, "GO-LICENSE"));
created.add("GO-LICENSE");
const patents = [join(goroot, "PATENTS"), join(goroot, "..", "PATENTS")].find(existsSync);
if (patents) {
  copyFileSync(patents, join(nativeDir, "GO-PATENTS"));
  created.add("GO-PATENTS");
}
const sdkModule = run(
  "go",
  ["list", "-m", "-f", "{{.Dir}}", "github.com/canter0/canter-sdk-go"],
  { cwd: repoRoot, env: goEnv },
);
if (!sdkModule || !existsSync(join(sdkModule, "LICENSE"))) {
  fail(`canter-sdk-go module license not found at ${JSON.stringify(sdkModule)}`);
}
copyFileSync(join(sdkModule, "LICENSE"), join(nativeDir, "SDK-LICENSE"));
created.add("SDK-LICENSE");

// native/ must contain exactly what this run produced.
const actual = new Set();
const walk = (dir, prefix) => {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      walk(join(dir, entry.name), rel);
    } else {
      actual.add(rel);
    }
  }
};
walk(nativeDir, "");
for (const rel of actual) {
  if (!created.has(rel)) fail(`unexpected file in native/: ${rel}`);
}
for (const rel of created) {
  if (!actual.has(rel)) fail(`expected file missing from native/: ${rel}`);
}

console.log(`build.mjs: built ${TUPLES.length} verified binaries at ${head.slice(0, 12)}`);
