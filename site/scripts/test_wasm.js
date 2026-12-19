#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { execFileSync } = require("child_process");
const { webcrypto } = require("crypto");

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

const root = path.resolve(__dirname, "../..");
const wasmPath = path.join(root, "dist/site/app.wasm");
const goroot = execFileSync("go", ["env", "GOROOT"], { encoding: "utf8" }).trim();
const runtimeCandidates = [
  path.join(goroot, "lib/wasm/wasm_exec.js"),
  path.join(goroot, "misc/wasm/wasm_exec.js"),
];
const runtime = runtimeCandidates.find((candidate) => fs.existsSync(candidate));
if (!runtime) {
  throw new Error(`wasm_exec.js not found in ${goroot}`);
}
vm.runInThisContext(fs.readFileSync(runtime, "utf8"), { filename: runtime });

const input = `input {
  stdin { }
}
# ${"x".repeat(16384)}
filter {
  mutate {
    add_field => {
      "[test]" => "foo"
    }
  }
}
output {
}
`;
if (input.length <= 8192) {
  throw new Error("The regression input must exceed the WASM argv limit");
}

const go = new globalThis.Go();
let exitCode = 0;
go.argv = ["baffo", "transpile", "--inline=true", "--log_level=error"];
globalThis.baffoWASMInput = input;
go.exit = (code) => {
  exitCode = code;
};

let output = "";
const originalLog = console.log;
const originalError = console.error;
console.log = (...args) => {
  output += `${args.map(String).join(" ")}\n`;
};
console.error = (...args) => {
  output += `${args.map(String).join(" ")}\n`;
};

async function main() {
  try {
    const result = await WebAssembly.instantiate(fs.readFileSync(wasmPath), go.importObject);
    await go.run(result.instance);
    if (exitCode !== 0) {
      throw new Error(`Baffo exited with status ${exitCode}: ${output}`);
    }
    if (!output.includes("main-pipeline")) {
      throw new Error(`Expected pipeline output, got: ${output}`);
    }
    originalLog(`Large WASM input passed (${input.length} characters)`);
  } catch (error) {
    console.log = originalLog;
    console.error = originalError;
    console.error(error);
    process.exitCode = 1;
  } finally {
    console.log = originalLog;
    console.error = originalError;
    delete globalThis.baffoWASMInput;
    // Node may retain Go runtime timers after the program exits.
    process.exit(process.exitCode || 0);
  }
}

main();
