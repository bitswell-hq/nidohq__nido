// Build the inbox core's gateway functions to WebAssembly and copy the module
// next to the Worker. Needs the Rust toolchain and the wasm32-unknown-unknown
// target (scripts/doctor.sh checks both).
import { execFileSync } from "node:child_process";
import { copyFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const workspace = resolve(here, "../../../crates/nido-inbox");
execFileSync(
  "cargo",
  [
    "build",
    "--quiet",
    "-p",
    "nido-inbox-gateway-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--release",
  ],
  { cwd: workspace, stdio: "inherit" },
);
copyFileSync(
  resolve(workspace, "target/wasm32-unknown-unknown/release/nido_inbox_gateway_wasm.wasm"),
  resolve(here, "../src/nido_inbox_gateway.wasm"),
);
console.log("built src/nido_inbox_gateway.wasm");
