// Build the portal-shield wasm.
//
//   node scripts/build-wasm.mjs          production web bundle -> dist/ (no test API)
//   node scripts/build-wasm.mjs --test   node test bundle      -> pkg-test/ (test API on)
//
// Requires: rustup target add wasm32-unknown-unknown
//           cargo install wasm-bindgen-cli --version 0.2.130   (must match rust/Cargo.lock)
// Override the CLI with WASM_BINDGEN=/path/to/wasm-bindgen.
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, statSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rust = path.join(root, '..', 'rust');
const test = process.argv.includes('--test');
const outDir = path.join(root, test ? 'pkg-test' : 'dist');
const targetDir = process.env.CARGO_TARGET_DIR || path.join(rust, 'target');

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: 'inherit', ...opts });
  if (r.status !== 0) { console.error(`failed: ${cmd} ${args.join(' ')}`); process.exit(r.status || 1); }
}

run('cargo', ['rustc', '--lib', '--release', '--target', 'wasm32-unknown-unknown', '--crate-type', 'cdylib',
  ...(test ? ['--features', 'wasm-test-api'] : [])], { cwd: rust, env: { ...process.env, CARGO_TARGET_DIR: targetDir } });

const wasmIn = path.join(targetDir, 'wasm32-unknown-unknown', 'release', 'napqes.wasm');
mkdirSync(outDir, { recursive: true });
run(process.env.WASM_BINDGEN || 'wasm-bindgen',
  ['--target', test ? 'nodejs' : 'web', '--out-dir', outDir, '--out-name', 'napqes', wasmIn]);

if (test) {
  // wasm-bindgen's nodejs target emits CommonJS; this project is "type": "module".
  writeFileSync(path.join(outDir, 'package.json'), '{"type":"commonjs"}\n');
}
if (!test) {
  for (const f of ['shield.js', 'loader.js']) copyFileSync(path.join(root, 'src', f), path.join(outDir, f));
  const w = path.join(outDir, 'napqes_bg.wasm');
  const raw = statSync(w).size;
  console.log(`napqes_bg.wasm: ${raw} bytes (${gzipSync(readFileSync(w)).length} gzipped)`);
}
console.log(`built ${test ? 'test' : 'production'} bundle in ${outDir}`);
