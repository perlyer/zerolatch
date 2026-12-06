import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const targetPath = join(rootDir, 'public', 'wasm', 'zxing_reader.wasm');

function findWasmFile(dir) {
  if (!existsSync(dir)) return null;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      const found = findWasmFile(full);
      if (found) return found;
    } else if (entry === 'zxing_reader.wasm') {
      return full;
    }
  }
  return null;
}

// Prefer reader-only dist/es/reader/zxing_reader.wasm if present
const candidatePaths = [
  join(rootDir, 'node_modules', 'zxing-wasm', 'dist', 'es', 'reader', 'zxing_reader.wasm'),
  join(rootDir, 'node_modules', 'zxing-wasm', 'dist', 'reader', 'zxing_reader.wasm'),
];

let sourcePath = candidatePaths.find((p) => existsSync(p)) ?? null;
if (!sourcePath) {
  sourcePath = findWasmFile(join(rootDir, 'node_modules', 'zxing-wasm'));
}

if (!sourcePath) {
  // pnpm stores packages inside node_modules/.pnpm
  sourcePath = findWasmFile(join(rootDir, 'node_modules', '.pnpm'));
}

if (!sourcePath) {
  console.error('[copy-wasm] Could not locate zxing_reader.wasm in node_modules');
  process.exit(1);
}

mkdirSync(dirname(targetPath), { recursive: true });
copyFileSync(sourcePath, targetPath);
console.log(`[copy-wasm] Copied ${sourcePath} -> ${targetPath}`);
