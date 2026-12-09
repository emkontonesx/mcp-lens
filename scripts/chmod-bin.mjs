import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, '..', 'dist', 'cli.js');

if (fs.existsSync(cliPath) && process.platform !== 'win32') {
  fs.chmodSync(cliPath, 0o755);
}
