// Builds `cli/src/Tromba.Cli` and captures `--help` output for every subcommand into
// `website/.cache/cli-help/` (or `--out <dir>`) so `sync-cli-docs.mjs` can generate
// an always-up-to-date Command Line Reference page.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEBSITE_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEBSITE_DIR, '..');
const CLI_PROJECT = path.join(REPO_ROOT, 'cli', 'src', 'Tromba.Cli');

const args = process.argv.slice(2);
const outIdx = args.indexOf('--out');
const OUT_DIR = path.resolve(
  outIdx >= 0 && outIdx + 1 < args.length ? args[outIdx + 1] : path.join(WEBSITE_DIR, '.cache', 'cli-help'),
);

const COMMANDS = [
  ['tromba.txt', ['--help']],
  ['fix.txt', ['fix', '--help']],
  ['why.txt', ['why', '--help']],
  ['licenses.txt', ['licenses', '--help']],
  ['org.txt', ['org', '--help']],
  ['audit.txt', ['audit', '--help']],
  ['doctor.txt', ['doctor', '--help']],
  ['ai-review.txt', ['ai-review', '--help']],
  ['sync.txt', ['sync', '--help']],
  ['feeds.txt', ['feeds', '--help']],
  ['cache.txt', ['cache', '--help']],
  ['ado.txt', ['ado', 'pr-comment', '--help']],
];

function main() {
  const buildDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tromba-cli-help-'));
  try {
    console.log('Building cli/src/Tromba.Cli to capture --help output...');
    execFileSync('dotnet', ['build', CLI_PROJECT, '-c', 'Release', '-o', buildDir, '--nologo'], {
      stdio: 'inherit',
      env: { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1' },
    });

    const binaryName = process.platform === 'win32' ? 'tromba.exe' : 'tromba';
    const binaryPath = path.join(buildDir, binaryName);
    if (!fs.existsSync(binaryPath)) {
      throw new Error(`Expected built CLI binary at ${binaryPath}`);
    }

    fs.rmSync(OUT_DIR, { recursive: true, force: true });
    fs.mkdirSync(OUT_DIR, { recursive: true });

    for (const [fileName, cmdArgs] of COMMANDS) {
      const stdout = execFileSync(binaryPath, cmdArgs, {
        encoding: 'utf8',
        env: { ...process.env, NO_COLOR: '1' },
      });
      fs.writeFileSync(path.join(OUT_DIR, fileName), stdout, 'utf8');
    }

    console.log(`Captured ${COMMANDS.length} CLI --help files into ${path.relative(REPO_ROOT, OUT_DIR)}.`);
  } finally {
    fs.rmSync(buildDir, { recursive: true, force: true });
  }
}

main();
