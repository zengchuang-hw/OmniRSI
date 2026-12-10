// Loaded only for the pilot's unchanged Playwright install command.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const archiveName = /^playwright-download-(chromium-headless-shell|chromium|ffmpeg)-[a-z0-9.-]+-([0-9]+)\.zip$/;

function digest(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buffer = Buffer.alloc(1024 * 1024);
  let size = 0;
  try {
    for (;;) {
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (bytes === 0) break;
      hash.update(buffer.subarray(0, bytes));
      size += bytes;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { sha256: hash.digest('hex'), size };
}

function observe(output) {
  let params;
  let receipt;
  let matches = 0;
  const original = fs.createWriteStream;
  process.on('message', message => {
    if (message?.method === 'download') {
      params = message.params;
    }
  });
  fs.createWriteStream = function (file, ...args) {
    const stream = original.call(this, file, ...args);
    if (typeof file !== 'string' || file !== params?.zipPath) return stream;
    const match = archiveName.exec(path.basename(file));
    const directory = path.dirname(file);
    if (!match || path.dirname(directory) !== os.tmpdir() ||
        !path.basename(directory).startsWith('playwright-download-')) return stream;
    matches += 1;
    stream.once('finish', () => {
      try {
        receipt = { name: match[1], revision: match[2], archive: digest(file) };
      } catch {
        // Observer errors are represented by missing evidence, not installer failures.
      }
    });
    return stream;
  };
  process.once('exit', code => {
    if (code !== 0 || matches !== 1 || !receipt?.archive.size) return;
    try {
      const executable = path.resolve(params.browserDirectory, params.executablePath);
      const relative = path.relative(params.browserDirectory, executable);
      if (relative.startsWith('..') || path.isAbsolute(relative) || !relative ||
          !fs.existsSync(path.join(params.browserDirectory, 'INSTALLATION_COMPLETE'))) return;
      const installed = digest(executable);
      if (!installed.size) return;
      const row = { ...receipt, installed };
      fs.appendFileSync(output, JSON.stringify(row) + '\n', { mode: 0o600 });
    } catch {
      // Preserve the exit code and emit no evidence for this candidate.
    }
  });
}

if (path.basename(process.argv[1] || '') === 'oopBrowserDownload.js' &&
    process.env.READY_BROWSER_ARCHIVES) {
  observe(process.env.READY_BROWSER_ARCHIVES);
}
