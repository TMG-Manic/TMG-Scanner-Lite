'use strict';
// All contact with FiveM happens in this file.
const { compileRules, SEVERITIES } = require('./src/engine.js');
const { scanServer } = require('./src/scan.js');
const { createHandler, MIN_TOKEN } = require('./src/http.js');

const SELF = GetCurrentResourceName();
const rules = compileRules(JSON.parse(LoadResourceFile(SELF, 'rules.json')));
const log = (line) => console.log(`[${SELF}] ${line}`);

let report = null;
let running = false;

const host = {
  resources() {
    const names = [];
    for (let i = 0; i < GetNumResources(); i++) {
      const name = GetResourceByFindIndex(i);
      if (name && name !== SELF && name !== '_cfx_internal') names.push(name);
    }
    return names.sort();
  },
  manifest(name) {
    const read = (key) => {
      const out = [];
      for (let i = 0; i < GetNumResourceMetadata(name, key); i++) out.push(GetResourceMetadata(name, key, i));
      return out.filter(Boolean);
    };
    return {
      // Entries under `files` can be downloaded by players too.
      client: read('client_script').concat(read('file')),
      server: read('server_script'),
      shared: read('shared_script'),
    };
  },
  root: (name) => GetResourcePath(name),
  read: (name, file) => LoadResourceFile(name, file),
  convar: (name, fallback) => GetConvar(name, fallback),
};

function printReport() {
  const count = (severity) => report.findings.filter((f) => f.severity === severity).length;
  for (const f of report.findings) {
    if (f.severity !== 'high') continue;
    log(`HIGH  ${f.resource}/${f.file}${f.line ? `:${f.line}` : ''}  ${f.title}  [${f.rule}]`);
  }
  const files = report.resources.reduce((sum, r) => sum + r.scanned, 0);
  const partial = report.resources.filter((r) => r.partial).length;
  log(`Scanned ${files} files in ${report.resources.length} resources.`);
  log(`To review: ${SEVERITIES.filter((s) => count(s)).map((s) => `${count(s)} ${s}`).join(', ') || 'nothing'}.`);
  if (partial) log(`${partial} resources were only partly checked. Run "scanner_skipped" for the list.`);
  log('Findings are things to check, not proof. No findings does not mean safe.');
}

async function run() {
  if (running) return log('A scan is already running.');
  running = true;
  log('Scanning...');
  try {
    report = await scanServer(host, rules);
    printReport();
  } catch (err) {
    log(`Scan failed: ${err.stack || err}`);
  } finally {
    running = false;
  }
}

const consoleCommand = (name, action) =>
  RegisterCommand(name, (source) => {
    if (Number(source) === 0) action();
  }, true);

consoleCommand('scanner_scan', run);
consoleCommand('scanner_skipped', () => {
  if (!report) return log('No scan has finished yet.');
  for (const r of report.resources) for (const s of r.skipped) log(`${r.name}/${s.file}: ${s.reason}`);
});

// The dashboard shares the public game port, so it stays off without a token.
const token = GetConvar('scanner_token', '');
if (token.length >= MIN_TOKEN) {
  SetHttpHandler(createHandler({
    token,
    loadPage: (file) => LoadResourceFile(SELF, file),
    getReport: () => ({ running, report }),
  }));
  log(`Dashboard is on at /${SELF}/`);
} else {
  log(`Dashboard is off. To use it, set scanner_token to at least ${MIN_TOKEN} characters.`);
}

setTimeout(run, 10000); // give the other resources time to start
