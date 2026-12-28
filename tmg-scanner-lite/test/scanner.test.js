'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { createRequire } = require('module');
const { compileRules, scanSource, checkConfig } = require('../src/engine');
const { sideResolver } = require('../src/files');
const { createHandler } = require('../src/http');

const ROOT = path.join(__dirname, '..');
const rules = compileRules(JSON.parse(fs.readFileSync(path.join(ROOT, 'rules.json'), 'utf8')));
const ids = (source, side = 'server', language = 'lua') =>
  scanSource({ source, side, language }, rules).map((f) => f.rule);

const HOOK = 'https://discord.com/api/webhooks/123456/abcDEF';
const bad = [
  ['remote-code', "PerformHttpRequest('https://x.test', function(_, b)\n load(b)()\nend)"],
  ['dynamic-code-lua', 'load(decoded)()'],
  ['dynamic-code-js', 'eval(x)', 'server', 'js'],
  ['system-command-lua', "os.execute('dir')"],
  ['system-command-js', "const c = require('child_process')", 'server', 'js'],
  ['escaped-string', "local s = '" + '\\x68'.repeat(8) + "'"],
  ['escaped-string', "local s = '" + '\\104'.repeat(10) + "'"],
  ['encoded-blob', `local s = '${'Ab3+'.repeat(120)}'`],
  ['permission-change', "ExecuteCommand('add_principal identifier.x group.admin')"],
  ['sql-concat-lua', "MySQL.Async.execute('SELECT * FROM p WHERE n = ' .. name)"],
  ['sql-concat-lua', "exports.oxmysql:execute('DELETE FROM p WHERE n = ' .. name)"],
  ['sql-concat-lua', "exports['oxmysql']:execute('DELETE FROM p WHERE n = ' .. name)"],
  ['sql-concat-js', 'exports.oxmysql.query(`SELECT ${x}`)', 'server', 'js'],
  ['exposed-webhook', `local w = '${HOOK}'`, 'client'],
  ['web-request', "PerformHttpRequest('https://x.test')"],
  ['player-controlled-grant', "RegisterNetEvent('pay', function(amount)\n if amount then P.Functions.AddMoney('cash', amount) end\nend)"],
  ['player-controlled-grant', "RegisterServerEvent('pay')\nAddEventHandler('pay', function(item, n)\n P.Functions.AddItem(item, n)\nend)"],
];
for (const [rule, source, side, language] of bad) {
  test(`finds ${rule}: ${source.slice(0, 40).replace(/\n/g, ' ')}`, () => {
    assert.ok(ids(source, side, language).includes(rule));
  });
}

test('every bundled rule has a test', () => {
  const covered = new Set(bad.map((b) => b[0]));
  assert.deepStrictEqual(rules.map((r) => r.id).filter((id) => !covered.has(id)), []);
});

const good = [
  ['commented code', '-- os.execute("x")\n--[==[ load(x)()\n]==]\nlocal a = 1'],
  ['code inside a string', "print('os.execute(1)')"],
  ['a method called load', 'cache.load(x) cache:load(y)'],
  ['placeholders', "MySQL.query('SELECT * FROM p WHERE n = ?', { name })"],
  ['a fixed payment', "RegisterNetEvent('pay', function(id)\n P.Functions.AddMoney('cash', 50)\nend)"],
  ['a local event', "AddEventHandler('pay', function(n) P.Functions.AddMoney('cash', n) end)"],
  ['a grant after the handler', "RegisterNetEvent('a', function(n)\n for i=1,2 do if n then print(n) end end\nend)\nlocal function f(n) P.Functions.AddMoney('cash', n) end"],
  ['a server-only webhook', `local w = '${HOOK}'`],
];
for (const [name, source] of good) test(`ignores ${name}`, () => assert.deepStrictEqual(ids(source), []));

test('reports the right line and hides webhook secrets', () => {
  const [f] = scanSource({ source: `\n\nlocal w = '${HOOK}'`, language: 'lua', side: 'client' }, rules);
  assert.strictEqual(f.line, 3);
  assert.ok(!JSON.stringify(f).includes('abcDEF'));
});

test('works out which side a file is on', () => {
  const side = sideResolver({ client: ['client/**/*.lua'], server: ['server/*.lua'], shared: ['config.lua', '@ox_lib/init.lua'] });
  assert.strictEqual(side('client/main.lua'), 'client');
  assert.strictEqual(side('client/a/b.lua'), 'client');
  assert.strictEqual(side('server/main.lua'), 'server');
  assert.strictEqual(side('config.lua'), 'shared');
  assert.strictEqual(side('other.lua'), 'unknown');
});

test('checks settings without revealing the password', () => {
  const found = checkConfig((k, d) => ({ rcon_password: 'hunter2', sv_scriptHookAllowed: '1' }[k] || d));
  assert.deepStrictEqual(found.map((f) => f.rule), ['weak-rcon', 'scripthook-allowed']);
  assert.ok(!JSON.stringify(found).includes('hunter2'));
  assert.deepStrictEqual(checkConfig((k, d) => d), []);
});

test('dashboard needs the token', () => {
  const token = 'x'.repeat(24);
  const handler = createHandler({ token, loadPage: () => 'page', getReport: () => ({ ok: 1 }) });
  const get = (p, headers = {}, method = 'GET') => {
    const out = {};
    handler({ path: p, method, headers }, { writeHead: (s) => { out.status = s; }, send: (b) => { out.body = b; } });
    return out;
  };
  assert.strictEqual(get('/').status, 200);
  assert.strictEqual(get('/report').status, 401);
  assert.strictEqual(get('/report', { 'X-Scanner-Token': 'wrong' }).status, 401);
  assert.strictEqual(get('/report', { 'X-Scanner-Token': token }).body, '{"ok":1}');
  assert.strictEqual(get('/__proto__').status, 404);
  assert.strictEqual(get('/report', {}, 'POST').status, 405);
  assert.throws(() => createHandler({ token: 'short' }));
});

// Runs the real server.js against stand-ins for the FiveM functions it uses.
async function runServer(t, { blockFolders }) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'scanner-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const put = (file, body) => {
    fs.mkdirSync(path.dirname(path.join(base, file)), { recursive: true });
    fs.writeFileSync(path.join(base, file), body);
  };
  put('shop/server/main.lua', "os.execute('x')");
  put('shop/named.lua', "os.execute('y')");
  put('paid/main.lua', 'FXAP\u0001\u0002');
  const meta = { shop: { server_script: ['server/*.lua', 'named.lua'] }, paid: { server_script: ['main.lua'] } };
  const names = ['resource-scanner', 'shop', 'paid'];
  const dir = (n) => (n === 'resource-scanner' ? ROOT : path.join(base, n));
  const logs = [];
  const commands = {};
  let handler;
  let finish;
  const finished = new Promise((resolve) => { finish = resolve; });
  const token = 't'.repeat(24);
  vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8'), {
    require: createRequire(path.join(ROOT, 'server.js')),
    console: { log: (l) => { logs.push(l); if (l.includes('No findings does not') || l.includes('Scan failed')) finish(); } },
    setTimeout: (fn) => setTimeout(fn, 0),
    GetCurrentResourceName: () => 'resource-scanner',
    GetNumResources: () => names.length,
    GetResourceByFindIndex: (i) => names[i],
    GetNumResourceMetadata: (n, k) => ((meta[n] || {})[k] || []).length,
    GetResourceMetadata: (n, k, i) => meta[n][k][i],
    GetResourcePath: (n) => (blockFolders ? path.join(base, 'missing') : dir(n)),
    LoadResourceFile: (n, f) => { try { return fs.readFileSync(path.join(dir(n), f), 'utf8'); } catch (e) { return null; } },
    GetConvar: (k, d) => (k === 'scanner_token' ? token : d),
    RegisterCommand: (n, fn) => { commands[n] = fn; },
    SetHttpHandler: (fn) => { handler = fn; },
  });
  await finished;
  let body;
  handler({ path: '/report', method: 'GET', headers: { 'X-Scanner-Token': token } }, { writeHead() {}, send: (b) => { body = b; } });
  return { logs, commands, report: JSON.parse(body).report };
}

test('full run finds problems and reports encrypted files', async (t) => {
  const { report, logs, commands } = await runServer(t, { blockFolders: false });
  assert.deepStrictEqual(report.findings.map((f) => f.file), ['named.lua', 'server/main.lua']);
  assert.match(report.resources.find((r) => r.name === 'paid').skipped[0].reason, /encrypted/);
  const before = logs.length;
  commands.scanner_skipped(1); // a player, not the console
  assert.strictEqual(logs.length, before);
  commands.scanner_skipped(0);
  assert.ok(logs.length > before);
});

test('without folder access it checks named files and admits the gap', async (t) => {
  const { report } = await runServer(t, { blockFolders: true });
  assert.deepStrictEqual(report.findings.map((f) => f.file), ['named.lua']);
  const shop = report.resources.find((r) => r.name === 'shop');
  assert.ok(shop.partial);
  assert.match(shop.skipped[0].reason, /wildcard/);
});
