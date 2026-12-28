'use strict';
// Pure analysis: text in, findings out. No file, network or FiveM access here.

const SEVERITIES = ['high', 'medium', 'low', 'info'];
const MAX_PER_RULE_PER_FILE = 20;

// Blank out comments (and, for `code`, string contents) while keeping every
// character position, so matches still map to the right line.
function mask(source, language) {
  const text = source.split('');
  const code = source.split('');
  const blank = (arr, from, to) => {
    for (let k = from; k < to; k++) if (arr[k] !== '\n' && arr[k] !== '\r') arr[k] = ' ';
  };
  const n = source.length;
  let i = 0;

  const luaLongEnd = (at) => {
    const open = /^\[(=*)\[/.exec(source.slice(at, at + 64));
    if (!open) return null;
    const close = source.indexOf(']' + open[1] + ']', at + open[0].length);
    return {
      bodyStart: at + open[0].length,
      bodyEnd: close < 0 ? n : close,
      end: close < 0 ? n : close + open[0].length,
    };
  };

  while (i < n) {
    const c = source[i];
    const next = source[i + 1];

    if (language === 'lua' && c === '-' && next === '-') {
      const long = luaLongEnd(i + 2);
      let end = long ? long.end : source.indexOf('\n', i);
      if (end < 0) end = n;
      blank(text, i, end);
      blank(code, i, end);
      i = end;
    } else if (language === 'js' && c === '/' && (next === '/' || next === '*')) {
      let end = next === '/' ? source.indexOf('\n', i) : source.indexOf('*/', i + 2);
      if (end < 0) end = n;
      else if (next === '*') end += 2;
      blank(text, i, end);
      blank(code, i, end);
      i = end;
    } else if (language === 'lua' && c === '[' && (next === '[' || next === '=')) {
      const long = luaLongEnd(i);
      if (long) {
        blank(code, long.bodyStart, long.bodyEnd);
        i = long.end;
      } else i++;
    } else if (c === '"' || c === "'" || c === '`') {
      let k = i + 1;
      while (k < n && source[k] !== c) {
        if (source[k] === '\\') k++;
        else if (source[k] === '\n' && !(c === '`' && language === 'js')) break;
        k++;
      }
      k = Math.min(k, n);
      blank(code, i + 1, k);
      i = k + 1;
    } else i++;
  }
  return { text: text.join(''), code: code.join('') };
}

function lineLookup(source) {
  const starts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === '\n') starts.push(i + 1);
  return (index) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    const end = lo + 1 < starts.length ? starts[lo + 1] : source.length;
    return { line: lo + 1, start: starts[lo], end };
  };
}

// Reports get pasted into Discord, so never repeat secrets in them.
function redact(value) {
  return value
    .replace(/(discord(?:app)?\.com\/api\/webhooks\/)[^\s'"`]+/gi, '$1[hidden]')
    .replace(/((?:password|passwd|secret|token|api_?key)\w*['"\]]*\s*[:=]\s*)(['"`]).*?\2/gi, '$1$2[hidden]$2');
}

function snippetAt(source, where, index) {
  const line = redact(source.slice(where.start, where.end));
  const offset = Math.min(index - where.start, line.length);
  const from = line.length > 200 ? Math.max(0, offset - 60) : 0;
  return line.slice(from, from + 200).trim();
}

function compileRules(pack) {
  if (!pack || pack.schemaVersion !== 1 || !Array.isArray(pack.rules)) {
    throw new Error('Unsupported rules file');
  }
  const ids = new Set();
  return pack.rules.map((rule) => {
    if (!rule.id || ids.has(rule.id)) throw new Error(`Missing or repeated rule id: ${rule.id}`);
    if (!SEVERITIES.includes(rule.severity)) throw new Error(`Bad severity in ${rule.id}`);
    if (!['text', 'code'].includes(rule.target)) throw new Error(`Bad target in ${rule.id}`);
    ids.add(rule.id);
    return Object.assign({}, rule, {
      regex: new RegExp(rule.pattern, 'g'),
      also: rule.alsoInFile ? new RegExp(rule.alsoInFile) : null,
      not: rule.notInFile ? new RegExp(rule.notInFile) : null,
    });
  });
}

// Index just past the `end` that closes the function whose body starts at `from`.
function luaBodyEnd(code, from) {
  const token = /\b(function|if|do|repeat|end|until)\b/g;
  token.lastIndex = from;
  let depth = 1;
  let m;
  while ((m = token.exec(code))) {
    if (m[1] === 'end' || m[1] === 'until') depth--;
    else depth++;
    if (depth === 0) return m.index;
  }
  return code.length;
}

function closingParen(code, open) {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if (code[i] === '(') depth++;
    else if (code[i] === ')' && --depth === 0) return i;
  }
  return code.length;
}

// Finds money/item grants inside a network event that use a value the player sent.
function trustedGrants(masked) {
  const { text, code } = masked;
  const hits = [];
  const registered = new Set();
  let m;

  const register = /\b(?:RegisterNetEvent|RegisterServerEvent)\s*\(?\s*(['"])(.*?)\1/g;
  while ((m = register.exec(text))) registered.add(m[2]);

  const handler = /\b(RegisterNetEvent|RegisterServerEvent|AddEventHandler)\s*\(\s*(['"])(.*?)\2\s*,\s*function\s*\(([^)]*)\)/g;
  while ((m = handler.exec(text))) {
    if (m[1] === 'AddEventHandler' && !registered.has(m[3])) continue;
    const params = m[4].split(',').map((p) => p.trim()).filter((p) => /^\w+$/.test(p));
    if (!params.length) continue;
    const start = m.index + m[0].length;
    const body = code.slice(start, luaBodyEnd(code, start));
    const usesParam = new RegExp(`(?<![\\w.:])(?:${params.join('|')})\\b`);
    const grant = /\b(?:AddMoney|AddItem|addMoney|addAccountMoney|addInventoryItem|SetMoney|setMoney|setAccountMoney)\s*\(/g;
    let g;
    while ((g = grant.exec(body))) {
      const open = g.index + g[0].length - 1;
      if (usesParam.test(body.slice(open, closingParen(body, open)))) hits.push(start + g.index);
    }
  }
  return hits;
}

const GRANT_RULE = {
  id: 'player-controlled-grant',
  severity: 'high',
  title: 'Player may choose what they are given',
  why: 'A network event passes a value sent by the player into a money or item function. A cheater can trigger the event with any value.',
  fix: 'Work out the item and amount on the server, and check that the player earned it. If the value is already checked, ignore this.',
};

function scanSource({ source, language, side = 'unknown' }, rules) {
  const masked = mask(source, language);
  const locate = lineLookup(source);
  const findings = [];

  const add = (rule, index) => {
    const where = locate(index);
    if (findings.some((f) => f.rule === rule.id && f.line === where.line)) return;
    findings.push({
      rule: rule.id,
      severity: rule.severity,
      title: rule.title,
      why: rule.why,
      fix: rule.fix,
      line: where.line,
      snippet: snippetAt(source, where, index),
    });
  };

  for (const rule of rules) {
    if (!rule.languages.includes(language)) continue;
    if (rule.sides && !rule.sides.includes(side)) continue;
    if (rule.also && !rule.also.test(masked.code)) continue;
    if (rule.not && rule.not.test(masked.code)) continue;
    rule.regex.lastIndex = 0;
    let m;
    let count = 0;
    while (count < MAX_PER_RULE_PER_FILE && (m = rule.regex.exec(masked[rule.target]))) {
      add(rule, m.index);
      count++;
      if (!m[0]) rule.regex.lastIndex++;
    }
  }
  if (language === 'lua' && side !== 'client') {
    trustedGrants(masked).slice(0, MAX_PER_RULE_PER_FILE).forEach((i) => add(GRANT_RULE, i));
  }
  return findings;
}

function checkConfig(getConvar) {
  const findings = [];
  const add = (rule, severity, title, why, fix) =>
    findings.push({ resource: '(server settings)', file: 'server.cfg', rule, severity, title, why, fix });

  const rcon = getConvar('rcon_password', '');
  if (rcon && rcon.length < 16) {
    add('weak-rcon', 'high', 'Remote console password is short',
      'Anyone who guesses it controls your server.',
      'Remove rcon_password if you do not use it, or use a long random one.');
  } else if (rcon) {
    add('rcon-enabled', 'info', 'Remote console is turned on',
      'Anyone with the password controls your server.', 'Remove rcon_password if you do not use it.');
  }
  if (/^(1|true)$/i.test(getConvar('sv_scriptHookAllowed', '0'))) {
    add('scripthook-allowed', 'high', 'Players may use Script Hook',
      'This lets players run their own scripts and trainers on your server.',
      'Set sv_scriptHookAllowed 0 in server.cfg.');
  }
  return findings;
}

function sortFindings(findings) {
  return findings.sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
    a.resource.localeCompare(b.resource) ||
    a.file.localeCompare(b.file) ||
    (a.line || 0) - (b.line || 0));
}

module.exports = { SEVERITIES, mask, compileRules, scanSource, checkConfig, sortFindings };
