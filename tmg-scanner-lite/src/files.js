'use strict';
const fs = require('fs');
const path = require('path');

const SCRIPT = /\.(lua|js|cjs|mjs)$/i;
const MAX_BYTES = 2 * 1024 * 1024;

const languageOf = (file) => (/\.lua$/i.test(file) ? 'lua' : 'js');

function globToRegex(glob) {
  const clean = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  let out = '';
  for (let i = 0; i < clean.length; i++) {
    if (clean.startsWith('**/', i)) { out += '(?:.*/)?'; i += 2; }
    else if (clean.startsWith('**', i)) { out += '.*'; i++; }
    else if (clean[i] === '*') out += '[^/]*';
    else if (clean[i] === '?') out += '[^/]';
    else out += clean[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${out}$`, 'i');
}

// entries: { client: [...], server: [...], shared: [...] } from the manifest
function sideResolver(entries) {
  const compiled = {};
  for (const side of ['client', 'server', 'shared']) {
    compiled[side] = (entries[side] || []).filter((g) => !g.startsWith('@')).map(globToRegex);
  }
  return (file) => {
    const hit = (side) => compiled[side].some((r) => r.test(file));
    if (hit('shared') || (hit('client') && hit('server'))) return 'shared';
    if (hit('client')) return 'client';
    if (hit('server')) return 'server';
    return 'unknown';
  };
}

// Lists script files on disk. Links are not followed. Anything left out is recorded.
function listScripts(root) {
  const files = [];
  const skipped = [];
  const walk = (dir, isRoot) => {
    let entries;
    try {
      entries = fs.readdirSync(path.join(root, dir), { withFileTypes: true });
    } catch (err) {
      if (isRoot) throw err;
      skipped.push({ file: dir, reason: 'folder could not be read' });
      return;
    }
    for (const entry of entries) {
      const rel = dir ? `${dir}/${entry.name}` : entry.name;
      if (entry.isSymbolicLink()) skipped.push({ file: rel, reason: 'link, not followed' });
      else if (entry.isDirectory()) {
        if (entry.name === '.git') continue;
        if (entry.name === 'node_modules') skipped.push({ file: rel, reason: 'third-party packages' });
        else walk(rel, false);
      } else if (SCRIPT.test(entry.name)) files.push(rel);
    }
  };
  walk('', true);
  return { files, skipped };
}

// Used when the server does not allow reading folders. Wildcards cannot be expanded.
function listFromManifest(entries) {
  const files = new Set();
  const skipped = [];
  for (const side of ['client', 'server', 'shared']) {
    for (const entry of entries[side] || []) {
      if (entry.startsWith('@')) continue;
      if (/[*?]/.test(entry)) skipped.push({ file: entry, reason: 'wildcard could not be expanded' });
      else if (SCRIPT.test(entry)) files.add(entry.replace(/\\/g, '/').replace(/^\.\//, ''));
    }
  }
  return { files: [...files], skipped };
}

module.exports = { MAX_BYTES, languageOf, sideResolver, listScripts, listFromManifest };
