'use strict';
const { scanSource, checkConfig, sortFindings } = require('./engine');
const { MAX_BYTES, languageOf, sideResolver, listScripts, listFromManifest } = require('./files');

const pause = () => new Promise((resolve) => setTimeout(resolve, 0));

// host supplies all server access: resources(), manifest(name), root(name),
// read(name, file) and convar(name, fallback).
async function scanServer(host, rules) {
  const started = Date.now();
  const findings = checkConfig(host.convar);
  const resources = [];

  for (const name of host.resources()) {
    const info = { name, scanned: 0, skipped: [], partial: false };
    try {
      const entries = host.manifest(name);
      const sideOf = sideResolver(entries);
      let listing;
      try {
        listing = listScripts(host.root(name));
      } catch (err) {
        listing = listFromManifest(entries);
        info.partial = true;
      }
      info.skipped = listing.skipped;

      for (const file of listing.files) {
        await pause(); // let the game server do its work between files
        try {
          const source = host.read(name, file);
          if (typeof source !== 'string') info.skipped.push({ file, reason: 'could not be read' });
          else if (source.startsWith('FXAP')) info.skipped.push({ file, reason: 'encrypted (escrow)' });
          else if (source.length > MAX_BYTES) info.skipped.push({ file, reason: 'larger than 2 MB' });
          else {
            const found = scanSource({ source, language: languageOf(file), side: sideOf(file) }, rules);
            for (const f of found) findings.push(Object.assign({ resource: name, file }, f));
            info.scanned++;
          }
        } catch (err) {
          info.skipped.push({ file, reason: `scan failed: ${err.message}` });
        }
      }
    } catch (err) {
      info.partial = true;
      info.skipped.push({ file: '(resource)', reason: `scan failed: ${err.message}` });
    }
    if (info.skipped.length) info.partial = true;
    resources.push(info);
  }

  return {
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    findings: sortFindings(findings),
    resources,
  };
}

module.exports = { scanServer };
