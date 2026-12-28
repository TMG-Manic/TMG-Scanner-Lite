'use strict';
const $ = (id) => document.getElementById(id);
let data = null;

// Scanned code is untrusted, so it is only ever added as text, never as HTML.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function render() {
  const severity = $('severity').value;
  const query = $('search').value.toLowerCase();
  const shown = data.findings.filter((f) =>
    (!severity || f.severity === severity) &&
    `${f.resource}/${f.file} ${f.title} ${f.rule}`.toLowerCase().includes(query));

  $('findings').replaceChildren(...shown.map((f) => {
    const item = el('li');
    const heading = el('h3');
    heading.append(el('span', f.severity, `badge ${f.severity}`), f.title);
    item.append(heading, el('code', `${f.resource}/${f.file}${f.line ? `:${f.line}` : ''}`));
    if (f.snippet) item.append(el('pre', f.snippet));
    item.append(el('p', f.why), el('p', `What to do: ${f.fix}`));
    return item;
  }));
  if (!shown.length) $('findings').append(el('li', 'Nothing matches.'));

  const skipped = data.resources.flatMap((r) => r.skipped.map((s) => `${r.name}/${s.file}: ${s.reason}`));
  $('skipped').replaceChildren(...(skipped.length ? skipped : ['Nothing was skipped.']).map((s) => el('li', s)));
}

$('login').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('status').textContent = 'Loading...';
  try {
    const response = await fetch('report', { headers: { 'X-Scanner-Token': $('token').value } });
    if (response.status === 401) throw new Error('That token is not right.');
    if (!response.ok) throw new Error(`The server answered ${response.status}.`);
    const body = await response.json();
    if (!body.report) throw new Error('The first scan has not finished. Try again shortly.');
    data = body.report;
    $('login').hidden = true;
    $('report').hidden = false;
    $('status').textContent = `${data.findings.length} findings. Last scan: ${new Date(data.finishedAt).toLocaleString()}`;
    render();
  } catch (err) {
    $('status').textContent = err.message;
  }
});
$('severity').addEventListener('change', render);
$('search').addEventListener('input', render);
