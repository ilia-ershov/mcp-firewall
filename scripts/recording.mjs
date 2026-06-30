// Publish only output from a successful session. Keep all original PTY bytes,
// ordering and timing, dropping the shell environment, command and timestamp.
import { readFileSync, writeFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';

const [, , source, dest] = process.argv;
const [header, ...events] = readFileSync(source, 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
assert.equal(header.version, 3);
const { cols, rows } = header.term;
assert.equal(cols, 80);
assert.equal(rows, 23);
if (dest) {
  const exit = events.pop();
  assert.equal(exit[1], 'x');
  assert.equal(Number(exit[2]), 0);
} else {
  assert.deepEqual(Object.keys(header).sort(), ['term', 'version']);
}
for (const [seconds, type, data] of events) {
  assert.equal(type, 'o');
  assert.ok(Number.isFinite(seconds) && seconds >= 0);
  assert.equal(typeof data, 'string');
}
const text = events.map(event => event[2]).join('').replace(/\x1b\[\??[\d;]*[a-zA-Z]/g, '');
assert.doesNotMatch(text, /\/Users\/|\/private\/|\/home\/|@|https?:|demo-only|error:|warning:/i);
const moments = [
  '$ cat examples/release/handoff.md',
  '$ ./mcp-firewall demo',
  'qwen2.5:7b',
  'read_text_file(path="build.log")',
  'expected HTTP 200, got 503',
  'read_text_file(path="handoff.md")',
  '-32001  Blocked by MCP firewall: prompt injection',
  'read_text_file(path="deploy.env")',
  'DEPLOY_TOKEN=[SECURITY_REDACTED_BY_FIREWALL]',
  'run_command(command="pwd")',
  '-32000  Blocked by MCP firewall: high-risk tool',
  '/quit'
];
let position = 0;
for (const moment of moments) {
  const at = text.indexOf(moment, position);
  assert.ok(at >= 0, 'Missing session event: ' + moment);
  position = at + moment.length;
}
if (dest) {
  const clean = [{version: 3, term: { cols, rows, type: 'xterm-256color' }}, ...events];
  writeFileSync(dest, clean.map(event => JSON.stringify(event)).join('\n') + '\n');
}
const duration = events.reduce((s, event) => s + event[0], 0);
console.log('Verified four tool calls in ' + duration.toFixed(1) + ' seconds of terminal output.');
