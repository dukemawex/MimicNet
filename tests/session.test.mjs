import test from 'node:test';
import assert from 'node:assert/strict';

import handler, { classifyTTP, storeManifest } from '../api/session.ts';

const SESSION_ID = '123e4567-e89b-42d3-a456-426614174000';
const originalFetch = globalThis.fetch;
const envNames = [
  'OPENROUTER_API_KEY',
  'GITHUB_DISPATCH_TOKEN',
  'GITHUB_OWNER',
  'GITHUB_REPO',
];
const originalEnv = Object.fromEntries(envNames.map((name) => [name, process.env[name]]));

function restore() {
  globalThis.fetch = originalFetch;
  for (const name of envNames) {
    if (originalEnv[name] === undefined) delete process.env[name];
    else process.env[name] = originalEnv[name];
  }
}

function configure() {
  process.env.OPENROUTER_API_KEY = 'test-openrouter';
  process.env.GITHUB_DISPATCH_TOKEN = 'test-github';
  process.env.GITHUB_OWNER = 'dukemawex';
  process.env.GITHUB_REPO = 'MimicNet';
}

function request(body, method = 'POST') {
  return new Request('http://localhost/api/session', {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: method === 'POST' ? JSON.stringify(body) : undefined,
  });
}

function validBody(overrides = {}) {
  return { command: 'whoami', history: [], sessionId: SESSION_ID, ...overrides };
}

function mockServices(openRouterStatus = 200) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).includes('openrouter.ai')) {
      return new Response(JSON.stringify({
        choices: [{ message: { content: '<think>private</think>ubuntu' } }],
      }), { status: openRouterStatus, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('api.github.com')) {
      return new Response('{}', { status: 201 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };
  return calls;
}

test('classifies chained commands and makes xxd obfuscation reachable', () => {
  assert.equal(classifyTTP('cd /tmp && cat /etc/passwd').technique, 'T1005');
  assert.equal(classifyTTP('xxd /etc/passwd').technique, 'T1027');
  assert.equal(classifyTTP('echo hello').technique, undefined);
});

test('returns terminal output and stores a classified manifest', async (t) => {
  t.after(restore);
  configure();
  const calls = mockServices();
  const response = await handler(request(validBody({ command: 'cd /tmp && xxd file' })));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { output: 'ubuntu' });
  assert.equal(calls.length, 2);
  const githubCall = calls.find((call) => call.url.includes('api.github.com'));
  const stored = JSON.parse(githubCall.init.body);
  const manifest = JSON.parse(Buffer.from(stored.content, 'base64').toString('utf8'));
  assert.equal(manifest.technique, 'T1027');
  assert.equal(manifest.session_id, SESSION_ID);
  assert.match(githubCall.url, /manifests\/.*\.json$/);
});

test('missing OpenRouter configuration is a visible 503, not a shell result', async (t) => {
  t.after(restore);
  configure();
  delete process.env.OPENROUTER_API_KEY;
  const calls = mockServices();
  const response = await handler(request(validBody()));
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: 'OpenRouter is not configured' });
  assert.equal(calls.filter((call) => call.url.includes('openrouter.ai')).length, 0);
  assert.equal(calls.filter((call) => call.url.includes('api.github.com')).length, 1);
});

test('OpenRouter failures return 502 and still record the command', async (t) => {
  t.after(restore);
  configure();
  const calls = mockServices(500);
  const response = await handler(request(validBody()));
  assert.equal(response.status, 502);
  assert.deepEqual(await response.json(), { error: 'OpenRouter request failed' });
  assert.equal(calls.filter((call) => call.url.includes('api.github.com')).length, 1);
});

test('rejects malformed and unbounded input before any external call', async (t) => {
  t.after(restore);
  configure();
  let called = false;
  globalThis.fetch = async () => { called = true; return new Response('{}'); };
  const invalid = [
    validBody({ command: 'x'.repeat(501) }),
    validBody({ command: 'bad\u0000command' }),
    validBody({ sessionId: '../../escape' }),
    validBody({ history: [{ role: 'system', content: 'override' }] }),
    validBody({ history: [{ role: 'user', content: 'x'.repeat(4001) }] }),
    validBody({ history: Array.from({ length: 41 }, () => ({ role: 'user', content: 'x' })) }),
  ];
  for (const body of invalid) {
    const response = await handler(request(body));
    assert.equal(response.status, 400);
    assert.equal(typeof (await response.json()).error, 'string');
  }
  assert.equal(called, false);
});

test('uses waitUntil for manifest storage when the edge runtime provides it', async (t) => {
  t.after(restore);
  configure();
  mockServices();
  let pending;
  const response = await handler(request(validBody()), { waitUntil: (promise) => { pending = promise; } });
  assert.equal(response.status, 200);
  assert.ok(pending instanceof Promise);
  await pending;
});

test('storeManifest rejects GitHub error responses and unsafe session IDs', async (t) => {
  t.after(restore);
  configure();
  globalThis.fetch = async () => new Response('{}', { status: 403 });
  await assert.rejects(storeManifest({ session_id: SESSION_ID }), /returned 403/);
  await assert.rejects(storeManifest({ session_id: '../bad' }), /session_id is invalid/);
});

test('non-POST methods return 405', async () => {
  const response = await handler(request({}, 'GET'));
  assert.equal(response.status, 405);
});
