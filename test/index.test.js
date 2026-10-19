'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');

const ENV = {
    AUTH_USER: 'admin',
    AUTH_PASS: 'correct horse battery staple',
    JWT_SECRET: '0123456789abcdef0123456789abcdef',
    OSS_ACCESS_KEY_ID: 'test-access-key',
    OSS_ACCESS_KEY_SECRET: 'test-secret-key',
    OSS_BUCKET: 'test-bucket',
    OSS_REGION: 'oss-cn-hangzhou',
    CDN_DOMAIN: 'https://img.example.com/',
    NODE_ENV: 'test',
    TRUST_PROXY_HEADERS: 'false'
};
Object.assign(process.env, ENV);

const uploads = [];
class FakeOSS {
    async put(key, stream, options) {
        const chunks = [];
        for await (const chunk of stream) chunks.push(chunk);
        uploads.push({ key, body: Buffer.concat(chunks), options });
    }
}

const originalLoad = Module._load;
Module._load = function loadWithOssStub(request, parent, isMain) {
    if (request === 'ali-oss') return FakeOSS;
    return originalLoad.call(this, request, parent, isMain);
};

const app = require('../index');
Module._load = originalLoad;

const handler = app.handler;
const internals = app.__test;

const resetState = () => {
    internals.powChallenges.clear();
    internals.challengeIssues.clear();
    internals.loginAttempts.clear();
    internals.uploadQuota.clear();
    uploads.length = 0;
};

const runWithConfig = (overrides) => {
    const script = `
        const Module = require('node:module');
        const originalLoad = Module._load;
        Module._load = function (request, parent, isMain) {
            if (request === 'ali-oss') return class {};
            return originalLoad.call(this, request, parent, isMain);
        };
        require(${JSON.stringify(path.join(__dirname, '..', 'index.js'))});
    `;
    return spawnSync(process.execPath, ['-e', script], {
        encoding: 'utf8',
        env: { ...process.env, ...ENV, ...overrides },
        timeout: 5_000
    });
};

const solvePoW = (challenge, difficulty = internals.CONFIG.SECURITY.POW_DIFFICULTY) => {
    const target = '0'.repeat(difficulty);
    for (let nonce = 0; nonce < 5_000_000; nonce++) {
        const digest = crypto.createHash('sha256').update(challenge + String(nonce)).digest('hex');
        if (digest.startsWith(target)) return nonce;
    }
    throw new Error('PoW nonce not found');
};

const event = ({ path = '/', method = 'GET', body = '', headers = {}, ip = '203.0.113.10' }) => ({
    rawPath: path,
    httpMethod: method,
    headers,
    body,
    isBase64Encoded: false,
    requestContext: { http: { method, sourceIp: ip } }
});

test('CDN domain is normalized and restricted to HTTPS origins', () => {
    assert.equal(internals.normalizeCdnDomain('https://img.example.com/'), 'https://img.example.com');
    assert.throws(() => internals.normalizeCdnDomain('http://img.example.com'));
    assert.throws(() => internals.normalizeCdnDomain('https://img.example.com/path'));
});

test('challenge storage is bounded', () => {
    resetState();
    const limit = internals.CONFIG.SECURITY.MAX_POW_CHALLENGES;
    for (let i = 0; i < limit + 50; i++) internals.issueChallenge();
    assert.equal(internals.powChallenges.size, limit);
});

test('challenge issuance is rate limited per client', () => {
    resetState();
    const limit = internals.CONFIG.SECURITY.MAX_CHALLENGE_ISSUES_PER_WINDOW;
    for (let i = 0; i < limit; i++) {
        assert.equal(internals.allowChallengeIssue('203.0.113.10'), true);
    }
    assert.equal(internals.allowChallengeIssue('203.0.113.10'), false);
    assert.equal(internals.allowChallengeIssue('203.0.113.11'), true);
});

test('client tracking storage is bounded', () => {
    resetState();
    const limit = internals.CONFIG.SECURITY.MAX_TRACKED_CLIENTS;
    for (let i = 0; i < limit + 50; i++) {
        internals.allowChallengeIssue(`client-${i}`);
    }
    assert.ok(internals.challengeIssues.size <= limit);
});

test('startup rejects weak secrets and insecure CDN URLs', () => {
    const weakSecret = runWithConfig({ JWT_SECRET: 'too-short' });
    assert.equal(weakSecret.status, 1);
    assert.match(weakSecret.stderr, /JWT_SECRET must be at least 32 bytes/);

    const insecureCdn = runWithConfig({ CDN_DOMAIN: 'http://img.example.com' });
    assert.equal(insecureCdn.status, 1);
    assert.match(insecureCdn.stderr, /CDN_DOMAIN must use HTTPS/);
});

test('PoW is one-time use', () => {
    resetState();
    const difficulty = internals.CONFIG.SECURITY.POW_DIFFICULTY;
    internals.CONFIG.SECURITY.POW_DIFFICULTY = 2;
    try {
        const challenge = internals.issueChallenge();
        const nonce = solvePoW(challenge, 2);
        assert.equal(internals.verifyPoW(challenge, nonce), true);
        assert.equal(internals.verifyPoW(challenge, nonce), false);
    } finally {
        internals.CONFIG.SECURITY.POW_DIFFICULTY = difficulty;
    }
});

test('/challenge returns 429 after its per-client limit', async () => {
    resetState();
    const limit = internals.CONFIG.SECURITY.MAX_CHALLENGE_ISSUES_PER_WINDOW;
    for (let i = 0; i < limit; i++) {
        const response = await handler(event({ path: '/challenge' }), {});
        assert.equal(response.statusCode, 200);
    }
    const blocked = await handler(event({ path: '/challenge' }), {});
    assert.equal(blocked.statusCode, 429);
});

test('method override headers cannot bypass route method checks', async () => {
    resetState();
    const response = await handler(event({
        path: '/login',
        method: 'GET',
        headers: { 'x-http-method-override': 'POST' }
    }), {});
    assert.equal(response.statusCode, 405);
});

test('client IP ignores spoofable proxy headers by default', () => {
    assert.equal(internals.getClientIp(
        { requestContext: { http: { sourceIp: '203.0.113.10' } } },
        { 'x-forwarded-for': '198.51.100.20' }
    ), '203.0.113.10');
    assert.equal(internals.getClientIp(
        { requestContext: { http: {} } },
        { 'x-forwarded-for': '198.51.100.20', 'x-real-ip': '198.51.100.21' }
    ), 'unknown');
});

test('failed login returns promptly and issues a new challenge', async () => {
    resetState();
    const difficulty = internals.CONFIG.SECURITY.POW_DIFFICULTY;
    internals.CONFIG.SECURITY.POW_DIFFICULTY = 2;
    try {
        const challenge = internals.issueChallenge();
        const nonce = solvePoW(challenge, 2);
        const started = Date.now();
        const response = await handler(event({
            path: '/login',
            method: 'POST',
            body: JSON.stringify({ user: 'admin', pass: 'wrong password', challenge, nonce }),
            headers: { 'content-type': 'application/json' }
        }), {});
        assert.equal(response.statusCode, 401);
        assert.ok(Date.now() - started < 500);
        assert.ok(JSON.parse(response.body).challenge);
    } finally {
        internals.CONFIG.SECURITY.POW_DIFFICULTY = difficulty;
    }
});

test('repeated failures lock a source without blocking the event loop', async () => {
    resetState();
    const difficulty = internals.CONFIG.SECURITY.POW_DIFFICULTY;
    internals.CONFIG.SECURITY.POW_DIFFICULTY = 2;
    try {
        const started = Date.now();
        for (let attempt = 1; attempt <= internals.CONFIG.SECURITY.MAX_LOGIN_ATTEMPTS; attempt++) {
            const challenge = internals.issueChallenge();
            const nonce = solvePoW(challenge, 2);
            const response = await handler(event({
                path: '/login',
                method: 'POST',
                body: JSON.stringify({ user: 'admin', pass: 'wrong password', challenge, nonce }),
                headers: { 'content-type': 'application/json' }
            }), {});
            const expected = attempt === internals.CONFIG.SECURITY.MAX_LOGIN_ATTEMPTS ? 429 : 401;
            assert.equal(response.statusCode, expected);
        }
        assert.ok(Date.now() - started < 500);
        const locked = await handler(event({ path: '/login', method: 'POST' }), {});
        assert.equal(locked.statusCode, 429);
        assert.ok(Number(locked.headers['retry-after']) > 0);
    } finally {
        internals.CONFIG.SECURITY.POW_DIFFICULTY = difficulty;
    }
});

test('valid login token verifies and rejects tampering', async () => {
    resetState();
    const token = internals.genToken();
    const valid = await handler(event({
        path: '/verify',
        headers: { authorization: `Bearer ${token}` }
    }), {});
    assert.equal(valid.statusCode, 200);

    const tampered = `${token.slice(0, -1)}${token.endsWith('0') ? '1' : '0'}`;
    const invalid = await handler(event({
        path: '/verify',
        headers: { authorization: `Bearer ${tampered}` }
    }), {});
    assert.equal(invalid.statusCode, 401);
});

test('upload validates image magic bytes before writing to OSS', async () => {
    resetState();
    const token = internals.genToken();
    const invalidBody = Buffer.from('not an image').toString('latin1');
    const invalid = await handler(event({
        path: '/upload',
        method: 'POST',
        body: invalidBody,
        headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'image/png',
            'content-length': String(Buffer.byteLength(invalidBody, 'latin1'))
        }
    }), {});
    assert.equal(invalid.statusCode, 400);
    assert.equal(uploads.length, 0);

    const pngBody = Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
        Buffer.from('test payload')
    ]).toString('latin1');
    const valid = await handler(event({
        path: '/upload',
        method: 'POST',
        body: pngBody,
        headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'image/png',
            'content-length': String(Buffer.byteLength(pngBody, 'latin1'))
        }
    }), {});
    assert.equal(valid.statusCode, 200);
    assert.equal(uploads.length, 1);
    assert.match(uploads[0].key, /^m\/\d{2}[a-l]\d{2}\/[0-9a-f]{6}\.png$/);
    assert.equal(uploads[0].options.headers['Content-Type'], 'image/png');
});
