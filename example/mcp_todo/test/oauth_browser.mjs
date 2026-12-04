// oauth_browser.mjs - the OAuth sign-in in a real browser, as a person meets it from Claude Code or the
// claude.ai connector: headless Chrome opens /authorize, creates the account on the login page, presses
// Allow on the consent page, and the browser must reach the client's loopback redirect_uri (RFC 8252) with
// the code. A browser enforces the pages' Content-Security-Policy, form-action included, on the redirect
// that follows the form's POST; the C smoke (smoke_mcp_todo.c) posts the forms itself and cannot see that.
//
//   node test/oauth_browser.mjs build/cbase       (make oauth-browser; CHROME names the browser binary)
//
// A test-only dependency: Node 22 or later (its WebSocket) and Google Chrome. Exits 0 on PASS, 1 on FAIL,
// 2 only when Chrome or Node's WebSocket is missing (the make target says skip); a Chrome that is there and
// does not start is a failure, with its exit status and stderr.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const bin = process.argv[2];
// The browser: CHROME, else Google Chrome where macOS and Linux install it.
const CHROME = process.env.CHROME ||
    ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']
        .find((p) => existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
if (typeof WebSocket !== 'function' || !CHROME || !existsSync(CHROME)) process.exit(2);

const tmp = mkdtempSync(join(tmpdir(), 'cbase-oauth-browser-'));
const kids = [];
let fails = 0;
const ok = (what) => console.log(`ok    oauth browser: ${what}`);
const fail = (what) => { console.log(`FAIL  oauth browser: ${what}`); fails++; };

// A free port: listen on 0, read it, close.
const freePort = () => new Promise((res) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); });
});

// The client's loopback redirect_uri: a listener that keeps the query it is sent.
let callback = null;
const cb = createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/callback') callback = u.searchParams;
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('signed in: back to the app\n');
});
await new Promise((r) => cb.listen(0, '127.0.0.1', r));
const cbPort = cb.address().port;

async function main() {
    // The server: the example's own `cbase serve`, a fresh database, sign-up on the login page allowed.
    const port = await freePort();
    const pub = `http://127.0.0.1:${port}`;
    const srv = spawn(bin, ['serve'], {
        env: {
            PATH: process.env.PATH, CBASE_DEV: '1', CBASE_LISTEN: `127.0.0.1:${port}`, CBASE_PUBLIC_URL: pub,
            CBASE_DB: join(tmp, 'todo.sqlite'), CBASE_JWT_SECRET: 'oauth-browser-test-secret-0123456789abcdef',
            CBASE_OAUTH_ALLOW_SIGNUP: '1', CBASE_LOG_LEVEL: 'warn',
        },
        stdio: ['ignore', 'inherit', 'inherit'],
    });
    kids.push(srv);
    for (let i = 0; i < 100; i++) {
        try { if ((await fetch(`${pub}/health`)).ok) break; } catch { /* not up yet */ }
        await sleep(50);
    }

    // Registration (RFC 7591), as Claude Code registers: its loopback redirect_uri, port included.
    const redirect = `http://127.0.0.1:${cbPort}/callback`;
    const reg = await fetch(`${pub}/register`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_name: 'browser test', redirect_uris: [redirect],
                               token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'],
                               response_types: ['code'] }),
    });
    const client = await reg.json();
    if (reg.status !== 201 || !client.client_id) return fail(`POST /register answered ${reg.status}`);

    // The authorization request a client opens in the browser.
    const verifier = 'v'.repeat(43);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const q = new URLSearchParams({ response_type: 'code', client_id: client.client_id, redirect_uri: redirect,
                                    code_challenge: challenge, code_challenge_method: 'S256', scope: 'mcp',
                                    resource: `${pub}/mcp`, state: 'browser-state' });

    // Chrome, headless, driven over the DevTools protocol, launched the way cdom's tools/cdp.mjs launches it:
    // port 0, so the OS picks a free one and Chrome writes it to DevToolsActivePort in its own profile; one
    // deadline for the whole start (a cold CI runner's first Chrome can take well over 10 s; OAUTH_BROWSER_START_MS
    // overrides it); Chrome's stderr kept in the profile, so a start that fails says why, with its exit status.
    // --no-sandbox only under CI (GitHub sets CI=true): ubuntu-24.04's AppArmor refuses unprivileged user
    // namespaces, which Chrome's sandbox needs; a person's machine runs Chrome sandboxed. CHROME_ARGS adds flags.
    const prof = join(tmp, 'chrome');
    mkdirSync(prof);
    const errFile = join(tmp, 'chrome.err');
    const chrome = spawn(CHROME, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${prof}`, '--no-first-run',
                                  '--no-default-browser-check', '--use-mock-keychain', '--password-store=basic',
                                  ...(process.env.CI ? ['--no-sandbox'] : []),
                                  ...(process.env.CHROME_ARGS ? process.env.CHROME_ARGS.split(' ') : []), 'about:blank'],
                         { stdio: ['ignore', 'ignore', openSync(errFile, 'w')] });
    kids.push(chrome);
    let exit = null;
    chrome.on('exit', (code, sig) => { exit = sig ? `signal ${sig}` : `status ${code}`; });
    chrome.on('error', (e) => { exit = e.message; });
    const why = () => {
        let tail = '';
        try { tail = readFileSync(errFile, 'utf8').trim().split('\n').slice(-12).join('\n'); } catch { /* none */ }
        return `${exit ? `Chrome exited (${exit})` : 'Chrome is still running'}; ${CHROME}; its stderr:\n${tail}`;
    };
    const deadline = performance.now() + +(process.env.OAUTH_BROWSER_START_MS || 60000);
    let dbgPort = 0, wsUrl = null;
    while (!dbgPort && !exit && performance.now() < deadline) {
        try { dbgPort = +readFileSync(join(prof, 'DevToolsActivePort'), 'utf8').split('\n')[0]; } catch { await sleep(100); }
    }
    while (dbgPort && !wsUrl && !exit && performance.now() < deadline) {
        try {
            const list = await (await fetch(`http://127.0.0.1:${dbgPort}/json/list`)).json();
            wsUrl = list.find((t) => t.type === 'page')?.webSocketDebuggerUrl;
        } catch { /* not up yet */ }
        if (!wsUrl) await sleep(100);
    }
    if (!wsUrl) return fail(`Chrome did not start: ${dbgPort ? `no page on its port ${dbgPort}` : 'no DevToolsActivePort'}; ${why()}`);
    const ws = new WebSocket(wsUrl);
    await new Promise((r) => ws.addEventListener('open', r));
    let id = 0;
    const pending = new Map();
    const csp = [];
    ws.addEventListener('message', (m) => {
        const d = JSON.parse(m.data);
        if (d.id && pending.has(d.id)) { pending.get(d.id)(d.result); pending.delete(d.id); }
        if (d.method === 'Log.entryAdded' && /Content Security Policy/.test(d.params.entry.text)) csp.push(d.params.entry.text);
    });
    const send = (method, params = {}) => new Promise((r) => { const n = ++id; pending.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); });
    const evaluate = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true }))?.result?.value;
    const waitFor = async (expr, ms) => {
        for (let t = 0; t < ms; t += 50) { if (await evaluate(expr)) return true; await sleep(50); }
        return false;
    };
    await send('Page.enable');
    await send('Log.enable');
    await send('Page.navigate', { url: `${pub}/authorize?${q}` });

    // The login page: create the account.
    if (!await waitFor("!!document.querySelector('button[value=signup]')", 5000)) return fail(`the login page offers no "Create account": ${(await evaluate('document.body?.innerText'))?.slice(0, 300)}`);
    ok('the login page');
    await evaluate(`document.getElementById('username').value = 'browser-owner';
                    document.getElementById('password').value = 'a long enough password 123';
                    document.querySelector('button[value=signup]').click(); true`);

    // The consent page: Allow.
    if (!await waitFor("!!document.querySelector('button[value=allow]')", 5000)) return fail('no consent page after the sign-up');
    ok('the consent page');
    await evaluate("document.querySelector('button[value=allow]').click(); true");

    // The browser must arrive at the client's redirect_uri with the code.
    for (let t = 0; t < 5000 && !callback; t += 50) await sleep(50);
    if (!callback) {
        return fail(`the browser never reached ${redirect}${csp.length ? `: ${csp[0]}` : ''}`);
    }
    if (callback.get('state') !== 'browser-state' || !callback.get('code')) return fail(`the callback's query is ${callback}`);
    ok(`the browser reached the loopback redirect_uri with the code and the state (port ${cbPort})`);

    // And the code is good: the token endpoint takes it with the verifier.
    const tok = await fetch(`${pub}/token`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'authorization_code', code: callback.get('code'), redirect_uri: redirect,
                                    client_id: client.client_id, code_verifier: verifier, resource: `${pub}/mcp` }),
    });
    if (tok.status !== 200) return fail(`POST /token answered ${tok.status}`);
    ok('the code is exchanged for tokens');
    ws.close();
}

try {
    await main();
} catch (e) {
    fail(`threw: ${e?.stack || e}`);
} finally {
    for (const k of kids) k.kill('SIGTERM');
    cb.close();
    await sleep(200);
    rmSync(tmp, { recursive: true, force: true });
}
console.log(fails ? `FAIL  oauth browser: ${fails} failed` : 'ok    oauth browser: passed');
process.exit(fails ? 1 : 0);
