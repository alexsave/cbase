// oauth_browser.mjs - the OAuth sign-in in a real browser, as a person meets it from Claude Code or the
// claude.ai connector: headless Chrome opens /authorize and the browser must reach the client's loopback
// redirect_uri (RFC 8252) with the code. A browser enforces the pages' Content-Security-Policy, form-action
// included, on the redirect that follows the form's POST, and runs the pages' own client; the C smoke
// (smoke_mcp_todo.c) posts the forms itself and cannot see either.
//
//   node test/oauth_browser.mjs build/cbase PROXY   (make oauth-browser; PROXY is cbase's build/prefix_proxy;
//                                                    CHROME names the browser binary)
//
// Three walks, each against a fresh server and database:
//   password   passkeys off: sign up on the login page, press Allow (the pages carry no script);
//   passkeys   CBASE_OAUTH_PASSKEYS=1 on http://localhost (a passkey's RP ID is a host name, never an IP address):
//              password sign-up, "Add a passkey for next time" on the consent page, Allow, code, token, the protected
//              route; then a fresh authorization signed in with the passkey alone; a sign-in whose signature is altered on
//              its way is refused; the code of the passkey sign-in is exchanged, and the MCP session lists the tools and
//              calls one (the last legs of tools/fake_claude, which cannot read a page that carries a script);
//   prefix     the same under an issuer with a path, http://localhost:PORT/openloops, behind cbase's prefix-stripping
//              proxy (tools/prefix_proxy, Caddy's handle_path and the two well-known rewrites), which refuses the rest.
// Chrome's virtual authenticator (CDP's WebAuthn domain: ctap2, internal, resident keys, user verification) is the
// person's device. Every walk fails on a Content-Security-Policy violation, whether Chrome reports it in the log or the
// page's own `securitypolicyviolation` event does.
//
// A test-only dependency: Node 22 or later (its WebSocket) and Google Chrome. Exits 0 on PASS, 1 on FAIL,
// 2 only when Chrome or Node's WebSocket is missing (the make target says skip); a Chrome that is there and
// does not start is a failure, with its exit status and stderr.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const bin = process.argv[2];
const proxyBin = process.argv[3];
// The browser: CHROME, else Google Chrome where macOS and Linux install it.
const CHROME = process.env.CHROME ||
    ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable']
        .find((p) => existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
if (typeof WebSocket !== 'function' || !CHROME || !existsSync(CHROME)) process.exit(2);

const tmp = mkdtempSync(join(tmpdir(), 'cbase-oauth-browser-'));
const kids = [];
const closers = [];
let fails = 0;
let walk = 'oauth browser';
const ok = (what) => console.log(`ok    ${walk}: ${what}`);
const fail = (what) => { console.log(`FAIL  ${walk}: ${what}`); fails++; return false; };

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
const redirect = `http://127.0.0.1:${cbPort}/callback`;

// The server: the example's own `cbase serve`, a fresh database, sign-up on the login page allowed.
// `pub` is the issuer as a person types it; `extra` is the walk's own settings.
async function startServer(name, port, pub, extra) {
    const srv = spawn(bin, ['serve'], {
        env: {
            PATH: process.env.PATH, CBASE_DEV: '1', CBASE_LISTEN: `127.0.0.1:${port}`, CBASE_PUBLIC_URL: pub,
            CBASE_DB: join(tmp, `${name}.sqlite`), CBASE_JWT_SECRET: 'oauth-browser-test-secret-0123456789abcdef',
            CBASE_OAUTH_ALLOW_SIGNUP: '1', CBASE_LOG_LEVEL: 'warn', ...extra,
        },
        stdio: ['ignore', 'inherit', 'inherit'],
    });
    kids.push(srv);
    let exit = null;
    srv.on('exit', (code, sig) => { exit = sig ? `signal ${sig}` : `status ${code}`; });
    for (let i = 0; i < 100 && !exit; i++) {
        try { if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) return srv; } catch { /* not up yet */ }
        await sleep(50);
    }
    fail(`the server did not come up (${exit || 'still starting'})`);
    return null;
}

// cbase's prefix-stripping proxy (tools/prefix_proxy/README.md) in front of the server: `/openloops/x` reaches it as `/x`,
// the two inserted well-known paths go as they are, every other path is the proxy's 404, and a server that is not
// there is its 502. It writes its port to a file once it listens.
async function startPrefixProxy(prefix, target) {
    const portFile = join(tmp, `proxy-${target}.port`);
    const px = spawn(proxyBin, ['--upstream', String(target), '--prefix', prefix, '--port-file', portFile],
                     { stdio: ['ignore', 'ignore', 'inherit'] });
    kids.push(px);
    let exit = null;
    px.on('exit', (code, sig) => { exit = sig ? `signal ${sig}` : `status ${code}`; });
    for (let i = 0; i < 100 && !exit; i++) {
        if (existsSync(portFile)) return Number(readFileSync(portFile, 'utf8'));
        await sleep(50);
    }
    fail(`the prefix proxy did not come up (${exit || 'still starting'})`);
    return 0;
}

// Chrome, headless, driven over the DevTools protocol, and started the way a cold CI runner needs:
// port 0, so the OS picks a free one and Chrome writes it to DevToolsActivePort in its own profile; one
// deadline for the whole start (a cold CI runner's first Chrome can take well over 10 s; OAUTH_BROWSER_START_MS
// overrides it); Chrome's stderr kept in the profile, so a start that fails says why, with its exit status.
// --no-sandbox only under CI (GitHub sets CI=true): ubuntu-24.04's AppArmor refuses unprivileged user
// namespaces, which Chrome's sandbox needs; a person's machine runs Chrome sandboxed. CHROME_ARGS adds flags.
async function startChrome() {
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
    if (!wsUrl) { fail(`Chrome did not start: ${dbgPort ? `no page on its port ${dbgPort}` : 'no DevToolsActivePort'}; ${why()}`); return null; }
    const ws = new WebSocket(wsUrl);
    await new Promise((r) => ws.addEventListener('open', r));
    let id = 0;
    const pending = new Map();
    const csp = [];   // every Content-Security-Policy violation: Chrome's log, and the page's own event
    const b = {
        csp,
        send: (method, params = {}) => new Promise((res, rej) => { const n = ++id; pending.set(n, { res, rej, method }); ws.send(JSON.stringify({ id: n, method, params })); }),
        close: () => ws.close(),
    };
    ws.addEventListener('message', (m) => {
        const d = JSON.parse(m.data);
        if (d.id && pending.has(d.id)) {
            const p = pending.get(d.id);
            pending.delete(d.id);
            if (d.error) p.rej(new Error(`${p.method}: ${d.error.message}`)); else p.res(d.result);
        }
        if (d.method === 'Log.entryAdded' && /Content Security Policy/i.test(d.params.entry.text)) csp.push(`log: ${d.params.entry.text}`);
        if (d.method === 'Runtime.bindingCalled' && d.params.name === 'cspReport') csp.push(`event: ${d.params.payload}`);
    });
    b.evaluate = async (expr, gesture = false) => {
        const r = await b.send('Runtime.evaluate', { expression: expr, returnByValue: true, userGesture: gesture });
        if (r.exceptionDetails) throw new Error(`evaluate: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
        return r.result?.value;
    };
    b.waitFor = async (expr, ms) => {
        for (let t = 0; t < ms; t += 50) { if (await b.evaluate(expr).catch(() => false)) return true; await sleep(50); }
        return false;
    };
    // A click as a person makes it: the pointer moves to the middle of the element, presses and releases.
    b.click = async (sel) => {
        const at = await b.evaluate(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null;
            e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
        if (!at) throw new Error(`nothing to click at ${sel}`);
        await b.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: at[0], y: at[1] });
        await b.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: at[0], y: at[1], button: 'left', clickCount: 1 });
        await b.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: at[0], y: at[1], button: 'left', clickCount: 1 });
    };
    await b.send('Page.enable');
    await b.send('Log.enable');
    await b.send('Runtime.enable');
    // Every document reports a policy violation as it happens, before any of the page's own script runs.
    await b.send('Runtime.addBinding', { name: 'cspReport' });
    await b.send('Page.addScriptToEvaluateOnNewDocument', { source: `document.addEventListener('securitypolicyviolation', (e) =>
        cspReport(e.violatedDirective + ' ' + e.blockedURI + ' ' + e.sourceFile + ':' + e.lineNumber), true);` });
    return b;
}

// The authorization request a client opens in the browser (RFC 7636 S256, RFC 8707 resource).
const verifier = 'v'.repeat(43);
const authorizeUrl = (pub, clientId, state) => `${pub}/authorize?${new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: redirect,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    scope: 'mcp', resource: `${pub}/mcp`, state })}`;

// Registration (RFC 7591), as Claude Code registers: its loopback redirect_uri, port included.
async function register(pub) {
    const reg = await fetch(`${pub}/register`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_name: 'browser test', redirect_uris: [redirect],
                               token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'],
                               response_types: ['code'] }),
    });
    const client = await reg.json();
    if (reg.status !== 201 || !client.client_id) { fail(`POST /register answered ${reg.status}`); return null; }
    return client;
}

// The browser must arrive at the client's redirect_uri with the code and the state.
async function reachCallback(state) {
    for (let t = 0; t < 8000 && !callback; t += 50) await sleep(50);
    if (!callback) return fail(`the browser never reached ${redirect}`);
    if (callback.get('state') !== state || !callback.get('code')) return fail(`the callback's query is ${callback}`);
    return true;
}

// The code is good: the token endpoint takes it with the verifier.
async function exchange(pub, clientId, code) {
    const tok = await fetch(`${pub}/token`, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirect,
                                    client_id: clientId, code_verifier: verifier, resource: `${pub}/mcp` }),
    });
    if (tok.status !== 200) { fail(`POST /token answered ${tok.status}`); return null; }
    return (await tok.json()).access_token;
}

// The protected route with the token: the MCP session as fake_claude's step 10 plays it (initialize, initialized,
// tools/list, tools/call), and the same route without a token is refused.
async function mcp(pub, token, text) {
    const head = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
    const rpc = async (body, auth = true) => fetch(`${pub}/mcp`, {
        method: 'POST', headers: auth ? { ...head, Authorization: `Bearer ${token}` } : head, body: JSON.stringify(body) });
    if ((await rpc({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} }, false)).status !== 401) return fail('the MCP route answered without a token');
    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'browser test', version: '1' } } });
    if (init.status !== 200 || (await init.json()).result?.serverInfo?.name !== 'mcp-todo') return fail(`initialize answered ${init.status}`);
    if ((await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' })).status !== 202) return fail('notifications/initialized was not 202');
    const list = await (await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).json();
    const names = (list.result?.tools || []).map((t) => t.name).sort().join(',');
    if (names !== 'add_todo,list_todos') return fail(`tools/list is ${names}`);
    const add = await (await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'add_todo', arguments: { text } } })).json();
    if (add.result?.isError) return fail(`add_todo failed: ${JSON.stringify(add)}`);
    const todos = await (await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'list_todos', arguments: {} } })).json();
    if (!JSON.stringify(todos.result).includes(text)) return fail(`list_todos does not hold "${text}": ${JSON.stringify(todos)}`);
    return true;
}

// OAUTH_BROWSER_SHOTS=<directory> keeps a picture of each page the passkey walks reach, for a person to look at.
const shot = async (b, name) => {
    if (!process.env.OAUTH_BROWSER_SHOTS) return;
    const { data } = await b.send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(join(process.env.OAUTH_BROWSER_SHOTS, `${walk.replace(/ /g, '-')}-${name}.png`), Buffer.from(data, 'base64'));
};
const pageText = async (b) => (await b.evaluate('document.body?.innerText') || '').slice(0, 300);

// WALK 1: passkeys off. Sign up on the login page, press Allow; the pages carry no script.
async function walkPassword(b) {
    walk = 'oauth browser';
    const port = await freePort();
    const pub = `http://127.0.0.1:${port}`;
    if (!await startServer('password', port, pub, {})) return;
    const client = await register(pub);
    if (!client) return;
    callback = null;
    await b.send('Page.navigate', { url: authorizeUrl(pub, client.client_id, 'browser-state') });

    // The login page: create the account.
    if (!await b.waitFor("!!document.querySelector('button[value=signup]')", 5000)) return fail(`the login page offers no "Create account": ${await pageText(b)}`);
    if (await b.evaluate('document.scripts.length') !== 0) return fail('the login page of a server without passkeys carries a script');
    ok('the login page');
    await b.evaluate(`document.getElementById('username').value = 'browser-owner';
                      document.getElementById('password').value = 'a long enough password 123';
                      document.querySelector('button[value=signup]').click(); true`);

    // The consent page: Allow.
    if (!await b.waitFor("!!document.querySelector('button[value=allow]')", 5000)) return fail('no consent page after the sign-up');
    ok('the consent page');
    await b.evaluate("document.querySelector('button[value=allow]').click(); true");

    // The browser must arrive at the client's redirect_uri with the code.
    if (!await reachCallback('browser-state')) return fail(`the browser never reached ${redirect}${b.csp.length ? `: ${b.csp[0]}` : ''}`);
    ok(`the browser reached the loopback redirect_uri with the code and the state (port ${cbPort})`);
    if (!await exchange(pub, client.client_id, callback.get('code'))) return;
    ok('the code is exchanged for tokens');
}

// The authenticator is the person's device: ctap2, internal, discoverable credentials, user verification done.
async function addAuthenticator(b) {
    await b.send('WebAuthn.enable');
    const { authenticatorId } = await b.send('WebAuthn.addVirtualAuthenticator', { options: {
        protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
        automaticPresenceSimulation: true } });
    return authenticatorId;
}

// WALKS 2 and 3: passkeys on, at the issuer `prefix` ("" or "/openloops").
async function walkPasskeys(b, label, prefix) {
    walk = `oauth browser ${label}`;
    const port = await freePort();
    const front = prefix ? await startPrefixProxy(prefix, port) : port;
    if (!front) return;
    const pub = `http://localhost:${front}${prefix}`;
    if (!await startServer(label, port, pub, { CBASE_OAUTH_PASSKEYS: '1' })) return;
    if (prefix && (await fetch(`http://localhost:${front}/health`)).status !== 404) return fail('the proxy answers outside its prefix');
    const client = await register(pub);
    if (!client) return;
    const auth = await addAuthenticator(b);
    const shown = (sel) => `(() => { const e = document.querySelector(${JSON.stringify(sel)}); return !!e && !e.closest('[hidden]') && e.offsetParent !== null; })()`;
    const nCsp = b.csp.length;

    // (1) The login page: the passkey form is there and shown by the client, the password form is still the page's.
    callback = null;
    const t0 = performance.now();
    await b.send('Page.navigate', { url: authorizeUrl(pub, client.client_id, 'state-1') });
    if (!await b.waitFor(shown('form[data-passkey=get] button'), 8000)) return fail(`the login page never showed "Sign in with a passkey": ${await pageText(b)}`);
    if (!await b.evaluate("!!document.querySelector('input[name=password]') && !!document.querySelector('button[value=signup]')")) return fail('the password form is gone');
    ok(`the login page shows the passkey form beside the password form (${Math.round(performance.now() - t0)} ms from the request)`);
    await shot(b, 'login');

    // (2) Sign up with a password, then add a passkey on the consent page.
    await b.evaluate(`document.getElementById('username').value = 'passkey-owner';
                      document.getElementById('password').value = 'a long enough password 123';
                      document.querySelector('button[value=signup]').click(); true`);
    if (!await b.waitFor(shown('form[data-passkey=create] button'), 8000)) return fail(`the consent page never showed "Add a passkey for next time": ${await pageText(b)}`);
    ok('the consent page offers "Add a passkey for next time"');
    await shot(b, 'consent');
    // A ceremony the browser refuses (a relying party that is not this page's host: SecurityError) takes the passkey form
    // away and leaves the page as it was served; the form is then put back to make the real one.
    await b.evaluate("document.querySelector('form[data-passkey=create]').dataset.rpId = 'example.org'");
    await b.click('form[data-passkey=create] button');
    if (!await b.waitFor("document.querySelector('form[data-passkey=create]').hidden === true", 8000)) return fail(`a refused ceremony left the passkey form shown: ${await pageText(b)} / ${JSON.stringify((await b.send('WebAuthn.getCredentials', { authenticatorId: auth })).credentials.map((c) => c.rpId))}`);
    if (!await b.evaluate("!!document.querySelector('button[value=allow]')")) return fail('a refused ceremony changed the page');
    if ((await b.send('WebAuthn.getCredentials', { authenticatorId: auth })).credentials.length !== 0) return fail('a refused ceremony made a credential');
    ok('a ceremony the browser refuses hides the passkey form and leaves the consent page as it was');
    await b.evaluate("(() => { const f = document.querySelector('form[data-passkey=create]'); f.dataset.rpId = 'localhost'; f.hidden = false; })()");
    await b.click('form[data-passkey=create] button');
    let creds = [];
    for (let t = 0; t < 8000 && !creds.length; t += 100) { creds = (await b.send('WebAuthn.getCredentials', { authenticatorId: auth })).credentials; await sleep(100); }
    if (creds.length !== 1 || !creds[0].isResidentCredential || creds[0].rpId !== 'localhost') return fail(`the authenticator holds ${JSON.stringify(creds.map((c) => [c.rpId, c.isResidentCredential]))}: ${await pageText(b)}`);
    if (!await b.waitFor("!document.querySelector('form[data-passkey]') && !!document.querySelector('button[value=allow]')", 8000)) return fail(`the consent page after adding a passkey: ${await pageText(b)}`);
    if (await b.evaluate('document.scripts.length') !== 0) return fail('the consent page with nothing to offer carries a script');
    ok('a passkey was created by the page, stored by the server, and the consent page is shown again without the offer');

    // (3) Allow: code, token, the protected route.
    await b.evaluate("document.querySelector('button[value=allow]').click(); true");
    if (!await reachCallback('state-1')) return;
    let token = await exchange(pub, client.client_id, callback.get('code'));
    if (!token) return;
    if (!await mcp(pub, token, 'after the password')) return;
    ok('the password sign-in ended in a code, a token and a call of the protected route');

    // (4) A fresh authorization, signed in with the passkey alone; one whose signature is altered on its way is refused.
    callback = null;
    await b.send('Page.navigate', { url: authorizeUrl(pub, client.client_id, 'state-2') });
    if (!await b.waitFor(shown('form[data-passkey=get] button'), 8000)) return fail('the second login page never showed the passkey form');
    // A prompt the person cancels (here: user verification fails, which Chrome answers as NotAllowedError) leaves the page as it is.
    await b.send('WebAuthn.setUserVerified', { authenticatorId: auth, isUserVerified: false });
    await b.evaluate('window.stay = 1');
    await b.click('form[data-passkey=get] button');
    await sleep(1500);
    if (!await b.evaluate(`window.stay === 1 && ${shown('form[data-passkey=get] button')} && !document.querySelector('.error')`)) return fail(`a cancelled passkey prompt changed the page: ${await pageText(b)}`);
    await b.send('WebAuthn.setUserVerified', { authenticatorId: auth, isUserVerified: true });
    ok('a cancelled passkey prompt leaves the login page as it is');
    // The page's own form.submit is wrapped, so the answer the client wrote is altered (its signature's first character)
    // at the moment it leaves: what an attacker with a stolen page or a broken authenticator could send.
    await b.evaluate(`(() => { const s = HTMLFormElement.prototype.submit; HTMLFormElement.prototype.submit = function () {
        const f = this.elements.passkey_signature; if (f) f.value = (f.value[0] === 'A' ? 'B' : 'A') + f.value.slice(1); s.call(this); }; })()`);
    await b.click('form[data-passkey=get] button');
    if (!await b.waitFor("!!document.querySelector('.error') && /passkey did not work/.test(document.body.innerText)", 8000)) return fail(`an altered signature was not refused: ${await pageText(b)}`);
    if (await b.evaluate("!!document.querySelector('button[value=allow]')")) return fail('an altered signature reached the consent page');
    ok('a passkey answer with an altered signature is refused with the page\'s error line');
    await shot(b, 'refused');
    if (!await b.waitFor(shown('form[data-passkey=get] button'), 8000)) return fail('the page after a refusal does not show the passkey form again');
    await b.click('form[data-passkey=get] button');
    if (!await b.waitFor("!!document.querySelector('button[value=allow]') && !document.querySelector('form[data-passkey]')", 8000)) return fail(`the passkey did not sign in: ${await pageText(b)}`);
    if (!/passkey-owner/i.test(await pageText(b))) return fail('the consent page does not name the account');
    ok('the passkey signed in, and the consent page is the account\'s');
    await b.evaluate("document.querySelector('button[value=allow]').click(); true");
    if (!await reachCallback('state-2')) return;
    token = await exchange(pub, client.client_id, callback.get('code'));
    if (!token) return;
    if (!await mcp(pub, token, 'after the passkey')) return;
    ok('the passkey sign-in ended in a code, a token, the MCP tools list and a tool call');

    creds = (await b.send('WebAuthn.getCredentials', { authenticatorId: auth })).credentials;
    if (creds.length !== 1) return fail(`the authenticator holds ${creds.length} credentials, not 1`);
    await b.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: auth });

    if (b.csp.length > nCsp) return fail(`a Content-Security-Policy violation: ${b.csp.slice(nCsp).join(' | ')}`);
    ok('no Content-Security-Policy violation, in Chrome\'s log or in the page');
}

try {
    const b = await startChrome();
    if (b) {
        closers.push(() => b.close());
        for (const w of [() => walkPassword(b), () => walkPasskeys(b, 'passkeys', ''), () => walkPasskeys(b, 'prefix', '/openloops')]) {
            const before = fails;
            await w().catch((e) => fail(`threw: ${e?.stack || e}`));
            if (fails > before) break;   // a walk that failed leaves its server and page as they were: the rest is not meaningful
        }
        if (b.csp.length && !fails) fail(`a Content-Security-Policy violation: ${b.csp[0]}`);
    }
} catch (e) {
    fail(`threw: ${e?.stack || e}`);
} finally {
    for (const c of closers) try { c(); } catch { /* closing */ }
    for (const k of kids) k.kill('SIGTERM');
    cb.close();
    await sleep(200);
    rmSync(tmp, { recursive: true, force: true });
}
walk = 'oauth browser';
console.log(fails ? `FAIL  ${walk}: ${fails} failed` : `ok    ${walk}: passed`);
process.exit(fails ? 1 : 0);
