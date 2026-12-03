// driver.mjs - the official MCP TypeScript SDK's client against a cbase MCP server, through the whole OAuth trip.
// Run by tools/oauth_conformance.sh (read it first: it installs the SDK into its own empty directory and passes that
// directory here), never by hand in a directory that holds downloaded code.
//
//   node driver.mjs <MCP endpoint URL> <SDK install directory>      CONFORMANCE_USER and CONFORMANCE_PASSWORD in the environment
//
// What it does: connects with StreamableHTTPClientTransport and an OAuthClientProvider of its own. The SDK finds the
// protected-resource and authorization-server metadata itself, registers a client (dynamic registration), builds the
// PKCE authorization URL and hands it to redirectToAuthorization, which here plays the person: it fetches the login
// page, posts the owner's credentials and the consent, and keeps the code from the redirect (it never follows it).
// Then finishAuth exchanges the code, the client reconnects with the token, lists the tools and calls add_todo and
// list_todos. Exit 0 and a line "PASS" when all of it worked, 1 and the reason when not.
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

const [serverUrl, sdkDir] = process.argv.slice(2);
const user = process.env.CONFORMANCE_USER;
const password = process.env.CONFORMANCE_PASSWORD;
if (!serverUrl || !sdkDir || !user || !password) {
    console.error('usage: CONFORMANCE_USER=.. CONFORMANCE_PASSWORD=.. node driver.mjs <MCP endpoint URL> <SDK install directory>');
    process.exit(2);
}

const sdk = (p) => import(pathToFileURL(join(sdkDir, 'node_modules/@modelcontextprotocol/sdk/dist/esm', p)).href);
const { Client } = await sdk('client/index.js');
const { StreamableHTTPClientTransport } = await sdk('client/streamableHttp.js');
const { UnauthorizedError } = await sdk('client/auth.js');

const step = (s) => console.log(`-- ${s}`);
const fail = (s) => { console.error(`FAIL: ${s}`); process.exit(1); };

// ---- the person's side of the trip ------------------------------------------------------------------------

const unescapeHtml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

// The form of a page: its hidden fields, as the browser would send them back.
function hiddenFields(html) {
    const fields = new URLSearchParams();
    for (const m of html.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)"/g)) fields.append(m[1], unescapeHtml(m[2]));
    return fields;
}

// Where a page's form posts: its action, as the page wrote it, resolved against the page's own URL. The driver assumes
// no path of its own, so a server behind a path prefix is followed as a browser follows it.
function formAction(html, pageUrl) {
    const m = html.match(/<form method="post" action="([^"]*)"/);
    if (!m) fail('the page has no form');
    return new URL(unescapeHtml(m[1]), pageUrl);
}

async function post(url, fields) {
    return fetch(url, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: fields.toString(),
    });
}

// Opens the authorization URL the way a person does: the login page, the password, the consent; the redirect's query is kept.
async function signInAndConsent(authorizationUrl) {
    step(`authorization page: ${authorizationUrl.origin}${authorizationUrl.pathname}`);
    const page = await fetch(authorizationUrl, { redirect: 'manual' });
    if (page.status !== 200) fail(`the login page answered ${page.status}`);
    const html = await page.text();
    if (/<script/i.test(html)) fail('the login page has a script');
    const login = hiddenFields(html);
    login.set('step', 'login');
    login.set('username', user);
    login.set('password', password);
    const consentPage = await post(formAction(html, authorizationUrl), login);
    if (consentPage.status !== 200) fail(`the login answered ${consentPage.status}`);
    const consentHtml = await consentPage.text();
    if (!consentHtml.includes('Allow access?')) fail('the login did not lead to the consent page');
    const consent = hiddenFields(consentHtml);
    consent.set('decision', 'allow');
    const redirect = await post(formAction(consentHtml, authorizationUrl), consent);
    if (redirect.status !== 302) fail(`the consent answered ${redirect.status}`);
    const location = new URL(redirect.headers.get('location'));
    step(`redirect to ${location.origin}${location.pathname}`);
    return location;
}

// ---- the client's side: an OAuthClientProvider ------------------------------------------------------------------

class Provider {
    constructor() {
        this.redirectUri = 'http://127.0.0.1:53119/callback';
        this.saved = {};
        this.code = null;
        this.stateValue = 'conformance-state-' + randomUUID();
    }
    get redirectUrl() { return this.redirectUri; }
    get clientMetadata() {
        return {
            client_name: 'oauth-conformance (MCP TypeScript SDK)',
            redirect_uris: [this.redirectUri],
            grant_types: ['authorization_code', 'refresh_token'],
            response_types: ['code'],
            token_endpoint_auth_method: 'none',
        };
    }
    state() { return this.stateValue; }
    clientInformation() { return this.saved.client; }
    saveClientInformation(info) { step(`registered client ${info.client_id}`); this.saved.client = info; }
    tokens() { return this.saved.tokens; }
    saveTokens(tokens) { step(`tokens saved (token_type ${tokens.token_type}, scope ${tokens.scope}, refresh ${tokens.refresh_token ? 'yes' : 'no'})`); this.saved.tokens = tokens; }
    saveCodeVerifier(v) { this.saved.verifier = v; }
    codeVerifier() { return this.saved.verifier; }
    async redirectToAuthorization(url) {
        const location = await signInAndConsent(url);
        const sent = url.searchParams.get('state');
        if (sent && location.searchParams.get('state') !== sent) fail('the redirect carries another state');
        if (!location.searchParams.get('iss')) fail('the redirect carries no iss');
        this.code = location.searchParams.get('code');
        if (!this.code) fail(`the redirect carries no code: ${location}`);
    }
    invalidateCredentials(scope) { step(`invalidateCredentials(${scope})`); if (scope === 'all' || scope === 'tokens') delete this.saved.tokens; }
}
const provider = new Provider();

const endpoint = new URL(serverUrl);
const connect = async () => {
    const transport = new StreamableHTTPClientTransport(endpoint, { authProvider: provider });
    const client = new Client({ name: 'oauth-conformance', version: '1.0.0' });
    await client.connect(transport);
    return { client, transport };
};

let session;
try {
    step(`connecting to ${endpoint.href}`);
    const transport = new StreamableHTTPClientTransport(endpoint, { authProvider: provider });
    const client = new Client({ name: 'oauth-conformance', version: '1.0.0' });
    try {
        await client.connect(transport);
        fail('the server let an unauthenticated client in');
    } catch (e) {
        if (!(e instanceof UnauthorizedError)) throw e;
        step('401 seen, the SDK ran discovery, registration and the authorization redirect');
    }
    if (!provider.code) fail('the authorization step produced no code');
    await transport.finishAuth(provider.code);
    step('code exchanged for tokens');
    session = await connect();
} catch (e) {
    fail(`${e?.constructor?.name}: ${e?.message}`);
}

const { client } = session;
const info = client.getServerVersion();
step(`initialized: server ${info?.name} ${info?.version}`);
if (info?.name !== 'mcp-todo') fail(`unexpected server name ${info?.name}`);
const tools = await client.listTools();
const names = tools.tools.map((t) => t.name).sort();
step(`tools: ${names.join(', ')}`);
if (names.join() !== 'add_todo,list_todos') fail('the tools are not add_todo and list_todos');
const text = (r) => r.content?.[0]?.text ?? '';
const note = `conformance ${randomUUID()}`;
const added = await client.callTool({ name: 'add_todo', arguments: { text: note } });
if (added.isError || text(added) !== 'added') fail(`add_todo answered ${JSON.stringify(added)}`);
const listed = await client.callTool({ name: 'list_todos', arguments: {} });
if (listed.isError || !text(listed).includes(note)) fail(`list_todos does not hold the item: ${JSON.stringify(listed)}`);
step(`list_todos: ${text(listed).trim().split('\n').pop()}`);
await client.close();
console.log('PASS');
