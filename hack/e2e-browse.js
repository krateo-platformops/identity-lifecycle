// A person in a real (headless) browser, for hack/e2e-accountinvitation-flow.sh. It reads its inputs from the
// environment and prints one line per result; it never prints the password, a link or a code except the final
// "CODE=" line that the test reads and does not show.
//   STAGE=password: opens the mailed link and sets the password on Keycloak's own pages.
//   STAGE=totp:     (only when the invitation mail also asks for a code app) opens the mailed link, sets the password, sets up
//                   the code app from the key Keycloak shows, then signs in with a code made from that key. The key never
//                   leaves this process. It stops at the same refused redirect and prints the code like the login stage.
//   STAGE=login:    opens authn's authorize URL in a NEW browser context (no cookies), signs in on Keycloak's form, and stops at the
//                   redirect back to the portal, which is refused on purpose (nothing listens there); the redirect's code is printed.
// Lines the test reads: LOGINFORM=shown (the user name and password form came: no session gave the code), and for the code app stage OTP=asked
// (the page for the code came after the right password and no redirect code before it), OTPWRONG=refused (a wrong code was refused, still no
// redirect code), OTPRIGHT=accepted (the right code of the next time step gave the code). A code that comes without its question ends the run.
const { chromium } = require('playwright');
const crypto = require('crypto');
const http = require('http');
// RFC 6238 and RFC 4226: HOTP over the 30 s (or the page's) time step, from a base32 key; SHA-1, 256 or 512 as the page says.
function totp(key, at, digits = 6, period = 30, alg = 'sha1') {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of key.replace(/[\s=]/g, '').toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(Math.floor(at / (period * 1000))));
  const h = crypto.createHmac(alg, Buffer.from(bytes)).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % (10 ** digits)).padStart(digits, '0');
}
// A wrong code: a code of the same length that is none of the codes of the two steps before, the current one and the two after (Keycloak accepts
// a window of one step each way; two are kept clear).
function wrongCode(key, at, digits = 6, period = 30, alg = 'sha1') {
  const bad = new Set();
  for (let k = -2; k <= 2; k++) bad.add(totp(key, at + k * period * 1000, digits, period, alg));
  const m = 10 ** digits;
  let n = (parseInt(totp(key, at, digits, period, alg), 10) + 1) % m;
  for (let i = 0; i < m; i++) { const c = String(n).padStart(digits, '0'); if (!bad.has(c)) return c; n = (n + 1) % m; }
  throw new Error('no wrong code found');
}
// The key of the RFC 6238 test vectors, the twenty ASCII characters 12345678901234567890, in base32 (made here from the RFC's text, not written out).
function rfcKey() {
  const bits = [...Buffer.from('1234567890'.repeat(2))].map((b) => b.toString(2).padStart(8, '0')).join('');
  return bits.match(/.{5}/g).map((b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(b, 2)]).join('');
}
function selftestWrong() {
  const k = rfcKey();
  for (const d of [6, 8]) for (let i = 0; i < 400; i++) {
    const at = 1700000000000 + i * 7919 * 1000, w = wrongCode(k, at, d);
    if (w.length !== d || !/^\d+$/.test(w)) throw new Error('wrongCode has the wrong shape: ' + w.length);
    for (let j = -2; j <= 2; j++) if (w === totp(k, at + j * 30000, d)) throw new Error('wrongCode equals the code of step ' + j);
  }
  console.log('WRONGSELFTEST=ok');
}
// The test vectors of RFC 6238 appendix B (SHA-1, secret "12345678901234567890"), the last six digits of each eight-digit value.
function selftest() {
  const k = rfcKey();
  const v = [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037']];
  for (const [t, want] of v) {
    const got = totp(k, t * 1000);
    if (got !== want) throw new Error('RFC 6238 vector failed at T=' + t + ': got ' + got + ' want ' + want);
  }
  console.log('TOTPSELFTEST=ok');
}
// The code comes in a redirect (Keycloak answers the login form with a 302 to the portal's address). page.route is not called for the redirected
// requests of a chain, but the 'request' event is: the code is taken from there. codeFromUrl is the pure part.
function codeFromUrl(prefix, url) {
  if (!url.startsWith(prefix)) return null;
  try { return new URL(url).searchParams.get('code') || ''; } catch (e) { return null; }
}
function selftestUrl() {
  const p = 'http://portal.invalid/cb';
  const want = [[p + '?code=abc&state=s', 'abc'], [p + '?state=s', ''], ['http://other.invalid/cb?code=abc', null], ['not a url', null]];
  for (const [u, w] of want) { const g = codeFromUrl(p, u); if (g !== w) throw new Error('codeFromUrl(' + u + ') gave ' + g + ' want ' + w); }
  console.log('URLSELFTEST=ok');
}
// watchCode: registered BEFORE the first navigation. code is the code of the first request whose URL starts with the prefix; last is the last
// navigation's address without its query (what to print when no code came).
function watchCode(page, prefix) {
  const w = { code: '', hit: false, last: '' };
  page.on('request', (req) => {
    const c = codeFromUrl(prefix, req.url());
    if (c !== null) { w.hit = true; if (c && !w.code) w.code = c; }
    if (req.isNavigationRequest()) { try { const u = new URL(req.url()); w.last = u.protocol + '//' + u.host + u.pathname; } catch (e) { w.last = '?'; } }
  });
  return w;
}
async function until(cond, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await cond()) return true; await new Promise((r) => setTimeout(r, 200)); }
  return false;
}
// The selectors below are those of Keycloak 26.8.3's own keycloak.v2 login theme (the one the Krateo Keycloak image uses), read at the tag from
// themes/src/main/resources/theme/keycloak.v2/login/: login-config-totp.ftl (#mode-manual, #kc-totp-secret-key, #kc-totp-algorithm, #kc-totp-digits,
// #kc-totp-period, input[name=totp], input[name=userLabel], #saveTOTPBtn), login-otp.ftl (input[name=otp]), login-update-password.ftl (password-new,
// password-confirm) and login.ftl (#username, #password, #kc-login). A page that is none of these is reported by its title and its field NAMES, never values.
async function fieldNames(page) {
  try {
    return await page.evaluate(() => Array.from(document.querySelectorAll('input, button, select, textarea')).map((e) => (e.name || e.id || e.tagName.toLowerCase()) + ':' + (e.type || '')).slice(0, 25).join(','));
  } catch (e) { return '?'; }
}
async function unknownPage(page, what) {
  console.log('UNKNOWNPAGE=' + what + ' - title: ' + (await page.title()).replace(/\s+/g, ' ').slice(0, 80) + '; fields: ' + (await fieldNames(page)));
}
// Keycloak's visible error text on the page, if there is one (no query, no address).
async function pageError(page) {
  try {
    const t = await page.locator('#input-error, [id^="input-error"], .kc-feedback-text, #kc-error-message, .pf-v5-c-alert__title, .alert-error').first().innerText({ timeout: 1000 });
    return t.replace(/\s+/g, ' ').slice(0, 150);
  } catch (e) { return ''; }
}
async function noCode(page, w) {
  console.log('NOCODE=requests to the redirect address seen: ' + w.hit + '; last page: ' + (w.last || 'none') + '; keycloak says: ' + (await pageError(page) || 'nothing'));
  await unknownPage(page, 'the page when no code came');
}
// redirtest: no Keycloak. A tiny server answers a POSTed form with a 302 to a refused address carrying ?code=test. The new way (the request event)
// must find "test"; the old way (page.route alone) is the control that the explanation is right: it should find nothing.
async function redirtest(b) {
  const prefix = 'http://127.0.0.1:1/cb';
  const srv = http.createServer((req, res) => {
    if (req.method === 'POST') { res.writeHead(302, { Location: prefix + '?code=test&state=s' }); res.end(); return; }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<form method="post" action="/go"><button id="go" type="submit">go</button></form>');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + srv.address().port + '/';
  const run = async (how) => {
    const page = await (await b.newContext()).newPage();
    let found = '';
    const w = watchCode(page, prefix);
    if (how === 'old') await page.route(prefix + '**', (route) => { const c = codeFromUrl(prefix, route.request().url()); if (c) found = c; route.abort(); });
    await page.goto(base);
    await page.click('#go');
    if (how === 'new') await until(() => w.code !== '', 5000); else await new Promise((r) => setTimeout(r, 2500));
    await page.close();
    return how === 'new' ? w.code : found;
  };
  const nw = await run('new'); const old = await run('old');
  srv.close();
  console.log('REDIRTEST=' + (nw === 'test' ? 'ok' : 'FAILED: the request event gave "' + nw + '"'));
  console.log('REDIRTEST_OLD=' + (old === '' ? 'nothing (as explained: page.route does not see the redirected request)' : 'FOUND "' + old + '": the explanation of the fault is wrong, the journey goes on'));
  if (nw !== 'test') throw new Error('the request event did not give the code');
}
// ---------------------------------------------------------------------------------------------------------------------
// The sign-ins after the set-up. This realm asks for the code of the app only at a step-up (acr_values=gold, the request the portal sends from
// authn's stepUpAuthCodeURL); a plain sign-in asks for the password only. Every line the test reads is printed here, and never a code, a key, a
// password or a token: a token is only decoded, for its acr.
//   LOGINFORM=shown        the first plain sign-in, in a NEW browser context (no cookie), showed the user name and password form
//   OTP=notasked           ... and the redirect with the code came without any page for a code
//   AUTHN=200              authn accepted that code (it is exchanged here, within the code's short life)
//   ACR_PLAIN=<acr>        a second plain request of the same browser session, its code exchanged at Keycloak: the acr of a plain sign-in
//   GOLDOTP=asked          the gold request showed the page for the code and no redirect code had come
//   GOLDOTPWRONG=refused   a wrong code was refused, still no redirect code        GOLDOTPRIGHT=accepted  the right code of an unused step gave the code
//   ACR_GOLD=<acr>         the acr of the token for that code
// and, for a person with no code app yet (the plain sign-in, then a gold request in the same session):
//   GOLDSETUP=asked        the gold request showed the page to SET UP the app (input[name=totp]) and no redirect code        ACR_ABANDON=<acr>  the page was left, a plain
//                          request gave a code: its acr        GOLDSETUPDONE=code|otp  the set-up was finished in a second gold request        ACR_SETUP=<acr>  its token's acr
//   GOLD2FORM=shown GOLD2OTP=asked GOLD2OTPRIGHT=accepted ACR_GOLD2=<acr>  a third gold request from a new browser context: password, the page for the code, the code.
const out = (l) => console.log(l);
const realClock = { now: () => Date.now(), sleep: (ms) => new Promise((r) => setTimeout(r, ms)) };
async function present(page, sel) { try { return (await page.locator(sel).count()) > 0; } catch (e) { return false; } }
async function newSession(b, prefix) {
  const page = await (await b.newContext()).newPage();
  await page.route(prefix + '**', (route) => route.abort());  // nothing listens there; stops the page from loading it
  return { page, prefix };
}
async function where(s, w) {
  if (w.hit) return 'code';
  if (await present(s.page, 'input[name="otp"]')) return 'otp';
  if (await present(s.page, 'input[name="totp"]')) return 'setup';
  if (await present(s.page, '#username')) return 'form';
  return 'other';
}
async function arrive(s, url, waitMs) {
  const w = watchCode(s.page, s.prefix);   // before the navigation
  await s.page.goto(url).catch(() => {});
  await until(async () => (await where(s, w)) !== 'other', waitMs);
  return { w, at: await where(s, w) };
}
async function settle(s, w, waitMs) {      // after a submit: wait for the redirect or for the next page (not the form that was just filled)
  await until(async () => w.hit || (await present(s.page, 'input[name="otp"]')) || (await present(s.page, 'input[name="totp"]')), waitMs);
  return where(s, w);
}
async function fillLogin(s, o) { await s.page.fill('#username', o.user); await s.page.fill('#password', o.pw); await s.page.click('#kc-login'); }
// The code app set up from the key the page shows (the key stays in this process). Returns the parameters; the code it used is of the current step.
async function registerTotp(page, o) {
  const clock = o.clock || realClock;
  if (!(await present(page, '#kc-totp-secret-key'))) { await page.click('#mode-manual'); await page.waitForSelector('#kc-totp-secret-key', { timeout: 20000 }); }
  const secret = (await page.locator('#kc-totp-secret-key').first().innerText()).trim();
  const num = async (id, d) => { const t = (await present(page, id)) ? await page.locator(id).first().innerText() : ''; const m = t.match(/(\d+)\s*$/); return m ? parseInt(m[1], 10) : d; };
  const digits = await num('#kc-totp-digits', 6), period = await num('#kc-totp-period', 30);
  const algText = (await present(page, '#kc-totp-algorithm')) ? await page.locator('#kc-totp-algorithm').first().innerText() : 'HmacSHA1';
  const alg = /512/.test(algText) ? 'sha512' : /256/.test(algText) ? 'sha256' : 'sha1';
  await page.fill('input[name="totp"]', totp(secret, clock.now(), digits, period, alg));
  if (await present(page, 'input[name="userLabel"]')) await page.fill('input[name="userLabel"]', 'e2e');
  await page.click('#saveTOTPBtn');
  return { secret, digits, period, alg, lastStep: Math.floor(clock.now() / (period * 1000)) };
}
// A code of a time step that no code was used in yet (Keycloak refuses a code it has accepted already).
async function freshCode(o) {
  const clock = o.clock || realClock, step = o.period * 1000;
  if (Math.floor(clock.now() / step) <= o.lastStep) { const t0 = clock.now(); await clock.sleep((Math.floor(t0 / step) + 1) * step - t0 + 1500); }
  o.lastStep = Math.floor(clock.now() / step);
  return totp(o.secret, clock.now(), o.digits, o.period, o.alg);
}
// The page for the code is shown: (optionally) one wrong code first, then the right one. tag names the lines.
async function codePage(s, w, o, tag, withWrong) {
  const waitMs = o.waitMs || 30000, clock = o.clock || realClock;
  out(tag + 'OTP=asked');
  if (withWrong) {
    await s.page.fill('input[name="otp"]', wrongCode(o.secret, clock.now(), o.digits, o.period, o.alg));
    await s.page.click('#kc-login');
    await until(async () => w.hit, Math.min(waitMs, 4000));
    if (w.hit) { out(tag + 'OTPWRONG=accepted: a wrong code gave the redirect'); return null; }
    if (!(await present(s.page, 'input[name="otp"]'))) { out(tag + 'OTPWRONG=unclear: no code and no page for the code'); await noCode(s.page, w); return null; }
    out(tag + 'OTPWRONG=refused (keycloak says: ' + ((await pageError(s.page)) || 'nothing') + ')');
  }
  await s.page.fill('input[name="otp"]', await freshCode(o));
  await s.page.click('#kc-login');
  await until(() => w.code !== '', waitMs);
  out(tag + 'OTPRIGHT=' + (w.code ? 'accepted' : 'refused'));
  if (!w.code) await noCode(s.page, w);
  return w.code || null;
}
// The first plain sign-in: from a new context, the form must be there, and no page for a code may come.
async function plainSignIn(s, o) {
  const waitMs = o.waitMs || 30000;
  const { w, at } = await arrive(s, o.authz, Math.min(waitMs, 15000));
  if (at !== 'form') {
    out('LOGINFORM=absent: ' + (at === 'code' ? 'a redirect with a code came without any form (a session of the browser gave it)' : 'the user name and password form did not appear'));
    if (at !== 'code') await noCode(s.page, w);
    return null;
  }
  out('LOGINFORM=shown');
  await fillLogin(s, o);
  const to = await settle(s, w, waitMs);
  if (to === 'otp' || to === 'setup') { out('OTP=asked: a page for the code came in a plain sign-in (this realm asks for it at a step-up only)'); return null; }
  if (!w.code) { out('OTP=none: no redirect code and no page for a code'); await noCode(s.page, w); return null; }
  out('OTP=notasked');
  return w.code;
}
// A plain request in a session that exists: the code comes at once.
async function plainAgain(s, o) {
  const { w, at } = await arrive(s, o.authz, Math.min(o.waitMs || 30000, 15000));
  if (at !== 'code' || !w.code) { out('PLAINAGAIN=nocode: the page was "' + at + '"'); await noCode(s.page, w); return null; }
  return w.code;
}
// The gold request: the way the portal sends it. A password asked again is told and answered.
async function goldRequest(s, o) {
  const { w, at } = await arrive(s, o.gold, Math.min(o.waitMs || 30000, 15000));
  if (at !== 'form') return { w, at };
  out('GOLDPASSWORD=asked (the gold request asked for the password again)');
  await fillLogin(s, o);
  return { w, at: await settle(s, w, o.waitMs || 30000) };
}
async function authnLogin(o, code) {
  try {
    const r = await (o.fetch || fetch)(o.authnUrl + '/oidc/login?name=keycloak', { headers: { 'X-Auth-Code': code, 'X-Code-Verifier': o.verPlain } });
    return r.status;
  } catch (e) { return 'ERR'; }
}
// The code is traded at Keycloak's token endpoint the way the (public, PKCE) client does it; only the acr claim is printed.
async function acrOf(o, code, verifier, label) {
  const u = new URL(o.authz);
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, client_id: u.searchParams.get('client_id') || '', redirect_uri: u.searchParams.get('redirect_uri') || '', code_verifier: verifier });
  try {
    const r = await (o.fetch || fetch)(o.tokenUrl, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString() });
    const j = await r.json().catch(() => ({}));
    const tok = j.id_token || j.access_token;
    if (!r.ok || !tok) { out('ACR_' + label + '=none (the token endpoint answered ' + r.status + ')'); return ''; }
    const acr = String(JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString()).acr ?? '');
    out('ACR_' + label + '=' + (acr || 'none (the token has no acr claim)'));
    return acr;
  } catch (e) { out('ACR_' + label + '=none (' + String(e).slice(0, 60) + ')'); return ''; }
}
// A person WITH a code app: plain sign-in (no code page), the same session's plain request (the control for the acr), then the gold request.
async function runWithApp(b, o) {
  const s = await newSession(b, o.prefix);
  const code = await plainSignIn(s, o); if (!code) return false;
  out('AUTHN=' + await authnLogin(o, code));
  const c2 = await plainAgain(s, o); if (!c2) return false;
  await acrOf(o, c2, o.verPlain, 'PLAIN');
  const { w, at } = await goldRequest(s, o);
  if (at === 'code') { out('GOLDOTP=skipped: the redirect with a code came without the question for the code'); return false; }
  if (at !== 'otp') { out('GOLDOTP=notasked: the page after the gold request was "' + at + '"'); await noCode(s.page, w); return false; }
  const gc = await codePage(s, w, o, 'GOLD', o.wrongOk); if (!gc) return false;
  await acrOf(o, gc, o.verGold, 'GOLD');
  return true;
}
// A person WITHOUT a code app: plain sign-in, then gold requests of the same session: the set-up page (left, then finished), then, from a new context, the code page.
async function runWithoutApp(b, o) {
  const s = await newSession(b, o.prefix);
  const code = await plainSignIn(s, o); if (!code) return false;
  out('AUTHN=' + await authnLogin(o, code));
  let g = await goldRequest(s, o);
  if (g.at === 'code') { out('GOLDSETUP=skipped: the redirect with a code came without the set-up of the code app'); return false; }
  if (g.at !== 'setup') { out('GOLDSETUP=missing: the page after the gold request was "' + g.at + '"'); await noCode(s.page, g.w); return false; }
  out('GOLDSETUP=asked');
  const c3 = await plainAgain(s, o); if (!c3) return false;
  await acrOf(o, c3, o.verPlain, 'ABANDON');
  g = await goldRequest(s, o);
  if (g.at !== 'setup') { out('GOLDSETUP=missing: the second gold request showed "' + g.at + '"'); await noCode(s.page, g.w); return false; }
  Object.assign(o, await registerTotp(s.page, o));
  let to = await settle(s, g.w, o.waitMs || 30000), gc = g.w.code;
  if (to === 'otp') { out('GOLDSETUPDONE=otp'); gc = await codePage(s, g.w, o, 'GOLDB', false); }
  else if (to === 'code') out('GOLDSETUPDONE=code');
  else { out('GOLDSETUPDONE=none: the page after the set-up was "' + to + '"'); await noCode(s.page, g.w); return false; }
  if (!gc) return false;
  await acrOf(o, gc, o.verGold, 'SETUP');
  const s2 = await newSession(b, o.prefix);
  const { w, at } = await arrive(s2, o.gold, Math.min(o.waitMs || 30000, 15000));
  if (at !== 'form') { out('GOLD2FORM=absent: the page was "' + at + '"'); return false; }
  out('GOLD2FORM=shown');
  await fillLogin(s2, o);
  to = await settle(s2, w, o.waitMs || 30000);
  if (to === 'code') { out('GOLD2OTP=skipped: the redirect with a code came without the question for the code'); return false; }
  if (to !== 'otp') { out('GOLD2OTP=notasked: the page was "' + to + '"'); await noCode(s2.page, w); return false; }
  const c4 = await codePage(s2, w, o, 'GOLD2', false); if (!c4) return false;
  await acrOf(o, c4, o.verGold, 'GOLD2');
  return true;
}
// The account console is a client with no flow binding of its own: it signs in through the realm's own browser flow. Where that flow has levels, the
// code of a person who has a code app is asked in a PLAIN sign-in there (no acr_values), and a person without an app is asked for nothing.
//   REALMFORM=shown   the form came     REALMOTP=asked / REALMOTPRIGHT=accepted   (a person with an app)      REALMPLAIN=notasked   (a person without)
function accountAuthz(authz, challenge) {
  const u = new URL(authz); const base = u.origin + u.pathname.split('/protocol/')[0];
  const prefix = base + '/account/';
  const q = new URLSearchParams({ client_id: 'account-console', redirect_uri: prefix, response_type: 'code', scope: 'openid', response_mode: 'query',
    code_challenge: challenge, code_challenge_method: 'S256', state: 's', nonce: 'n' });
  return { prefix, url: base + '/protocol/openid-connect/auth?' + q.toString() };
}
function selftestAccount() {
  const a = accountAuthz('http://kc.invalid:8080/realms/r/protocol/openid-connect/auth?client_id=x&redirect_uri=y', 'CH');
  const q = new URL(a.url).searchParams;
  if (a.prefix !== 'http://kc.invalid:8080/realms/r/account/' || q.get('client_id') !== 'account-console' || q.get('redirect_uri') !== a.prefix || q.get('acr_values') !== null
      || !a.url.startsWith('http://kc.invalid:8080/realms/r/protocol/openid-connect/auth?') || q.get('code_challenge') !== 'CH') throw new Error('accountAuthz is wrong: ' + a.url);
  console.log('ACCTSELFTEST=ok');
}
async function runRealmFlow(b, o, hasApp) {
  const a = accountAuthz(o.authz, crypto.createHash('sha256').update(crypto.randomBytes(32)).digest('base64url'));
  const s = await newSession(b, a.prefix);
  const { w, at } = await arrive(s, a.url, Math.min(o.waitMs || 30000, 15000));
  if (at !== 'form') { out('REALMFORM=absent: the page was "' + at + '"'); return false; }
  out('REALMFORM=shown');
  await fillLogin(s, o);
  const to = await settle(s, w, o.waitMs || 30000);
  if (hasApp) {
    if (to === 'code') { out('REALMOTP=skipped: the redirect with a code came in a plain sign-in without the question for the code'); return false; }
    if (to !== 'otp') { out('REALMOTP=notasked: the page was "' + to + '"'); await noCode(s.page, w); return false; }
    return !!(await codePage(s, w, o, 'REALM', false));
  }
  if (to === 'otp' || to === 'setup') { out('REALMPLAIN=asked: a page for a code came for a person with no code app'); return false; }
  if (to !== 'code') { out('REALMPLAIN=none: no redirect code and no page for a code'); await noCode(s.page, w); return false; }
  out('REALMPLAIN=notasked');
  return true;
}
async function main() {
  if (process.env.STAGE === 'selftest') { selftestUrl(); selftestAccount(); }
  if (process.env.STAGE === 'selftest') { selftest(); selftestWrong(); return; } // no browser: the module loads and the code vectors hold
  const b = await chromium.launch();
  const page = await (await b.newContext()).newPage();
  const pw = process.env.PW;
  const stage = process.env.STAGE;
  if (stage === 'redirtest') { await redirtest(b); await b.close(); return; }
  selftest(); selftestWrong();
  let o = { digits: 6, period: 30, alg: 'sha1', secret: '', lastStep: -1 };
  if (stage === 'password' || stage === 'totp') {
    await page.goto(process.env.LINK);
    let sawPassword = false;
    for (let i = 0; i < 10; i++) {
      if (stage === 'totp' && await page.locator('input[name="totp"]').count()) {
        o = Object.assign(o, await registerTotp(page, o));
        await page.waitForLoadState('networkidle');
        continue;
      }
      if (await page.locator('input[name="password-new"]').count()) {
        sawPassword = true;
        await page.fill('input[name="password-new"]', pw);
        await page.fill('input[name="password-confirm"]', pw);
        await page.click('#kc-submit, input[name="login"]');
        await page.waitForLoadState('networkidle');
        continue;
      }
      const proceed = page.locator('#kc-info-message a[href*="login-actions"]').first();
      if (await proceed.count()) { await proceed.click(); await page.waitForLoadState('networkidle'); continue; }
      break;
    }
    console.log('PAGE=' + (await page.title()).replace(/\s+/g, ' '));
    // where the page after the last action leads: its own address and every link it offers, but no step of the flow
    const offered = await page.$$eval('a[href]', (as) => as.map((x) => x.href)).catch(() => []);
    console.log('LANDING=' + JSON.stringify([...new Set([page.url(), ...offered])].filter((u) => !/login-actions|session_code|[?&]key=/.test(u))));
    if (!sawPassword || (stage === 'totp' && !o.secret)) {
      await unknownPage(page, !sawPassword ? 'no set-password page was shown' : 'no code app page was shown');
      await b.close(); process.exit(1);
    }
    console.log(stage === 'totp' ? 'DONE=totp' : 'DONE=password');
  }
  if (stage !== 'password') {
    o = Object.assign(o, { authz: process.env.AUTHZ, gold: process.env.AUTHZ_GOLD, prefix: process.env.REDIR_PREFIX, user: process.env.USERNAME_E2E, pw,
      tokenUrl: process.env.TOKEN_URL, authnUrl: process.env.AUTHN_URL, verPlain: process.env.VER_PLAIN, verGold: process.env.VER_GOLD, wrongOk: process.env.WRONG_OK === '1' });
    const realmFlow = process.env.REALM_FLOW === '1';
    let ok;
    if (stage === 'totp') ok = (await runWithApp(b, o)) && (!realmFlow || (await runRealmFlow(b, o, true)));
    else ok = (!realmFlow || (await runRealmFlow(b, o, false))) && (await runWithoutApp(b, o));
    if (!ok) { await b.close(); process.exit(1); }
  }
  await b.close();
}
module.exports = { totp, wrongCode, rfcKey, runWithApp, runWithoutApp, accountAuthz };
if (require.main === module) main().catch((e) => { console.log('ERROR=' + String(e).slice(0, 200)); process.exit(1); });
