'use strict';
// Alltag-Konten (accounts.alltag-app.de): eigene App neben alltag-app.de. Hier wird registriert (Einladungscode + E-Mail),
// die E-Mail bestätigt, angemeldet, das Passwort zurückgesetzt und das Konto verwaltet. Nach dem Anmelden bekommt die App
// einen Einmal-Code und tauscht ihn über die geschützte API (ACCOUNTS_SECRET) gegen die Kontodaten. Node ≥ 20, keine Pakete.
process.env.TZ ||= 'Europe/Berlin';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createMailer } = require('./mail');

// Einstellungen auch aus .env (NAME=Wert je Zeile); echte Umgebungsvariablen (Plesk) haben Vorrang
const ENV_FILE = process.env.ENV_FILE ?? path.join(__dirname, '.env');
if (ENV_FILE && fs.existsSync(ENV_FILE)) {
  for (const line of fs.readFileSync(ENV_FILE, 'utf8').split(/\r?\n/)) {
    const m = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(["'])(.*)\1$/, '$2');
  }
}

const PORT = Number(process.env.PORT || 3002);
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const SELF = (process.env.PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/+$/, '');
const APP_URL = (process.env.APP_URL || 'http://localhost:3000').replace(/\/+$/, '');
const API_SECRET = process.env.ACCOUNTS_SECRET || '';
const START_CODE = process.env.START_CODE || '';
const CONTACT = process.env.LEGAL_EMAIL || '';
if (API_SECRET.length < 32) {
  console.error('ACCOUNTS_SECRET fehlt oder ist kürzer als 32 Zeichen. Derselbe Wert gehört auch in die App (alltag-app.de).');
  process.exit(1);
}
const SECURE = SELF.startsWith('https:');
const SCHOOLS = [['edupage', 'EduPage'], ['untis', 'WebUntis'], ['schulmanager', 'Schulmanager'], ['none', 'Keine']];

/* ------------------------------------------------------------------ Dateien */
fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
const file = (n) => path.join(DATA, n);
const load = (n, d) => { try { return JSON.parse(fs.readFileSync(file(n), 'utf8')); } catch { return d; } };
const save = (n, v) => { // atomar: ein Absturz beim Schreiben zerstört die alte Datei nicht
  const tmp = `${file(n)}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(v), { mode: 0o600 });
  fs.renameSync(tmp, file(n));
};
const SECRET = load('secret.json', null) || (() => { const s = crypto.randomBytes(32).toString('hex'); save('secret.json', s); return s; })();
const accounts = () => load('accounts.json', []);
const saveAccounts = (l) => save('accounts.json', l);
const invites = () => load('invites.json', []);
const saveInvites = (l) => save('invites.json', l);
const deleted = () => load('deleted.json', []); // gelöschte Konten (30 Tage): die App löscht dann deren Daten
const mail = createMailer({ dir: file('mails'), from: process.env.MAIL_FROM || 'Alltag <noreply@alltag-app.de>',
  host: process.env.SMTP_HOST, port: process.env.SMTP_PORT || 587, user: process.env.SMTP_USER || '', pass: process.env.SMTP_PASS || '' });

/* ------------------------------------------------------------------ Hilfen */
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const sign = (v) => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
const rand = () => crypto.randomBytes(24).toString('base64url');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) => ({ salt, hash: crypto.scryptSync(String(pw), salt, 64).toString('hex') });
const checkPw = (a, pw) => crypto.timingSafeEqual(Buffer.from(hashPw(pw, a.salt).hash, 'hex'), Buffer.from(a.hash, 'hex'));
const WEAK = /^(.)\1+$|^(0?123456789?0?|12345678|87654321|passwort\d*|password\d*|qwertz\w*|qwerty\w*|asdfghjk\w*|alltag\w*|schule\w*|edupage\w*)$/i;
const weakPw = (pw, name) => WEAK.test(pw) || (String(name).length >= 4 && pw.toLowerCase().includes(String(name).toLowerCase()));
const EMAIL_RE = /^[^\s@<>"(),;:]{1,64}@[a-z0-9.-]+\.[a-z]{2,}$/i;
const normEmail = (s) => String(s || '').trim().toLowerCase().slice(0, 120);
const mask = (e) => String(e).replace(/^(.)[^@]*(@.*)$/, '$1•••$2');
const supportId = (a) => a.id.replace(/-/g, '').slice(0, 8).toUpperCase().replace(/^(.{4})/, '$1-');
const when = (t) => new Date(t).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
const deviceName = (ua = '') => `${/iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Macintosh/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Unbekanntes Gerät'}, ${
  /Edg\//.test(ua) ? 'Edge' : /Firefox\/|FxiOS/.test(ua) ? 'Firefox' : /Chrome\/|CriOS/.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser'}`;
const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).filter(([k]) => k));
const clientIp = (req) => String(req.headers['x-real-ip'] || String(req.headers['x-forwarded-for'] || '').split(',').pop() || req.socket.remoteAddress || '').trim();
const findLogin = (login) => { const l = String(login || '').trim().toLowerCase(); return accounts().find((a) => a.name === l || (a.email && a.email === l)); };
const emailTaken = (e, exceptId) => accounts().some((a) => a.id !== exceptId && (a.email === e || a.pendingEmail === e));
const pub = (a, list = accounts()) => ({ id: a.id, name: a.name, email: a.email || '', emailOk: !!a.emailOk, school: a.school, admin: !!a.admin, demo: !!a.demo, jury: !!a.jury, pro: !!a.pro,
  plan: a.family && famActive(a.family.owner, list) ? 'familie' : a.plan || (a.pro ? 'pro' : 'free'),
  family: a.family ? { owner: a.family.owner, role: a.family.role, active: famActive(a.family.owner, list) } : null, updateMail: a.updateMail ?? null,
  disabled: !!a.disabled, ver: a.ver || 0, created: a.created });
function update(id, fn) { // ein Konto ändern und sichern; gibt das geänderte Konto zurück
  const list = accounts(), a = list.find((x) => x.id === id);
  if (!a) return null;
  fn(a);
  saveAccounts(list);
  return a;
}

// Bremse gegen Raten und Mail-Fluten: je Schlüssel (IP, Konto) höchstens 10 Fehlversuche in 15 Minuten
const tries = new Map();
function throttled(...keys) {
  const since = Date.now() - 15 * 60e3;
  return keys.some((k) => { const l = (tries.get(k) || []).filter((t) => t > since); tries.set(k, l); return l.length >= 10; });
}
const strike = (...keys) => { if (tries.size > 20000) tries.clear(); for (const k of keys) tries.set(k, [...(tries.get(k) || []), Date.now()]); };
const pause = () => new Promise((r) => setTimeout(r, 600));

// Einladungscodes: 6 Ziffern, einzeln 7 Tage und einmal gültig; Sammelcode (Flyer) für `uses` Anmeldungen, 30–90 Tage
const inviteEnd = (x) => Date.parse(x.created) + (x.days || 7) * 864e5;
const usedCount = (x) => (x.uses ? (x.used || []).length : x.usedBy ? 1 : 0);
// forever = ohne Ablaufdatum, unlimited = Sammelcode ohne Höchstzahl (bleibt gültig, bis der Admin ihn stoppt)
const inviteOpen = (x) => (x.unlimited || usedCount(x) < (x.uses || 1)) && (x.forever || Date.now() < inviteEnd(x));
const pubInvites = () => invites().slice(-300).map(({ used, ...x }) => ({ ...x, usedCount: usedCount({ ...x, used }), open: inviteOpen({ ...x, used }), expires: x.forever ? null : new Date(inviteEnd(x)).toISOString() }));
function newInvite(list) { let c; do c = String(crypto.randomInt(0, 1e6)).padStart(6, '0'); while (list.some((x) => x.code === c && inviteOpen(x))); return c; }
const codeNeeded = () => load('settings.json', {}).codeNeeded !== false; // Schalter in der Verwaltung: aus = Registrieren geht ohne Code
const openRegs = []; // Registrierungen ohne Code: höchstens 40 je Anschluss (eine Klasse im Schul-WLAN) und 200 insgesamt pro Stunde
const openRegFull = (ip) => { while (openRegs.length && openRegs[0].t < Date.now() - 3600e3) openRegs.shift(); return openRegs.length >= 200 || openRegs.filter((x) => x.ip === ip).length >= 40; };
const regFails = []; // falsche Einladungscodes, alle zusammen: nach 30 in einer Stunde pausiert das Registrieren

// Einmal-Links (Bestätigen, Passwort neu): gespeichert wird nur der Hash, jeder Link gilt einmal
function newLink(kind, id, hours, extra = {}) {
  const t = rand(), now = Date.now();
  save('links.json', [...load('links.json', []).filter((x) => x.exp > now && !(x.kind === kind && x.id === id)), { h: sha(t).toString('hex'), kind, id, exp: now + hours * 3600e3, ...extra }]);
  return t;
}
function link(kind, t, take) {
  const list = load('links.json', []), h = sha(t || '').toString('hex'), i = list.findIndex((x) => x.kind === kind && x.h === h && x.exp > Date.now());
  if (i < 0) return null;
  const [x] = take ? list.splice(i, 1) : [list[i]];
  if (take) save('links.json', list);
  return x;
}

// Einmal-Codes für die App: 60 Sekunden, nur im Speicher (Passenger hat einen Prozess)
const codes = new Map();
function appUrl(a, next) {
  const code = rand();
  codes.set(code, { id: a.id, exp: Date.now() + 60e3 });
  const n = /^\/(?!\/)[^\s\\]{0,300}$/.test(String(next || '')) ? next : '/'; // nur Pfade innerhalb der App, nie fremde Adressen
  return `${APP_URL}/auth/callback?code=${code}&next=${encodeURIComponent(n)}`;
}
// Die App neu laden lassen (Sperren, Passwort, Löschen wirken dort sofort); klappt es nicht, holt sie es sich selbst alle paar Minuten
const notifyApp = () => fetch(`${APP_URL}/api/accounts-hook`, { method: 'POST', headers: { Authorization: `Bearer ${API_SECRET}` }, signal: AbortSignal.timeout(5000) }).catch(() => {});

/* ------------------------------------------------------------------ Sitzungen */
// Anmeldung hier: „Konto.Ablauf.Signatur“ mit Version des Kontos (Passwort ändern, Sperren → alle Sitzungen enden)
const SESSION_DAYS = 180;
function sessionOf(req) {
  const [id, exp, sig] = String(cookies(req).as || '').split('.');
  const a = sig && Number(exp) > Date.now() && accounts().find((x) => x.id === id);
  return a && !a.disabled && a.emailOk && same(sig, sign(`${id}.${exp}.${a.ver || 0}`)) ? a : null;
}
const cookie = (name, value, maxAge) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${SECURE ? '; Secure' : ''}`;
const sessionCookie = (a) => { const exp = String(Date.now() + SESSION_DAYS * 864e5); return cookie('as', `${a.id}.${exp}.${sign(`${a.id}.${exp}.${a.ver || 0}`)}`, SESSION_DAYS * 86400); };
// Zwischenstand nach richtigem Passwort, aber noch ohne bestätigte E-Mail (30 Minuten): Mail neu senden, Adresse ändern
const pendingCookie = (a) => { const exp = String(Date.now() + 30 * 60e3); return cookie('ap', `${a.id}.${exp}.${sign(`p.${a.id}.${exp}`)}`, 1800); };
function pendingOf(req) {
  const [id, exp, sig] = String(cookies(req).ap || '').split('.');
  const a = sig && Number(exp) > Date.now() && same(sig, sign(`p.${id}.${exp}`)) && accounts().find((x) => x.id === id);
  return a && !a.disabled ? a : null;
}

/* ------------------------------------------------------------------ E-Mails */
// Mails im Alltag-Look: Logo, Farbbalken, Überschrift = Betreff, großer Knopf, Fußzeile mit Impressum und Datenschutz.
// Nur Tabellen und Inline-Stile, damit es auch in Outlook und Gmail passt; Farbverlauf fällt dort auf Blau zurück.
function mailHtml(title, lines, button) {
  const font = "font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
  const p = (t) => `<p style="margin:0 0 14px;font-size:16px;line-height:1.55;color:#334155">${esc(t).replace(/\n/g, '<br>')}</p>`;
  const host = new URL(APP_URL).host, link = (href, text) => `<a href="${esc(href)}" style="color:#8a93a8;text-decoration:underline">${esc(text)}</a>`;
  return `<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light only"><title>${esc(title)}</title></head>
<body style="margin:0;padding:0;background:#e7ebe6;${font};color:#1b2350">
<div style="display:none;max-height:0;overflow:hidden;opacity:0">${esc(lines[1] || lines[0] || '')}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#e7ebe6"><tr><td align="center" style="padding:32px 16px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px">
<tr><td style="padding:0 4px 18px"><table role="presentation" cellpadding="0" cellspacing="0"><tr>
  <td><img src="${esc(APP_URL)}/icon-192.png" width="40" height="40" alt="" style="display:block;border:0;border-radius:10px"></td>
  <td style="padding-left:12px;font-size:21px;font-weight:700;letter-spacing:-.01em;color:#1b2350">Alltag</td></tr></table></td></tr>
<tr><td style="background:#ffffff;border:1px solid #d3d9d3;border-radius:12px">
  <div style="height:10px;border-radius:12px 12px 0 0;background:#ffcb2e"></div>
  <div style="padding:28px 28px 26px">
    <h1 style="margin:0 0 18px;font-size:24px;line-height:1.25;letter-spacing:-.015em;color:#1b2350">${esc(title)}</h1>
    ${lines.map(p).join('')}
    ${button ? `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:22px 0 6px"><tr><td style="border-radius:12px;background:#2d3fc4">
      <a href="${esc(button[1])}" style="display:inline-block;padding:14px 26px;font-size:16px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:12px">${esc(button[0])}</a></td></tr></table>
    <p style="margin:16px 0 0;font-size:13px;line-height:1.5;color:#5b6478">Falls der Knopf nicht geht, kopier diesen Link in deinen Browser:<br><a href="${esc(button[1])}" style="color:#2d3fc4;word-break:break-all">${esc(button[1])}</a></p>` : ''}
  </div></td></tr>
<tr><td style="padding:20px 8px 0;text-align:center;font-size:12px;line-height:1.7;color:#8a93a8">
  <b style="color:#5b6478">Alltag</b> · Kalender, Stundenplan, Hausaufgaben. Alles in einer App.<br>
  ${link(APP_URL, host)} · ${link(`${APP_URL}/impressum.html`, 'Impressum')} · ${link(`${APP_URL}/datenschutz.html`, 'Datenschutz')}</td></tr>
</table></td></tr></table></body></html>`;
}
const sendMail = (to, subject, lines, button) => mail.send({ to, subject, text: [...lines, button ? `${button[0]}: ${button[1]}` : ''].join('\n\n').trim(), html: mailHtml(subject, lines, button) })
  .catch((e) => console.error(`Mail an ${mask(to)} fehlgeschlagen:`, e.message));
const mailVerify = (a, email) => sendMail(email, 'Bitte bestätige deine E-Mail-Adresse', [`Hallo ${a.name},`,
  'bitte bestätige deine E-Mail-Adresse für Alltag. Der Link gilt 48 Stunden.', 'Wenn du kein Konto angelegt hast, kannst du diese Mail ignorieren.'],
['E-Mail bestätigen', `${SELF}/bestaetigen?t=${newLink('verify', a.id, 48, { email })}`]);
const mailWarn = `Warst du das nicht? Setz bitte sofort dein Passwort zurück, dann werden alle Geräte abgemeldet: ${SELF}/passwort-vergessen`;

/* ------------------------------------------------------------------ Seiten */
const CSP = `default-src 'none'; img-src 'self'; style-src 'self'; font-src 'self'; script-src 'self'; form-action 'self' ${new URL(APP_URL).origin}; frame-ancestors 'none'; base-uri 'none'`;
function page(res, title, body, { status = 200, headers = {} } = {}) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff',
    // Referrer nicht no-referrer: dann schicken Browser bei Formularen „Origin: null“
    'Referrer-Policy': 'same-origin', 'Cross-Origin-Opener-Policy': 'same-origin', ...(SECURE ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}), ...headers,
  });
  res.end(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · Alltag</title><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="stylesheet" href="/style.css"><script src="/konto.js" defer></script></head>
<body><main><a class="brand" href="${esc(APP_URL)}/"><img src="/icon.svg" alt="" width="40" height="40"><span>Alltag</span></a>
<section class="card"><h1>${esc(title)}</h1>${body}</section>
<footer><a href="${esc(APP_URL)}/impressum.html">Impressum</a><a href="${esc(APP_URL)}/datenschutz.html">Datenschutz</a><a href="${esc(APP_URL)}/agb.html">Nutzungsbedingungen</a></footer></main></body></html>`);
}
const redirect = (res, to, setCookies = []) => { res.writeHead(303, { Location: to, 'Set-Cookie': setCookies, 'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin' }); res.end(); };
const field = (name, label, attrs = '') => (/type="password"/.test(attrs) // Passwortfelder mit Knopf zum Anzeigen (konto.js)
  ? `<label><span>${label}</span><div class="pw"><input name="${name}" ${attrs}><button type="button" class="pw-toggle" data-pw aria-pressed="false" aria-label="Passwort anzeigen">Anzeigen</button></div></label>`
  : `<label><span>${label}</span><input name="${name}" ${attrs}></label>`);
const hidden = (name, value) => `<input type="hidden" name="${name}" value="${esc(value)}">`;
const err = (m) => (m ? `<p class="error" role="alert">${esc(m)}</p>` : '');
const note = (m) => (m ? `<p class="note">${esc(m)}</p>` : '');
const NOTES = { pw: 'Dein Passwort ist geändert. Melde dich mit dem neuen an.', out: 'Du bist abgemeldet.', del: 'Dein Konto ist gelöscht.' };

function loginPage(res, { next = '', ziel = '', login = '', error = '', info = '', status } = {}) {
  const r = oauthZiel(ziel) ? oauthRequest(new URL(ziel, SELF).searchParams) : null, app = r && !r.fatal && !r.error ? r : null;
  page(res, 'Anmelden', `${app ? note(`Melde dich an, um mit deinem Alltag-Konto bei ${app.c.name} weiterzumachen.`) : ''}${note(info)}<form method="post" action="/anmelden">${hidden('next', next)}${hidden('ziel', ziel)}
    ${field('login', 'Benutzername oder E-Mail', `value="${esc(login)}" autocomplete="username" autocapitalize="off" spellcheck="false" required maxlength="120"`)}
    ${field('password', 'Passwort', 'type="password" autocomplete="current-password" required maxlength="200"')}
    ${err(error)}<button>Anmelden</button></form>
    <p class="links"><a href="/passwort-vergessen">Passwort vergessen?</a><a href="/registrieren">Neu hier? Registrieren</a></p>`, { status, headers: app ? { 'Content-Security-Policy': cspTo(app.redirect) } : {} });
}
function registerPage(res, { v = {}, error = '', status } = {}) {
  const first = !accounts().length, code = first || codeNeeded();
  page(res, first ? 'Erstes Konto anlegen' : 'Registrieren', `<form method="post" action="/registrieren">
    ${!code ? hidden('code', v.code || '') : field('code', first ? 'Start-Code (START_CODE)' : 'Einladungscode (6 Ziffern)', `value="${esc(v.code)}" ${first ? '' : 'inputmode="numeric"'} autocomplete="one-time-code" required maxlength="40"`)}
    ${field('name', 'Benutzername', `value="${esc(v.name)}" autocomplete="username" autocapitalize="off" spellcheck="false" required minlength="3" maxlength="30" pattern="[A-Za-z0-9._\\-]+"`)}
    ${field('email', 'E-Mail-Adresse', `type="email" value="${esc(v.email)}" autocomplete="email" required maxlength="120"`)}
    ${field('password', 'Passwort (ab 8 Zeichen)', 'type="password" autocomplete="new-password" required minlength="8" maxlength="200"')}
    ${field('password2', 'Passwort wiederholen', 'type="password" autocomplete="new-password" required minlength="8" maxlength="200"')}
    <fieldset><legend>Welche Schulsoftware nutzt deine Schule?</legend><div class="choice">${SCHOOLS.map(([k, l]) => `<label><input type="radio" name="school" value="${k}"${(v.school || 'edupage') === k ? ' checked' : ''}><span>${l}</span></label>`).join('')}</div></fieldset>
    <label class="check"><input type="checkbox" name="age" value="ja" required${v.age === 'ja' ? ' checked' : ''}> Ich bin mindestens 16 Jahre alt, oder meine Eltern sind einverstanden.</label>
    <p class="small">Den Zugang zur Schulsoftware gibst du danach in der App ein. Bei „Keine“ trägst du deinen Stundenplan selbst ein. Mit dem Anlegen akzeptierst du die <a href="${esc(APP_URL)}/agb.html">Nutzungsbedingungen</a>. Was mit deinen Daten passiert, steht in der <a href="${esc(APP_URL)}/datenschutz.html">Datenschutzerklärung</a>.</p>
    ${err(error)}<button>Konto anlegen</button></form>
    <p class="links"><a href="/anmelden">Schon ein Konto? Anmelden</a></p>`, { status });
}
function pendingPage(res, a, { info = '', error = '', status } = {}) {
  const mailPart = a.email
    ? `<p>Wir haben eine Mail an <b>${esc(mask(a.email))}</b> geschickt. Klick auf den Link darin, dann geht es weiter.</p>${note(info)}
      <form method="post" action="/bestaetigung-senden"><button class="secondary">Mail noch einmal senden</button></form>
      <details><summary>Andere E-Mail-Adresse verwenden</summary>`
    : `<p>Für Passwort vergessen und Hinweise zur Sicherheit braucht dein Konto jetzt eine E-Mail-Adresse. Wir schicken dir einen Link zum Bestätigen.</p>${note(info)}<div>`;
  page(res, a.email ? 'Bestätige deine E-Mail' : 'E-Mail hinterlegen', `${mailPart}
    <form method="post" action="/email-setzen">${field('email', 'E-Mail-Adresse', 'type="email" autocomplete="email" required maxlength="120"')}${err(error)}<button${a.email ? ' class="secondary"' : ''}>Bestätigungs-Mail senden</button></form>
    ${a.email ? '</details>' : '</div>'}<p class="links"><a href="/anmelden">Zurück zur Anmeldung</a></p>`, { status });
}

// Nach erfolgreicher Anmeldung: Gerät merken (neues Gerät → Hinweis-Mail), Sitzung setzen, weiter zur App oder zum Konto
function finish(req, res, a, { next = '/', ziel = '', firstDevice = false } = {}) {
  const old = String(cookies(req).dev || ''), dev = /^[\w-]{30,40}$/.test(old) ? old : rand(), h = sha(dev).toString('hex').slice(0, 32), ua = deviceName(req.headers['user-agent']);
  const x = update(a.id, (y) => {
    y.devices ||= [];
    const known = y.devices.find((d) => d.h === h);
    if (known) { known.last = new Date().toISOString(); known.ua = ua; return; }
    if (y.devices.length && !firstDevice) sendMail(y.email, 'Neue Anmeldung bei Alltag', [`Hallo ${y.name},`, `dein Konto wurde gerade auf einem neuen Gerät angemeldet: ${ua}, ${when(Date.now())} Uhr.`, 'Warst du das? Dann musst du nichts tun.', mailWarn]);
    y.devices = [...y.devices, { h, ua, first: new Date().toISOString(), last: new Date().toISOString() }].slice(-20);
  });
  redirect(res, ziel === 'konto' ? '/konto' : oauthZiel(ziel) || famZiel(ziel) ? ziel : appUrl(x, next), [sessionCookie(x), cookie('dev', dev, 2 * 365 * 86400), cookie('ap', '', 0)]);
}

async function readForm(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) { size += c.length; if (size > 20e3) throw Object.assign(new Error('zu groß'), { status: 413 }); chunks.push(c); }
  return Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString('utf8')));
}

/* ------------------------------------------------------------------ Seiten-Routen */
const pages = {
  'GET /': (req, res) => redirect(res, sessionOf(req) ? '/konto' : '/anmelden'),
  // Einstieg aus der App: schon angemeldet → sofort zurück mit Code, sonst Anmeldeseite
  'GET /weiter': (req, res, q) => { const a = sessionOf(req); return a && !a.demo ? redirect(res, appUrl(a, q.get('next'))) : redirect(res, `/anmelden?next=${encodeURIComponent(q.get('next') || '/')}`); },
  'GET /anmelden': (req, res, q) => loginPage(res, { next: q.get('next') || '', ziel: q.get('ziel') || '', info: NOTES[q.get('msg')] || '' }),
  'POST /anmelden': async (req, res) => {
    const f = await readForm(req), login = String(f.login || '').trim().toLowerCase().slice(0, 120), ip = `ip:${clientIp(req)}`, keys = [ip, `login:${login}`];
    const again = (error, status = 401) => loginPage(res, { next: f.next, ziel: f.ziel, login: f.login, error, status });
    if (throttled(...keys)) return again('Zu viele Versuche. Bitte in 15 Minuten erneut.', 429);
    const a = findLogin(login);
    if (!a) { hashPw(String(f.password)); strike(ip); await pause(); return again('Benutzername, E-Mail oder Passwort stimmt nicht.'); } // gleiche Rechenzeit wie bei echtem Konto
    if (!checkPw(a, String(f.password || ''))) { strike(...keys); await pause(); return again('Benutzername, E-Mail oder Passwort stimmt nicht.'); }
    if (a.disabled) return again('Dieses Konto ist gesperrt.', 403);
    if (a.demo) return again('Das Demo-Konto öffnest du in der App über „Demo ansehen“.', 403);
    if (!a.emailOk) { res.setHeader('Set-Cookie', pendingCookie(a)); return pendingPage(res, a); }
    finish(req, res, a, { next: f.next, ziel: f.ziel });
  },
  'GET /registrieren': (req, res, q) => registerPage(res, { v: { code: q.get('code') || '' } }),
  'POST /registrieren': async (req, res) => {
    const f = await readForm(req), ip = `ip:${clientIp(req)}`, name = String(f.name || '').trim().toLowerCase(), email = normEmail(f.email), pw = String(f.password || '');
    const v = { code: f.code, name: f.name, email: f.email, school: f.school, age: f.age };
    const again = (error, status = 400) => registerPage(res, { v, error, status });
    if (throttled(ip)) return again('Zu viele Versuche. Bitte in 15 Minuten erneut.', 429);
    if (!/^[a-z0-9._-]{3,30}$/.test(name)) return again('Benutzername: 3 bis 30 Zeichen, nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.');
    if (!EMAIL_RE.test(email)) return again('Bitte eine gültige E-Mail-Adresse eingeben.');
    if (pw.length < 8) return again('Das Passwort braucht mindestens 8 Zeichen.');
    if (pw !== String(f.password2 || '')) return again('Die beiden Passwörter sind nicht gleich. Bitte gib es zweimal gleich ein.');
    if (weakPw(pw, name)) return again('Dieses Passwort ist zu leicht zu erraten. Nimm zum Beispiel drei Wörter, die nichts miteinander zu tun haben.');
    if (f.age !== 'ja') return again('Bitte bestätige, dass du mindestens 16 Jahre alt bist oder deine Eltern einverstanden sind.'); // Art. 8 DSGVO
    if (!SCHOOLS.some(([k]) => k === f.school)) return again('Bitte wähle aus, welche Schulsoftware deine Schule nutzt.');
    const list = accounts(), inv = invites(), first = !list.length, code = String(f.code || '').trim();
    const codeOff = !first && !codeNeeded(); // ein mitgeschickter gültiger Code zählt trotzdem (Flyer, Beta-Einladung)
    if (codeOff && openRegFull(ip)) return again('Gerade registrieren sich sehr viele. Bitte versuch es in einer Stunde noch einmal.', 429);
    if (!first && !codeOff) {
      while (regFails.length && regFails[0] < Date.now() - 3600e3) regFails.shift();
      if (regFails.length >= 30) return again('Registrieren ist gerade kurz pausiert. Bitte versuch es in einer Stunde noch einmal.', 429);
    }
    const hit = first ? null : inv.find((x) => inviteOpen(x) && same(x.code, code.replace(/\D/g, '')));
    if (first ? !START_CODE || !same(code.replace(/\s/g, ''), START_CODE.replace(/\s/g, '')) : !hit && !codeOff) {
      if (!first) regFails.push(Date.now());
      strike(ip); await pause();
      return again('Dieser Einladungscode passt nicht, ist abgelaufen oder wurde schon benutzt.', 403);
    }
    if (list.some((x) => x.name === name)) return again('Diesen Benutzernamen gibt es schon.');
    if (emailTaken(email)) return again('Mit dieser E-Mail-Adresse gibt es schon ein Konto. Passwort vergessen? Dann setz es auf der Anmeldeseite zurück.');
    const now = new Date().toISOString(); // Nachweis der Bestätigungen (Art. 7 Abs. 1 DSGVO): Alter/Eltern und Nutzungsbedingungen mit Fassung
    const a = { id: crypto.randomUUID(), name, email, emailOk: false, ...hashPw(pw), school: f.school, admin: first, created: now, ver: 0, devices: [],
      consents: { age: now, terms: now, termsVersion: TERMS_VERSION } };
    saveAccounts([...list, a]);
    if (codeOff) openRegs.push({ t: Date.now(), ip });
    if (hit?.uses) hit.used = [...(hit.used || []), a.id]; else if (hit) Object.assign(hit, { usedBy: a.id, usedAt: a.created });
    if (hit) saveInvites(inv);
    mailVerify(a, email);
    res.setHeader('Set-Cookie', pendingCookie(a));
    pendingPage(res, a, { info: 'Konto angelegt. Jetzt nur noch die E-Mail bestätigen.' });
  },
  'POST /bestaetigung-senden': async (req, res) => {
    const a = pendingOf(req);
    if (!a?.email) return redirect(res, '/anmelden');
    if (throttled(`mail:${a.id}`)) return pendingPage(res, a, { error: 'Es wurden schon viele Mails geschickt. Bitte warte 15 Minuten.', status: 429 });
    strike(`mail:${a.id}`); // jede Mail zählt
    mailVerify(a, a.email);
    pendingPage(res, a, { info: 'Wir haben die Mail noch einmal geschickt. Schau auch im Spam-Ordner nach.' });
  },
  'POST /email-setzen': async (req, res) => {
    const a = pendingOf(req), f = await readForm(req), email = normEmail(f.email);
    if (!a) return redirect(res, '/anmelden');
    if (!EMAIL_RE.test(email)) return pendingPage(res, a, { error: 'Bitte eine gültige E-Mail-Adresse eingeben.', status: 400 });
    if (emailTaken(email, a.id)) return pendingPage(res, a, { error: 'Diese E-Mail-Adresse gehört schon zu einem anderen Konto.', status: 400 });
    if (throttled(`mail:${a.id}`)) return pendingPage(res, a, { error: 'Es wurden schon viele Mails geschickt. Bitte warte 15 Minuten.', status: 429 });
    strike(`mail:${a.id}`);
    const x = update(a.id, (y) => { y.email = email; y.emailOk = false; });
    mailVerify(x, email);
    pendingPage(res, x, { info: 'Wir haben dir eine Mail geschickt.' });
  },
  // Link aus der Mail: Adresse bestätigt → angemeldet und weiter in die App
  'GET /bestaetigen': (req, res, q) => {
    const t = link('verify', q.get('t'), true), a = t && accounts().find((x) => x.id === t.id);
    if (!a || (t.email !== a.email && t.email !== a.pendingEmail)) {
      return page(res, 'Link ungültig', '<p>Dieser Link ist abgelaufen oder wurde schon benutzt. Melde dich an, dann kannst du eine neue Mail anfordern.</p><p class="links"><a href="/anmelden">Zur Anmeldung</a></p>', { status: 400 });
    }
    const before = a.email, changed = a.emailOk && t.email === a.pendingEmail && before !== t.email;
    const x = update(a.id, (y) => { y.email = t.email; y.emailOk = true; delete y.pendingEmail; delete y.legacy; });
    if (changed) sendMail(before, 'Deine E-Mail-Adresse wurde geändert', [`Hallo ${x.name},`, `die E-Mail-Adresse deines Alltag-Kontos ist jetzt ${t.email}.`, `Warst du das nicht? ${CONTACT ? `Schreib bitte an ${CONTACT}.` : 'Melde dich bitte beim Betreiber.'}`]);
    notifyApp();
    if (x.disabled) return page(res, 'Konto gesperrt', '<p>Die E-Mail ist bestätigt, aber dieses Konto ist gesperrt.</p>', { status: 403 });
    finish(req, res, x, { firstDevice: !before || !a.emailOk });
  },
  'GET /passwort-vergessen': (req, res) => page(res, 'Passwort vergessen', `<p>Gib deinen Benutzernamen oder deine E-Mail-Adresse ein. Wir schicken dir einen Link, mit dem du ein neues Passwort festlegst.</p>
    <form method="post" action="/passwort-vergessen">${field('login', 'Benutzername oder E-Mail', 'autocomplete="username" autocapitalize="off" spellcheck="false" required maxlength="120"')}<button>Link senden</button></form>
    <p class="links"><a href="/anmelden">Zurück zur Anmeldung</a></p>`),
  'POST /passwort-vergessen': async (req, res) => {
    const f = await readForm(req), ip = `reset:${clientIp(req)}`, a = findLogin(f.login);
    const done = () => page(res, 'Schau in dein Postfach', '<p>Wenn es zu dieser Angabe ein Konto mit bestätigter E-Mail gibt, kommt gleich eine Mail mit einem Link. Er gilt eine Stunde. Schau auch im Spam-Ordner nach.</p><p class="links"><a href="/anmelden">Zurück zur Anmeldung</a></p>');
    if (throttled(ip) || (a && throttled(`mail:${a.id}`))) { await pause(); return done(); } // immer dieselbe Antwort: verrät nicht, ob es das Konto gibt
    strike(ip);
    if (a && a.email && a.emailOk && !a.disabled && !a.demo) {
      strike(`mail:${a.id}`);
      sendMail(a.email, 'Neues Passwort für Alltag', [`Hallo ${a.name},`, 'jemand (hoffentlich du) möchte das Passwort für dein Alltag-Konto zurücksetzen. Der Link gilt eine Stunde.',
        'Wenn du das nicht warst, ignorier die Mail einfach. Dein Passwort bleibt dann gleich.'], ['Neues Passwort festlegen', `${SELF}/passwort-neu?t=${newLink('reset', a.id, 1)}`]);
    }
    await pause();
    done();
  },
  'GET /passwort-neu': (req, res, q) => {
    if (!link('reset', q.get('t'), false)) return page(res, 'Link ungültig', '<p>Dieser Link ist abgelaufen oder wurde schon benutzt.</p><p class="links"><a href="/passwort-vergessen">Neuen Link anfordern</a></p>', { status: 400 });
    newPasswordPage(res, q.get('t'));
  },
  'POST /passwort-neu': async (req, res) => {
    const f = await readForm(req), t = link('reset', f.t, false), a = t && accounts().find((x) => x.id === t.id), pw = String(f.password || '');
    if (!a) return page(res, 'Link ungültig', '<p>Dieser Link ist abgelaufen oder wurde schon benutzt.</p><p class="links"><a href="/passwort-vergessen">Neuen Link anfordern</a></p>', { status: 400 });
    if (pw.length < 8) return newPasswordPage(res, f.t, 'Das Passwort braucht mindestens 8 Zeichen.');
    if (pw !== f.password2) return newPasswordPage(res, f.t, 'Die beiden Passwörter sind nicht gleich.');
    if (weakPw(pw, a.name)) return newPasswordPage(res, f.t, 'Dieses Passwort ist zu leicht zu erraten.');
    link('reset', f.t, true);
    passwordChanged(a.id, pw);
    redirect(res, '/anmelden?msg=pw', [cookie('as', '', 0)]);
  },
  'GET /konto': (req, res, q) => {
    const a = sessionOf(req);
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    accountPage(res, a, { info: { email: 'Wir haben eine Mail an die neue Adresse geschickt. Erst nach dem Klick auf den Link gilt sie.', pw: 'Dein Passwort ist geändert. Alle anderen Geräte sind abgemeldet.', out: 'Alle anderen Geräte sind abgemeldet.', app: 'Die App hat keinen Zugriff mehr. Meldest du dich dort wieder mit Alltag an, fragt Alltag dich erneut.' }[q.get('ok')] || '' });
  },
  'POST /konto/email': async (req, res) => {
    const a = sessionOf(req), f = await readForm(req), email = normEmail(f.email);
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    if (throttled(`acc:${a.id}`)) return accountPage(res, a, { error: 'Zu viele Versuche. Bitte in 15 Minuten erneut.', status: 429 });
    if (!checkPw(a, String(f.password || ''))) { strike(`acc:${a.id}`); await pause(); return accountPage(res, a, { error: 'Das Passwort stimmt nicht.', status: 400 }); }
    if (!EMAIL_RE.test(email)) return accountPage(res, a, { error: 'Bitte eine gültige E-Mail-Adresse eingeben.', status: 400 });
    if (email === a.email) return accountPage(res, a, { error: 'Das ist schon deine Adresse.', status: 400 });
    if (emailTaken(email, a.id)) return accountPage(res, a, { error: 'Diese E-Mail-Adresse gehört schon zu einem anderen Konto.', status: 400 });
    const x = update(a.id, (y) => { y.pendingEmail = email; });
    mailVerify(x, email);
    redirect(res, '/konto?ok=email');
  },
  'POST /konto/passwort': async (req, res) => {
    const a = sessionOf(req), f = await readForm(req), pw = String(f.password || '');
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    if (throttled(`acc:${a.id}`)) return accountPage(res, a, { error: 'Zu viele Versuche. Bitte in 15 Minuten erneut.', status: 429 });
    if (!checkPw(a, String(f.old || ''))) { strike(`acc:${a.id}`); await pause(); return accountPage(res, a, { error: 'Das bisherige Passwort stimmt nicht.', status: 400 }); }
    if (pw.length < 8 || weakPw(pw, a.name)) return accountPage(res, a, { error: 'Das neue Passwort braucht mindestens 8 Zeichen und darf nicht zu leicht sein.', status: 400 });
    if (pw !== String(f.password2 || '')) return accountPage(res, a, { error: 'Die beiden neuen Passwörter sind nicht gleich.', status: 400 });
    const x = passwordChanged(a.id, pw);
    redirect(res, '/konto?ok=pw', [sessionCookie(x)]); // dieses Gerät bleibt angemeldet
  },
  'POST /konto/abmelden-ueberall': (req, res) => {
    const a = sessionOf(req);
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    const x = update(a.id, (y) => { y.ver = (y.ver || 0) + 1; });
    notifyApp();
    redirect(res, '/konto?ok=out', [sessionCookie(x)]);
  },
  'POST /konto/loeschen': async (req, res) => {
    const a = sessionOf(req), f = await readForm(req);
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    if (throttled(`acc:${a.id}`)) return accountPage(res, a, { error: 'Zu viele Versuche. Bitte in 15 Minuten erneut.', status: 429 });
    if (!checkPw(a, String(f.password || ''))) { strike(`acc:${a.id}`); await pause(); return accountPage(res, a, { error: 'Das Passwort stimmt nicht.', status: 400 }); }
    if (f.sure !== 'ja') return accountPage(res, a, { error: 'Bitte bestätige, dass alles gelöscht werden soll.', status: 400 });
    if (a.admin && !accounts().some((x) => x.admin && x.id !== a.id && !x.disabled)) return accountPage(res, a, { error: 'Du bist der einzige Admin. Mach vorher ein anderes Konto zum Admin.', status: 400 });
    removeAccount(a.id);
    redirect(res, '/anmelden?msg=del', [cookie('as', '', 0)]);
  },
  'POST /konto/apps': async (req, res) => { // Zustimmung zurücknehmen: Zugangs-Schlüssel der App gelten sofort nicht mehr
    const a = sessionOf(req), f = await readForm(req);
    if (!a) return redirect(res, '/anmelden?ziel=konto');
    update(a.id, (y) => { if (y.apps) delete y.apps[String(f.app || '')]; });
    redirect(res, '/konto?ok=app');
  },
  // Anmelden mit Alltag: Anfrage prüfen → anmelden → zustimmen (einmal je App und Umfang) → Code zurück an die App
  'GET /oauth/authorize': (req, res, q) => {
    const r = oauthRequest(q);
    if (r.fatal) return page(res, 'Anmelden nicht möglich', `<p>${esc(r.fatal)}</p>`, { status: 400 });
    if (r.error) return back(res, r, { error: r.error });
    const a = sessionOf(req);
    if (!a) return r.prompt === 'none' ? back(res, r, { error: 'login_required' }) : redirect(res, `/anmelden?ziel=${encodeURIComponent(`/oauth/authorize?${q}`)}`);
    if (consented(a, r) && r.prompt !== 'consent') return grant(res, r, a);
    if (r.prompt === 'none') return back(res, r, { error: 'consent_required' });
    consentPage(res, a, r, q);
  },
  'POST /oauth/authorize': async (req, res) => {
    const f = await readForm(req), q = new URLSearchParams(String(f.q || '')), r = oauthRequest(q), a = sessionOf(req);
    if (r.fatal || r.error) return page(res, 'Anmelden nicht möglich', `<p>${esc(r.fatal || 'Die Anfrage der App ist ungültig.')}</p>`, { status: 400 });
    if (!a) return redirect(res, `/anmelden?ziel=${encodeURIComponent(`/oauth/authorize?${q}`)}`);
    if (f.ok !== '1') return back(res, r, { error: 'access_denied' });
    grant(res, r, update(a.id, (y) => { y.apps = { ...y.apps, [r.c.id]: { scope: r.scope, at: new Date().toISOString() } }; }));
  },
  'GET /updates-aus': (req, res, q) => { // Abmelde-Link aus der Update-Mail, ohne Anmeldung
    const id = String(q.get('id') || ''), ok = /^[\w-]{10,60}$/.test(id) && same(String(q.get('s') || ''), sign(`um.${id}`).slice(0, 24)) && update(id, (a) => { a.updateMail = false; a.consents = { ...a.consents, updateMail: { on: false, at: new Date().toISOString(), version: 'abmelde-link' } }; });
    if (ok) notifyApp();
    page(res, ok ? 'Update-Mails abbestellt' : 'Link ungültig', ok ? '<p>Du bekommst keine Update-Mails mehr. Wieder einschalten kannst du sie in der App unter Profil → Beta-Test.</p>' : '<p>Dieser Link passt nicht. Abschalten kannst du die Update-Mails auch in der App unter Profil → Beta-Test.</p>', { status: ok ? 200 : 400 });
  },
  'GET /familie': (req, res, q) => famPage(req, res, String(q.get('t') || '')),
  'POST /familie': async (req, res) => {
    const f = await readForm(req), a = sessionOf(req), t = String(f.t || '');
    if (!a) return redirect(res, `/anmelden?ziel=${encodeURIComponent(`/familie?t=${t}`)}`);
    const x = link('familie', t, false);
    if (!x) return famPage(req, res, t);
    if (f.answer !== 'ja') { link('familie', t, true); return page(res, 'Einladung abgelehnt', `<p>Die Einladung ist gelöscht.</p><a class="button" href="${esc(APP_URL)}/">Zur App</a>`); }
    const problem = famProblem(a, x);
    if (problem) return famPage(req, res, t, problem);
    link('familie', t, true);
    const list = accounts(), me = list.find((y) => y.id === a.id), o = list.find((y) => y.id === x.owner), since = new Date().toISOString();
    o.family ||= { owner: o.id, role: 'parent', since };
    me.family = { owner: o.id, role: x.role, since };
    saveAccounts(list);
    notifyApp();
    page(res, 'Willkommen in der Familie', `<p>Du bist jetzt in der Familie von <b>${esc(o.name)}</b> (als ${ROLE[x.role]}) und hast alle Pro-Funktionen von Alltag.</p><a class="button" href="${esc(APP_URL)}/">Zur App</a>`);
  },
  'GET /abmelden': (req, res) => redirect(res, `${APP_URL}/`, [cookie('as', '', 0)]), // die App hat ihre Sitzung schon beendet
};

function newPasswordPage(res, t, error = '') {
  page(res, 'Neues Passwort', `<form method="post" action="/passwort-neu">${hidden('t', t)}
    ${field('password', 'Neues Passwort (ab 8 Zeichen)', 'type="password" autocomplete="new-password" required minlength="8" maxlength="200"')}
    ${field('password2', 'Neues Passwort wiederholen', 'type="password" autocomplete="new-password" required minlength="8" maxlength="200"')}
    ${err(error)}<button>Passwort speichern</button></form><p class="small">Danach sind alle Geräte abgemeldet.</p>`, { status: error ? 400 : 200 });
}
function passwordChanged(id, pw) {
  const x = update(id, (y) => { Object.assign(y, hashPw(pw)); y.ver = (y.ver || 0) + 1; });
  if (x.email) sendMail(x.email, 'Dein Passwort wurde geändert', [`Hallo ${x.name},`, `das Passwort deines Alltag-Kontos wurde am ${when(Date.now())} Uhr geändert. Alle Geräte wurden abgemeldet.`, mailWarn]);
  notifyApp();
  return x;
}
function removeAccount(id) {
  const list = accounts().filter((x) => x.id !== id);
  for (const x of list) if (x.family?.owner === id) delete x.family; // mit dem Konto des Besitzers endet die Familie
  saveAccounts(list);
  save('deleted.json', [...deleted().filter((d) => Date.now() - Date.parse(d.at) < 30 * 864e5), { id, at: new Date().toISOString() }]);
  notifyApp();
}
function accountPage(res, a, { info = '', error = '', status } = {}) {
  page(res, 'Dein Konto', `${note(info)}${err(error)}
    <dl class="facts"><dt>Benutzername</dt><dd>${esc(a.name)}</dd><dt>E-Mail</dt><dd>${esc(a.email)}${a.pendingEmail ? `<br><small>wartet auf Bestätigung: ${esc(a.pendingEmail)}</small>` : ''}</dd><dt>Support-ID</dt><dd class="code">${esc(supportId(a))}</dd></dl>
    <a class="button" href="${esc(APP_URL)}/">Zur App</a>
    <details><summary>E-Mail-Adresse ändern</summary><form method="post" action="/konto/email">
      ${field('email', 'Neue E-Mail-Adresse', 'type="email" autocomplete="email" required maxlength="120"')}${field('password', 'Dein Passwort', 'type="password" autocomplete="current-password" required')}<button class="secondary">Bestätigungs-Mail senden</button></form></details>
    <details><summary>Passwort ändern</summary><form method="post" action="/konto/passwort">
      ${field('old', 'Bisheriges Passwort', 'type="password" autocomplete="current-password" required')}${field('password', 'Neues Passwort (ab 8 Zeichen)', 'type="password" autocomplete="new-password" required minlength="8"')}${field('password2', 'Neues Passwort wiederholen', 'type="password" autocomplete="new-password" required minlength="8"')}<button class="secondary">Passwort ändern</button></form></details>
    <details><summary>Geräte (${(a.devices || []).length})</summary><ul class="devices">${(a.devices || []).slice().reverse().map((d) => `<li><b>${esc(d.ua)}</b><span>zuletzt ${esc(when(d.last))}</span></li>`).join('')}</ul>
      <form method="post" action="/konto/abmelden-ueberall"><button class="secondary">Auf allen anderen Geräten abmelden</button></form></details>
    ${Object.keys(a.apps || {}).length ? `<details><summary>Verbundene Apps (${Object.keys(a.apps).length})</summary><ul class="devices">${Object.entries(a.apps).map(([id, g]) => `<li><b>${esc(clients().find((c) => c.id === id)?.name || 'Gelöschte App')}</b>
      <span>seit ${esc(when(g.at))} · sieht ${g.scope.includes('email') ? 'Benutzername und E-Mail' : 'Benutzername'}</span><form method="post" action="/konto/apps">${hidden('app', id)}<button class="secondary">Zugriff entfernen</button></form></li>`).join('')}</ul></details>` : ''}
    <details><summary>Konto löschen</summary><p class="small">Löscht dein Konto und alle Daten in der App sofort. Das lässt sich nicht rückgängig machen.</p><form method="post" action="/konto/loeschen">
      ${field('password', 'Dein Passwort', 'type="password" autocomplete="current-password" required')}<label class="check"><input type="checkbox" name="sure" value="ja" required> Ja, alles löschen</label><button class="danger">Konto löschen</button></form></details>
    <p class="links"><a href="/abmelden">Abmelden</a></p>`, { status });
}

/* ------------------------------------------------------------------ Familie (Plan „familie“) */
// Besitzer = Konto mit eigenem Plan „familie“ (setzt der Admin). Er lädt per Mail ein (Link 7 Tage, einmal gültig), bis 5 Konten mit ihm.
// a.family = { owner, role: 'parent' | 'child', since }. Mitglieder haben den Plan, solange der Besitzer ihn hat.
// Eltern sehen in der App Stundenplan, Hausaufgaben und Termine der Kinder (nur lesen) – das steht in der Einladung und beim Kind im Profil.
const FAMILY_MAX = 5, ROLE = { parent: 'Elternteil', child: 'Kind' };
const TERMS_VERSION = '2026-12'; // Fassung der Nutzungsbedingungen (App: pages/agb.html), die beim Registrieren gilt
const famActive = (owner, list = accounts()) => { const o = list.find((x) => x.id === owner); return !!o && !o.disabled && o.plan === 'familie'; };
const famInvites = (owner) => load('links.json', []).filter((x) => x.kind === 'familie' && x.owner === owner && x.exp > Date.now());
const famZiel = (z) => /^\/familie\?t=[\w-]{20,60}$/.test(String(z || ''));
function famView(id) { // was die App über die Familie eines Kontos zeigt
  const list = accounts(), a = list.find((x) => x.id === id);
  if (!a) return null;
  const owner = a.family?.owner || (a.plan === 'familie' ? a.id : null), o = owner && list.find((x) => x.id === owner);
  if (!o) return { family: null };
  const members = [o, ...list.filter((x) => x.id !== owner && x.family?.owner === owner)];
  return { family: { owner, active: famActive(owner, list), max: FAMILY_MAX,
    members: members.map((x) => ({ id: x.id, name: x.name, role: x.id === owner ? 'parent' : x.family.role, owner: x.id === owner })),
    invites: id === owner ? famInvites(owner).map((x) => ({ email: x.email, role: x.role, expires: new Date(x.exp).toISOString() })) : [] } };
}
function famProblem(a, x) { // warum dieses Konto die Einladung nicht annehmen kann ('' = geht)
  const list = accounts();
  if (a.id === x.owner) return 'Das ist deine eigene Einladung. Öffne den Link mit dem Konto, das du eingeladen hast.';
  if (a.demo) return 'Mit dem Demo-Konto geht das nicht.';
  if (a.family) return a.family.owner === x.owner ? 'Du bist schon in dieser Familie.' : 'Du bist schon in einer anderen Familie. Tritt dort zuerst aus (App → Profil → Familie).';
  if (a.plan === 'familie') return 'Du hast selbst einen Familien-Plan.';
  if (!famActive(x.owner, list)) return 'Diese Familie hat gerade keinen Familien-Plan. Frag bei der Person nach, die dich eingeladen hat.';
  if (1 + list.filter((y) => y.id !== x.owner && y.family?.owner === x.owner).length >= FAMILY_MAX) return `Die Familie ist schon voll (${FAMILY_MAX} Konten).`;
  return '';
}
function famPage(req, res, t, error = '') {
  const x = link('familie', t, false), o = x && accounts().find((y) => y.id === x.owner);
  if (!o) return page(res, 'Einladung', '<p>Diese Einladung gilt nicht mehr. Sie war 7 Tage gültig oder wurde schon benutzt. Lass dich bitte noch einmal einladen.</p>', { status: 410 });
  const a = sessionOf(req), what = `<p><b>${esc(o.name)}</b> lädt dich in den Familien-Plan von Alltag ein, als <b>${ROLE[x.role]}</b>. Damit hast du alle Pro-Funktionen.</p>
    <p class="small">${x.role === 'child' ? 'Eltern in der Familie sehen deinen Stundenplan, deine Hausaufgaben und deine Termine. Ändern können sie nichts. Notizen, Noten und Nachrichten bleiben privat.' : 'Als Elternteil siehst du Stundenplan, Hausaufgaben und Termine der Kinder in der Familie (nur ansehen).'} Austreten geht jederzeit in der App unter Profil → Familie.</p>`;
  if (!a) return page(res, 'Einladung in die Familie', `${what}<a class="button" href="/anmelden?ziel=${encodeURIComponent(`/familie?t=${t}`)}">Anmelden und annehmen</a>
    ${x.code ? `<p class="links"><a href="/registrieren?code=${esc(x.code)}">Noch kein Konto? Registrieren</a></p><p class="small">Nach dem Registrieren und Bestätigen der E-Mail öffnest du den Link aus der Einladung noch einmal.</p>` : ''}`);
  const problem = error || famProblem(a, x);
  page(res, 'Einladung in die Familie', `${what}${err(problem)}<p class="small">Angemeldet als ${esc(a.name)}.</p>
    <form method="post" action="/familie">${hidden('t', t)}${problem ? '' : '<button name="answer" value="ja">Annehmen</button>'}<button class="secondary" name="answer" value="nein">Ablehnen</button></form>`, { status: problem ? 400 : 200 });
}

/* ------------------------------------------------------------------ Anmelden mit Alltag (OpenID Connect) */
// Nur Apps, die der Admin einträgt (clients.json, Schlüssel nur als Hash). Authorization Code + PKCE (S256), id_token mit RS256,
// sub je App verschieden (pairwise), Benutzername immer, E-Mail nur mit Scope „email“. Zustimmungen stehen am Konto (apps).
const clients = () => load('clients.json', []);
const saveClients = (l) => save('clients.json', l);
const pubClient = ({ secretHash, ...c }) => c;
const OIDC_KEY = (() => {
  let k = load('oidc-key.json', null);
  if (!k) { const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); k = { pem: privateKey.export({ type: 'pkcs8', format: 'pem' }) }; save('oidc-key.json', k); }
  const priv = crypto.createPrivateKey(k.pem), jwk = crypto.createPublicKey(priv).export({ format: 'jwk' });
  return { priv, jwk: { ...jwk, kid: sha(jwk.n).toString('hex').slice(0, 16), use: 'sig', alg: 'RS256' } };
})();
const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
const jwt = (claims) => { const head = `${b64({ alg: 'RS256', typ: 'JWT', kid: OIDC_KEY.jwk.kid })}.${b64(claims)}`; return `${head}.${crypto.sign('sha256', Buffer.from(head), OIDC_KEY.priv).toString('base64url')}`; };
const SCOPES = ['openid', 'profile', 'email'];
const subFor = (a, c) => sign(`sub.${c.id}.${a.id}`).slice(0, 32); // feste Kennung je App: Apps können Nutzer nicht untereinander abgleichen
const claims = (a, scope) => ({ name: a.name, preferred_username: a.name, ...(scope.includes('email') ? { email: a.email, email_verified: !!a.emailOk } : {}) });
const DISCOVERY = { issuer: SELF, authorization_endpoint: `${SELF}/oauth/authorize`, token_endpoint: `${SELF}/oauth/token`, userinfo_endpoint: `${SELF}/oauth/userinfo`,
  jwks_uri: `${SELF}/oauth/jwks`, response_types_supported: ['code'], grant_types_supported: ['authorization_code'], subject_types_supported: ['pairwise'],
  id_token_signing_alg_values_supported: ['RS256'], scopes_supported: SCOPES, token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
  code_challenge_methods_supported: ['S256'], claims_supported: ['sub', 'name', 'preferred_username', 'email', 'email_verified'], authorization_response_iss_parameter_supported: true };
const okRedirect = (u) => { try { const x = new URL(u); return !x.hash && !x.username && !x.password && (x.protocol === 'https:' || (x.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(x.hostname))); } catch { return false; } };
const cleanRedirects = (v) => { const l = [...new Set((Array.isArray(v) ? v : String(v || '').split(/\s+/)).map((x) => String(x).trim()).filter(Boolean))]; return l.length && l.length <= 10 && l.every(okRedirect) ? l : null; };
const cspTo = (u) => CSP.replace("form-action 'self'", `form-action 'self' ${new URL(u).origin}`);
const oauthZiel = (z) => /^\/oauth\/authorize\?[^\s\\]{1,3000}$/.test(String(z || ''));
function oauthRequest(q) { // App und Rücksprung-Adresse zuerst: Fehler davor gehen nie an eine ungeprüfte Adresse
  const c = clients().find((x) => x.id === q.get('client_id') && !x.disabled), to = q.get('redirect_uri') || '';
  if (!c || !c.redirects.includes(to)) return { fatal: 'Diese App ist bei Alltag nicht eingetragen, oder ihre Rücksprung-Adresse stimmt nicht.' };
  const scope = [...new Set(String(q.get('scope') || '').split(/\s+/))].filter((x) => SCOPES.includes(x));
  const r = { c, redirect: to, state: (q.get('state') || '').slice(0, 500), nonce: (q.get('nonce') || '').slice(0, 300), scope, challenge: q.get('code_challenge') || '', prompt: q.get('prompt') || '' };
  if (q.get('response_type') !== 'code') r.error = 'unsupported_response_type';
  else if (!scope.includes('openid')) r.error = 'invalid_scope';
  else if (r.challenge && (q.get('code_challenge_method') !== 'S256' || !/^[\w-]{43}$/.test(r.challenge))) r.error = 'invalid_request';
  return r;
}
const back = (res, r, params) => redirect(res, `${r.redirect}${r.redirect.includes('?') ? '&' : '?'}${new URLSearchParams({ ...params, ...(r.state ? { state: r.state } : {}), iss: SELF })}`);
const consented = (a, r) => { const g = a.apps?.[r.c.id]; return !!g && r.scope.every((x) => g.scope.includes(x)); };
const oauthCodes = new Map(); // Einmal-Codes für Apps: 60 Sekunden, nur im Speicher (Passenger hat einen Prozess)
function grant(res, r, a) {
  const code = rand();
  oauthCodes.set(code, { a: a.id, c: r.c.id, redirect: r.redirect, scope: r.scope, nonce: r.nonce, challenge: r.challenge, exp: Date.now() + 60e3 });
  back(res, r, { code });
}
function consentPage(res, a, r, q) {
  page(res, 'Anmelden mit Alltag', `<p><b>${esc(r.c.name)}</b> möchte dich mit deinem Alltag-Konto anmelden.</p>
    <p>Die App erfährt deinen Benutzernamen${r.scope.includes('email') ? ' und deine E-Mail-Adresse' : ''}. Stundenplan, Noten, Nachrichten und dein Passwort sieht sie nicht.</p>
    <p class="small">Angemeldet als <b>${esc(a.name)}</b>. Danach geht es weiter zu ${esc(new URL(r.redirect).host)}. Unter „Dein Konto“ kannst du den Zugriff jederzeit wieder entfernen.</p>
    <form method="post" action="/oauth/authorize">${hidden('q', q.toString())}<button name="ok" value="1">Erlauben</button><button class="secondary" name="ok" value="0">Abbrechen</button></form>`,
  { headers: { 'Content-Security-Policy': cspTo(r.redirect) } });
}
// Token-Abruf durch den Server der App (Formular, Schlüssel per Basic oder im Formular)
async function oauthToken(req, res) {
  const f = await readForm(req), basic = /^Basic (\S+)$/.exec(req.headers.authorization || ''), ip = `ip:${clientIp(req)}`;
  const dec = (v) => { try { return decodeURIComponent(String(v).replace(/\+/g, ' ')); } catch { return ''; } };
  const [id, secret] = basic ? Buffer.from(basic[1], 'base64').toString().split(':').map(dec) : [f.client_id, f.client_secret];
  const fail = (status, error) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...(status === 401 ? { 'WWW-Authenticate': 'Basic realm="Alltag"' } : {}) }); res.end(JSON.stringify({ error })); };
  if (throttled(ip)) return fail(429, 'invalid_client');
  const c = clients().find((x) => x.id === String(id || '') && !x.disabled);
  if (!c || !same(sha(String(secret || '')).toString('hex'), c.secretHash)) { strike(ip); await pause(); return fail(401, 'invalid_client'); }
  if (f.grant_type !== 'authorization_code') return fail(400, 'unsupported_grant_type');
  const g = oauthCodes.get(String(f.code || ''));
  oauthCodes.delete(String(f.code || ''));
  const a = g && g.exp > Date.now() && g.c === c.id && g.redirect === f.redirect_uri && accounts().find((x) => x.id === g.a);
  if (!a || a.disabled || !a.emailOk || !a.apps?.[c.id]) return fail(400, 'invalid_grant');
  if (g.challenge && !same(crypto.createHash('sha256').update(String(f.code_verifier || '')).digest('base64url'), g.challenge)) return fail(400, 'invalid_grant');
  const now = Math.floor(Date.now() / 1000), exp = now + 3600, at = b64({ a: a.id, c: c.id, s: g.scope, e: exp, v: a.ver || 0 });
  json(res, 200, { access_token: `${at}.${sign(`at.${at}`)}`, token_type: 'Bearer', expires_in: 3600, scope: g.scope.join(' '),
    id_token: jwt({ iss: SELF, sub: subFor(a, c), aud: c.id, iat: now, exp, ...(g.nonce ? { nonce: g.nonce } : {}), ...claims(a, g.scope) }) });
}
// Nutzerdaten mit dem Zugangs-Schlüssel; ungültig nach Ablauf, Passwortwechsel, Sperre oder entfernter Zustimmung
function oauthUser(req, res) {
  const [p, sig] = (/^Bearer (\S+)$/.exec(req.headers.authorization || '')?.[1] || '').split('.');
  let d = null;
  try { d = p && sig && same(sig, sign(`at.${p}`)) ? JSON.parse(Buffer.from(p, 'base64url')) : null; } catch { d = null; }
  const a = d && d.e > Date.now() / 1000 && accounts().find((x) => x.id === d.a), c = a && clients().find((x) => x.id === d.c && !x.disabled);
  if (!c || a.disabled || (a.ver || 0) !== d.v || !a.apps?.[c.id]) { res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'WWW-Authenticate': 'Bearer error="invalid_token"' }); return res.end('{"error":"invalid_token"}'); }
  json(res, 200, { sub: subFor(a, c), ...claims(a, d.s) });
}

/* ------------------------------------------------------------------ API für die App (Bearer ACCOUNTS_SECRET) */
const json = (res, status, body) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  try { return chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}; } catch { return {}; }
}
const api = {
  // Einmal-Code aus der Weiterleitung → Kontodaten (Code gilt 60 Sekunden und genau einmal)
  'POST /api/exchange': async (req, res) => {
    const { code } = await readJson(req), c = codes.get(String(code || ''));
    codes.delete(String(code || ''));
    const a = c && c.exp > Date.now() && accounts().find((x) => x.id === c.id);
    if (!a || a.disabled || !a.emailOk) return json(res, 400, { error: 'Code ungültig oder abgelaufen' });
    json(res, 200, { account: pub(a) });
  },
  'GET /api/accounts': (req, res) => json(res, 200, { accounts: accounts().map((a, _, l) => pub(a, l)), deleted: deleted() }),
  'PATCH /api/accounts/:id': async (req, res, id) => {
    const b = await readJson(req), list = accounts(), a = list.find((x) => x.id === id);
    if (!a) return json(res, 404, { error: 'nicht gefunden' });
    let password = null;
    if (b.school !== undefined) { if (!SCHOOLS.some(([k]) => k === b.school)) return json(res, 400, { error: 'Unbekannte Schulsoftware' }); a.school = b.school; }
    if (b.reset === true) { // gut abzutippen: ohne 0/o, 1/i/l
      const abc = 'abcdefghjkmnpqrstuvwxyz23456789', r = crypto.randomBytes(8);
      password = `${[...r.subarray(0, 4)].map((x) => abc[x % abc.length]).join('')}-${[...r.subarray(4)].map((x) => abc[x % abc.length]).join('')}`;
      Object.assign(a, hashPw(password)); a.ver = (a.ver || 0) + 1;
    }
    if (typeof b.disabled === 'boolean') { a.disabled = b.disabled; a.ver = (a.ver || 0) + 1; }
    if (typeof b.admin === 'boolean') { if (b.admin && a.demo) return json(res, 400, { error: 'Ein Demo-Konto kann kein Admin sein.' }); a.admin = b.admin; }
    if (typeof b.demo === 'boolean' && b.demo !== !!a.demo) {
      if (b.demo && a.admin) return json(res, 400, { error: 'Ein Admin-Konto kann kein Demo-Konto sein.' });
      a.demo = b.demo; a.ver = (a.ver || 0) + 1;
      if (a.demo) a.emailOk = true; else delete a.jury; // Demo-Konten melden sich über die App an, ohne Mail
    }
    if (typeof b.jury === 'boolean') { if (!a.demo) return json(res, 400, { error: 'Erst als Demo-Konto einrichten.' }); a.jury = b.jury; }
    if (typeof b.pro === 'boolean') { a.pro = b.pro; a.plan = b.pro ? (a.plan && a.plan !== 'free' ? a.plan : 'pro') : 'free'; } // alter Schalter
    if (['free', 'pro', 'familie'].includes(b.plan)) { a.plan = b.plan; a.pro = b.plan !== 'free'; } // Abo-Plan, setzt der Admin
    if (typeof b.updateMail === 'boolean') { // Mail bei jedem Update: entscheidet das Konto selbst (App → Profil); Zeit und Fassung als Nachweis
      a.updateMail = b.updateMail;
      a.consents = { ...a.consents, updateMail: { on: b.updateMail, at: new Date().toISOString(), version: String(b.consentVersion || 'update-mail-v1').slice(0, 40) } };
    }
    saveAccounts(list);
    notifyApp();
    json(res, 200, { account: pub(a), password }); // neues Passwort nur in dieser einen Antwort
  },
  'DELETE /api/accounts/:id': (req, res, id) => {
    if (!accounts().some((x) => x.id === id)) return json(res, 404, { error: 'nicht gefunden' });
    removeAccount(id);
    json(res, 200, { ok: true });
  },
  'GET /api/invites': (req, res) => json(res, 200, { invites: pubInvites(), codeNeeded: codeNeeded() }),
  'PATCH /api/invites': async (req, res) => { // Einladungscodes an- oder ausschalten
    const b = await readJson(req);
    if (typeof b.codeNeeded !== 'boolean') return json(res, 400, { error: 'codeNeeded fehlt.' });
    save('settings.json', { ...load('settings.json', {}), codeNeeded: b.codeNeeded });
    json(res, 200, { invites: pubInvites(), codeNeeded: b.codeNeeded });
  },
  // Familie: die App fragt im Namen des angemeldeten Kontos (:id) – sie prüft vorher die Sitzung
  'GET /api/family/:id': (req, res, id) => { const v = famView(id); return v ? json(res, 200, v) : json(res, 404, { error: 'nicht gefunden' }); },
  'POST /api/family/:id/invite': async (req, res, id) => {
    const b = await readJson(req), a = accounts().find((x) => x.id === id), email = normEmail(b.email), role = b.role === 'child' ? 'child' : 'parent';
    if (!a || a.demo || a.disabled || a.plan !== 'familie' || (a.family && a.family.owner !== a.id)) return json(res, 403, { error: 'Einladen kann nur, wer den Familien-Plan hat.' });
    if (!EMAIL_RE.test(email)) return json(res, 400, { error: 'Bitte eine gültige E-Mail-Adresse eingeben.' });
    if (email === a.email) return json(res, 400, { error: 'Das ist deine eigene Adresse.' });
    const other = accounts().find((x) => x.email === email);
    if (other?.family?.owner === a.id) return json(res, 400, { error: `${other.name} ist schon in deiner Familie.` });
    if (other?.family || other?.plan === 'familie') return json(res, 400, { error: 'Dieses Konto ist schon in einer anderen Familie.' });
    const seats = 1 + accounts().filter((x) => x.id !== a.id && x.family?.owner === a.id).length + famInvites(a.id).filter((x) => x.email !== email).length;
    if (seats >= FAMILY_MAX) return json(res, 400, { error: `In eine Familie passen ${FAMILY_MAX} Konten, offene Einladungen zählen mit.` });
    if (throttled(`fam:${a.id}`)) return json(res, 429, { error: 'Zu viele Einladungen. Bitte in 15 Minuten erneut.' });
    strike(`fam:${a.id}`); // gegen Mail-Fluten: höchstens 10 Einladungen in 15 Minuten
    let code = '';
    if (!other) { // noch kein Konto: Einladungscode zum Registrieren gleich mitschicken
      const list = invites();
      code = newInvite(list);
      list.push({ code, note: `Familie von ${a.name}`.slice(0, 80), days: 7, created: new Date().toISOString(), usedBy: null, usedAt: null });
      saveInvites(list);
    }
    const t = newLink('familie', `${a.id}|${email}`, 7 * 24, { owner: a.id, email, role, code });
    sendMail(email, `${a.name} lädt dich in die Familie bei Alltag ein`, ['Hallo,',
      `${a.name} lädt dich in den Familien-Plan von Alltag ein, als ${ROLE[role]}. Damit hast du alle Pro-Funktionen von Alltag.`,
      role === 'child' ? 'Eltern in der Familie sehen dann deinen Stundenplan, deine Hausaufgaben und deine Termine. Ändern können sie nichts, Notizen, Noten und Nachrichten bleiben privat.' : 'Als Elternteil siehst du Stundenplan, Hausaufgaben und Termine der Kinder in der Familie (nur ansehen).',
      code ? `Du hast noch kein Konto? Dann registriere dich zuerst mit dem Einladungscode ${code.replace(/^(\d{3})(\d{3})$/, '$1 $2')} und öffne danach diesen Link noch einmal.` : '',
      'Die Einladung gilt 7 Tage. Kennst du die Person nicht, ignoriere die Mail einfach.'].filter(Boolean),
    ['Einladung ansehen', `${SELF}/familie?t=${t}`]);
    json(res, 200, famView(a.id));
  },
  'DELETE /api/family/:id/invites/:email': (req, res, id, email) => {
    save('links.json', load('links.json', []).filter((x) => !(x.kind === 'familie' && x.owner === id && x.email === normEmail(email))));
    json(res, 200, famView(id) || { family: null });
  },
  'DELETE /api/family/:id/members/:mid': (req, res, id, mid) => { // Besitzer entfernt jemanden, oder ein Mitglied tritt selbst aus
    const list = accounts(), m = list.find((x) => x.id === mid), owner = m?.family?.owner;
    if (!owner || !list.some((x) => x.id === id)) return json(res, 404, { error: 'nicht gefunden' });
    if (mid === owner) return json(res, 400, { error: 'Wer den Familien-Plan hat, bleibt in der Familie. Entferne stattdessen die anderen.' });
    if (id !== mid && id !== owner) return json(res, 403, { error: 'Entfernen kann nur, wer den Familien-Plan hat.' });
    delete m.family;
    if (!list.some((x) => x.id !== owner && x.family?.owner === owner)) delete list.find((x) => x.id === owner)?.family;
    saveAccounts(list);
    notifyApp();
    json(res, 200, famView(id));
  },
  'POST /api/invites': async (req, res) => {
    const b = await readJson(req), list = invites();
    const forever = b.forever === true, unlimited = b.unlimited === true;
    const days = forever ? 0 : [30, 60, 90].includes(b.days) ? b.days : 7, uses = unlimited ? 1 : Math.min(1000, Math.max(0, Math.trunc(Number(b.uses)) || 0));
    const count = uses ? 1 : Math.min(40, Math.max(1, Math.trunc(Number(b.count)) || 1));
    if (list.filter(inviteOpen).length + count > 200) return json(res, 400, { error: 'Es gibt schon zu viele offene Codes. Lösch erst ein paar.' });
    const created = [];
    for (let i = 0; i < count; i++) {
      const code = newInvite(list);
      list.push({ code, note: String(b.note || '').trim().slice(0, 80), days, ...(forever ? { forever } : {}), ...(uses ? { uses, used: [], ...(unlimited ? { unlimited } : {}) } : {}), created: new Date().toISOString(), usedBy: null, usedAt: null });
      created.push(code);
    }
    saveInvites(list);
    // Beta-Test: Einladung gleich per Mail, mit Tester-ID und Link, der den Code schon einträgt
    const email = normEmail(b.email);
    let mailed = false;
    if (email && EMAIL_RE.test(email) && count === 1) {
      const name = String(b.name || '').trim().slice(0, 60), beta = /^BETA-\d{4}$/.test(String(b.betaId || '')) ? b.betaId : '';
      const code = created[0], shown = code.replace(/^(\d{3})(\d{3})$/, '$1 $2');
      sendMail(email, 'Deine Einladung zum Beta-Test von Alltag', [`Hallo${name ? ` ${name}` : ''},`,
        `schön, dass du beim Beta-Test von Alltag mitmachst!${beta ? ` Deine Tester-ID ist ${beta}.` : ''}`,
        `Dein Einladungscode: ${shown}. Er gilt ${forever ? 'ohne Ablaufdatum' : `${days} Tage`}. Über den Knopf ist er beim Registrieren schon eingetragen.`,
        'Fehler und Ideen meldest du später direkt in der App unter Profil → Beta-Test. Danke fürs Mitmachen!'],
      ['Jetzt registrieren', `${SELF}/registrieren?code=${code}`]);
      mailed = true;
    }
    json(res, 200, { invites: pubInvites(), created, mailed });
  },
  'DELETE /api/invites/:code': (req, res, code) => { saveInvites(invites().filter((x) => x.code !== code || x.usedBy)); json(res, 200, { invites: pubInvites() }); },
  // Umzug: Konten und Codes der bisherigen App einmalig übernehmen (nur solange es hier noch keine gibt)
  'POST /api/import': async (req, res) => {
    if (accounts().length) return json(res, 409, { error: 'Es gibt hier schon Konten.' });
    const b = await readJson(req), list = (Array.isArray(b.accounts) ? b.accounts : []).filter((a) => a?.id && a.name && a.salt && a.hash);
    saveAccounts(list.map((a) => ({ id: a.id, name: a.name, email: '', emailOk: !!a.demo, legacy: true, salt: a.salt, hash: a.hash, school: a.school || 'edupage',
      admin: !!a.admin, demo: !!a.demo, jury: !!a.jury, disabled: !!a.disabled, ver: a.ver || 0, created: a.created || new Date().toISOString(), devices: [] })));
    if (Array.isArray(b.invites)) saveInvites(b.invites);
    json(res, 200, { imported: list.length });
  },
  // Apps für „Anmelden mit Alltag“: Schlüssel gibt es nur in der Antwort beim Anlegen bzw. Erneuern
  'GET /api/clients': (req, res) => json(res, 200, { clients: clients().map(pubClient) }),
  'POST /api/clients': async (req, res) => {
    const b = await readJson(req), name = String(b.name || '').trim().slice(0, 60), redirects = cleanRedirects(b.redirects);
    if (!name) return json(res, 400, { error: 'Bitte einen Namen für die App eintragen.' });
    if (!redirects) return json(res, 400, { error: 'Rücksprung-Adressen: 1 bis 10, je eine volle Adresse mit https:// (nur für Tests http://localhost).' });
    const secret = rand(), c = { id: `app-${crypto.randomBytes(6).toString('hex')}`, name, redirects, secretHash: sha(secret).toString('hex'), created: new Date().toISOString() };
    saveClients([...clients(), c]);
    json(res, 200, { clients: clients().map(pubClient), created: c.id, secret });
  },
  'PATCH /api/clients/:id': async (req, res, id) => {
    const b = await readJson(req), list = clients(), c = list.find((x) => x.id === id);
    if (!c) return json(res, 404, { error: 'nicht gefunden' });
    if (b.name !== undefined) { const n = String(b.name).trim().slice(0, 60); if (!n) return json(res, 400, { error: 'Bitte einen Namen eintragen.' }); c.name = n; }
    if (b.redirects !== undefined) { const r = cleanRedirects(b.redirects); if (!r) return json(res, 400, { error: 'Rücksprung-Adressen: 1 bis 10, je eine volle Adresse mit https://.' }); c.redirects = r; }
    if (typeof b.disabled === 'boolean') c.disabled = b.disabled;
    let secret = null;
    if (b.newSecret === true) { secret = rand(); c.secretHash = sha(secret).toString('hex'); }
    saveClients(list);
    json(res, 200, { clients: list.map(pubClient), secret });
  },
  'DELETE /api/clients/:id': (req, res, id) => {
    saveClients(clients().filter((x) => x.id !== id));
    saveAccounts(accounts().map((a) => { if (a.apps) delete a.apps[id]; return a; })); // Zustimmungen gleich mit
    json(res, 200, { clients: clients().map(pubClient) });
  },
  // Testmail im aktuellen Design (Verwaltung → Systemstatus): zeigt, ob der Mailversand klappt
  'POST /api/test-mail': async (req, res) => {
    const to = normEmail((await readJson(req)).to);
    if (!EMAIL_RE.test(to)) return json(res, 400, { error: 'Bitte eine gültige E-Mail-Adresse eingeben.' });
    const subject = 'Testmail von Alltag', button = ['Alltag öffnen', `${APP_URL}/`];
    const lines = ['Hallo,', 'das ist eine Testmail von Alltag. Wenn du sie liest, klappt der Mailversand, und so sehen die Mails von Alltag jetzt aus.', `Gesendet am ${when(Date.now())} Uhr.`];
    try { await mail.send({ to, subject, text: [...lines, `${button[0]}: ${button[1]}`].join('\n\n'), html: mailHtml(subject, lines, button) }); } catch (e) { return json(res, 502, { error: `Senden fehlgeschlagen: ${e.message}` }); }
    json(res, 200, { ok: true, via: mail.configured ? 'smtp' : 'ordner' });
  },
  // Update-Mail an alle, die sie wollen (Admin löst sie in der Verwaltung aus); jede Version nur einmal, außer again
  'POST /api/update-mail': async (req, res) => {
    const b = await readJson(req), version = String(b.version || '').slice(0, 20), items = (Array.isArray(b.items) ? b.items : []).map((x) => String(x).slice(0, 400)).filter(Boolean).slice(0, 12);
    if (!/^\d+(\.\d+)*$/.test(version) || !items.length) return json(res, 400, { error: 'Version und Neuigkeiten fehlen.' });
    const sent = load('update-mails.json', {});
    if (sent[version] && b.again !== true) return json(res, 409, { error: `Version ${version} wurde schon am ${when(sent[version].at)} Uhr verschickt.` });
    const to = accounts().filter((a) => a.updateMail === true && a.emailOk && a.email && !a.disabled && !a.demo);
    for (const a of to) {
      const off = `${SELF}/updates-aus?id=${a.id}&s=${sign(`um.${a.id}`).slice(0, 24)}`;
      await sendMail(a.email, `Neu in Alltag ${version}`, [`Hallo ${a.name},`, `Alltag hat ein Update bekommen. Das ist neu in Version ${version}:`, ...items.map((i) => `• ${i}`),
        `Keine Update-Mails mehr? Ein Klick genügt: ${off}`], ['Alltag öffnen', `${APP_URL}/`]);
    }
    save('update-mails.json', { ...sent, [version]: { at: new Date().toISOString(), count: to.length } });
    json(res, 200, { ok: true, sent: to.length });
  },
  'GET /api/health': async (req, res) => json(res, 200, { mail: await mail.check(), accounts: accounts().length, unconfirmed: accounts().filter((a) => !a.emailOk).length }),
};

// Aufräumen: unbestätigte neue Konten nach 7 Tagen, alte Links und Codes
setInterval(() => {
  const old = accounts().filter((a) => !a.emailOk && !a.legacy && Date.now() - Date.parse(a.created) > 7 * 864e5);
  for (const a of old) removeAccount(a.id);
  for (const [k, c] of codes) if (c.exp < Date.now()) codes.delete(k);
  for (const [k, c] of oauthCodes) if (c.exp < Date.now()) oauthCodes.delete(k);
  save('links.json', load('links.json', []).filter((x) => x.exp > Date.now()));
}, 3600e3).unref();

/* ------------------------------------------------------------------ Server */
const STATIC = { '/style.css': ['style.css', 'text/css; charset=utf-8'], '/icon.svg': ['icon.svg', 'image/svg+xml'], '/konto.js': ['konto.js', 'text/javascript; charset=utf-8'],
  '/icon-tinte.svg': ['icon-tinte.svg', 'image/svg+xml'], '/figtree.woff2': ['figtree.woff2', 'font/woff2'], '/punkte-hell.svg': ['punkte-hell.svg', 'image/svg+xml'], '/punkte-dunkel.svg': ['punkte-dunkel.svg', 'image/svg+xml'] };
function match(table, method, pathname) {
  for (const [key, fn] of Object.entries(table)) {
    const [m, p] = key.split(' ');
    if (m !== method) continue;
    const a = p.split('/'), b = pathname.split('/');
    if (a.length !== b.length) continue;
    const params = [];
    if (a.every((s, i) => (s.startsWith(':') ? (params.push(decodeURIComponent(b[i])), true) : s === b[i]))) return [fn, params];
  }
  return [null, []];
}
// Formulare nur von der eigenen Seite (Browser schicken Origin bzw. Referer mit)
const ownOrigin = (req) => { const o = req.headers.origin || (req.headers.referer ? new URL(req.headers.referer).origin : ''); return o === new URL(SELF).origin; };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, SELF);
  try {
    if (req.method === 'GET' && url.pathname === '/.well-known/openid-configuration') return json(res, 200, DISCOVERY);
    if (req.method === 'GET' && url.pathname === '/oauth/jwks') return json(res, 200, { keys: [OIDC_KEY.jwk] });
    if (req.method === 'POST' && url.pathname === '/oauth/token') return await oauthToken(req, res);
    if (['GET', 'POST'].includes(req.method) && url.pathname === '/oauth/userinfo') return oauthUser(req, res);
    if (url.pathname.startsWith('/api/')) {
      const h = String(req.headers.authorization || '');
      if (!h.startsWith('Bearer ') || !same(h.slice(7), API_SECRET)) { await pause(); return json(res, 401, { error: 'Schlüssel fehlt oder falsch' }); }
      const [fn, params] = match(api, req.method, url.pathname);
      return fn ? await fn(req, res, ...params) : json(res, 404, { error: 'unbekannt' });
    }
    if (STATIC[url.pathname] && req.method === 'GET') {
      const [name, type] = STATIC[url.pathname];
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
      return res.end(fs.readFileSync(path.join(__dirname, 'public', name)));
    }
    if (req.method === 'POST' && !ownOrigin(req)) return page(res, 'Nicht erlaubt', '<p>Diese Anfrage kam nicht von dieser Seite.</p>', { status: 403 });
    const [fn] = match(pages, req.method === 'HEAD' ? 'GET' : req.method, url.pathname); // HEAD wie GET, Node lässt den Inhalt weg
    if (!fn) return page(res, 'Nicht gefunden', '<p class="links"><a href="/anmelden">Zur Anmeldung</a></p>', { status: 404 });
    await fn(req, res, url.searchParams);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) page(res, 'Fehler', '<p>Da ist etwas schiefgegangen. Bitte versuch es gleich noch einmal.</p>', { status: e.status || 500 });
  }
});
server.listen(PORT, () => console.log(`Alltag-Konten läuft auf ${SELF} (Port ${PORT}), App: ${APP_URL}, Mail: ${mail.configured ? 'SMTP' : 'Ordner data/mails'}`));
