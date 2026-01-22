/**
 * Backend Express per:
 * - gestione contenuti multi-lingua e multi-sezione su MongoDB
 * - autenticazione admin con JWT
 * - 2FA TOTP (setup/enable/disable) con segreto cifrato (AES-256-GCM)
 * - upload immagini (multer) con protezione JWT
 *
 * ENV principali attesi:
 * - DB_HOST, DB_NAME, DB_USER, DB_PASSWD
 * - JWT_SECRET, JWT_EXPIRES_IN (opzionale)
 * - ADMIN_PASSWORD_HASH (bcrypt)
 * - ADMIN_TOTP_ENC_KEY (32 bytes, base64 o hex) per cifrare il segreto TOTP
 */

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
require('dotenv').config();
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');

const { DEFAULT_CONTENT } = require('./content/defaultContent');

const ContentSection = require('./models/ContentSection');
const AdminConfig = require('./models/AdminConfig');

const app = express();

// Hosting environments may send traffic/health-checks before Mongo is reachable.
// Track DB readiness explicitly.
let dbReady = false;

app.disable('x-powered-by');

if (process.env.TRUST_PROXY) {
  const trustProxyValue = Number(process.env.TRUST_PROXY);
  app.set('trust proxy', Number.isFinite(trustProxyValue) ? trustProxyValue : 1);
}

app.use(
  helmet({
    // Il frontend potrebbe essere su origin diversa dal backend: permetti embedding di immagini.
    crossOriginResourcePolicy: { policy: 'cross-origin' }
  })
);

app.use(compression());

// Rate limit “soft” su API sensibili (anti brute-force / abuso)
app.use(
  '/api/auth',
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 60,
    standardHeaders: 'draft-7',
    legacyHeaders: false
  })
);

app.use(
  '/api/upload',
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 120,
    standardHeaders: 'draft-7',
    legacyHeaders: false
  })
);

function getCorsOrigins() {
  const raw = (process.env.CORS_ORIGINS || '').trim();
  if (!raw)
    return [
      'http://localhost:5173',
      'http://127.0.0.1:5173'
    ];
  return raw
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
}

const corsOrigins = getCorsOrigins();

/**
 * CORS: abilita richieste dal frontend.
 * - in dev: allowlist localhost
 * - in prod: consenti la stessa origin (deploy unico) e/o CORS_ORIGINS se configurato
 */
const corsBaseOptions = {
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
};

app.use(
  cors((req, cb) => {
    const origin = req.header('Origin');

    // richieste same-origin o da tooling/server-to-server possono non avere Origin
    if (!origin) return cb(null, { ...corsBaseOptions, origin: true });

    if (corsOrigins.includes(origin)) return cb(null, { ...corsBaseOptions, origin: true });

    // Deploy unico: se il frontend è servito dallo stesso host, consenti la stessa origin
    try {
      const originUrl = new URL(origin);
      if (originUrl.hostname === req.hostname) {
        return cb(null, { ...corsBaseOptions, origin: true });
      }
    } catch {
      // ignore
    }

    // Disabilita CORS per origin non consentiti (niente header CORS)
    return cb(null, { ...corsBaseOptions, origin: false });
  })
);

/**
 * Body parser JSON per leggere req.body (login, update contenuti, 2FA, ecc.).
 */
app.use(express.json({ limit: '1mb' }));

/**
 * Legge il segreto usato per firmare/verificare i JWT admin.
 * Se manca, le rotte protette non possono funzionare correttamente.
 */
function getJwtSecret() {
  return process.env.JWT_SECRET;
}

/**
 * Firma un JWT per l'admin.
 * payload.mfa indica se l'accesso è "MFA-compliant":
 * - se la 2FA è abilitata, mfa deve essere true per accedere alle rotte protette
 */
function signAdminToken(mfa) {
  const secret = getJwtSecret();
  if (!secret) {
    throw new Error('Missing JWT_SECRET env var');
  }
  return jwt.sign(
    { role: 'admin', mfa: !!mfa }, // payload minimale (ruolo + flag mfa)
    secret,
    {
      subject: 'admin', // subject fisso per distinguere token admin
      expiresIn: process.env.JWT_EXPIRES_IN || '2h' // TTL token (default 2h)
    }
  );
}

/**
 * Middleware di autenticazione:
 * - legge Authorization: Bearer <token>
 * - verifica firma e scadenza JWT
 * - se la 2FA è abilitata, richiede payload.mfa === true
 */
async function authRequired(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'Missing Bearer token' });
    }

    const secret = getJwtSecret();
    if (!secret) {
      // Errore di configurazione: non è un problema dell'utente
      return res.status(500).json({ error: 'Server misconfigured (JWT_SECRET missing)' });
    }

    // Verifica token (firma + exp). Se fallisce, va in catch.
    const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
    req.user = payload;

    // Se 2FA è attiva, blocca i token "non MFA" (es. login senza OTP)
    const cfg = await getAdminConfig();
    const is2faEnabled = !!cfg?.totp?.enabled;
    if (is2faEnabled && payload?.mfa !== true) {
      return res.status(401).json({ error: 'mfa_required' });
    }

    return next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * Carica la configurazione admin (singleton) dal DB.
 * Se non esiste ancora, la crea (lazy init).
 */
async function getAdminConfig() {
  let cfg = await AdminConfig.findOne();
  if (!cfg) cfg = await AdminConfig.create({});
  return cfg;
}

/**
 * Recupera la chiave di cifratura per il segreto TOTP admin.
 * Richiede esattamente 32 bytes (AES-256), in:
 * - base64 preferito (es. openssl rand -base64 32 -> poi normalizzare a 32 bytes reali)
 * - hex come fallback
 */
function getTotpEncKey() {
  const raw = process.env.ADMIN_TOTP_ENC_KEY;
  if (!raw) return null;

  // Prefer base64; allow hex as fallback.
  const base64Buf = Buffer.from(raw, 'base64');
  if (base64Buf.length === 32) return base64Buf;

  const hexBuf = Buffer.from(raw, 'hex');
  if (hexBuf.length === 32) return hexBuf;

  return null;
}

/**
 * Cifra un segreto TOTP (base32) con AES-256-GCM.
 * Restituisce: ciphertext + iv + auth tag (tutti base64) da salvare nel DB.
 * GCM fornisce confidenzialità + integrità (tag).
 */
function encryptTotpSecret(secretBase32) {
  const key = getTotpEncKey();
  if (!key) throw new Error('Missing/invalid ADMIN_TOTP_ENC_KEY (need 32-byte base64 or hex)');

  const iv = crypto.randomBytes(12); // IV 96-bit raccomandato per GCM
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(secretBase32, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag(); // tag di autenticazione (integrità)
  return {
    secretEnc: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64')
  };
}

/**
 * Decifra il segreto TOTP precedentemente cifrato con AES-256-GCM.
 * Se i dati non sono coerenti (tag/iv/ciphertext), solleva errore in decipher.final().
 */
function decryptTotpSecret(totp) {
  const key = getTotpEncKey();
  if (!key) throw new Error('Missing/invalid ADMIN_TOTP_ENC_KEY (need 32-byte base64 or hex)');
  if (!totp?.secretEnc || !totp?.iv || !totp?.tag) return null;

  const iv = Buffer.from(totp.iv, 'base64');
  const tag = Buffer.from(totp.tag, 'base64');
  const encrypted = Buffer.from(totp.secretEnc, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString('utf8');
}

/**
 * Directory upload:
 * - crea ./uploads se non esiste
 * - espone /uploads come static per servire le immagini caricate
 */
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}
app.use(
  '/uploads',
  express.static(uploadsDir, {
    // i filename sono randomizzati => caching lungo e sicuro
    maxAge: '365d',
    immutable: true
  })
);

/**
 * Config MongoDB:
 * - preferisci MONGO_URI (comodo su hosting/pannelli)
 * - fallback su DB_HOST/DB_NAME (+ DB_USER/DB_PASSWD opzionali)
 */
const mongoDbUrl = (() => {
  const direct = (process.env.MONGO_URI || '').trim();
  if (direct) return direct;

  const dbHost = (process.env.DB_HOST || '').trim();
  const dbName = (process.env.DB_NAME || '').trim();
  const dbUser = (process.env.DB_USER || '').trim();
  const dbPwd = (process.env.DB_PASSWD || '').trim();

  if (!dbHost || !dbName) return '';

  if (dbUser && dbPwd) {
    return `mongodb://${encodeURIComponent(dbUser)}:${encodeURIComponent(dbPwd)}@${dbHost}/${dbName}`;
  }

  return `mongodb://${dbHost}/${dbName}`;
})();

// Nota: la connessione e il bootstrap del server avvengono in fondo al file
// per poter eseguire una migrazione legacy idempotente prima di esporre le API.

/**
 * Sezioni supportate dal CMS.
 * Ogni sezione viene salvata su ContentSection { lang, section, data }.
 */
const SUPPORTED_SECTIONS = ['home', 'about', 'contact'];

/**
 * In fase di "seed traduzioni", alcune chiavi devono rimanere in chiaro
 * (es. 'icon', 'badge') perché non sono stringhe traducibili ma identificatori/UI.
 */
const KEEP_TRANSLATION_KEYS = new Set(['icon', 'badge']);

/**
 * Genera una struttura "seed" per lingue diverse da it:
 * - stessa shape di DEFAULT_CONTENT
 * - stringhe vuote al posto dei testi (così il frontend vede i campi presenti)
 * - preserva alcune chiavi non traducibili (KEEP_TRANSLATION_KEYS)
 */
function makeTranslationSeed(value, keyHint) {
  if (Array.isArray(value)) {
    return value.map((v) => makeTranslationSeed(v, keyHint));
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = makeTranslationSeed(v, k);
    }
    return out;
  }
  if (typeof value === 'string') {
    if (keyHint && KEEP_TRANSLATION_KEYS.has(keyHint)) return value;
    return '';
  }
  return value;
}

/**
 * Seed per le traduzioni: per it si usa DEFAULT_CONTENT,
 * per altre lingue si usa la stessa struttura ma con stringhe vuote.
 */
const TRANSLATION_SEED = {
  home: makeTranslationSeed(DEFAULT_CONTENT.home),
  about: makeTranslationSeed(DEFAULT_CONTENT.about),
  contact: makeTranslationSeed(DEFAULT_CONTENT.contact)
};

/**
 * Normalizza i codici lingua:
 * - trim + lowercase
 */
function normalizeLangCode(input) {
  return (typeof input === 'string' ? input : '').trim().toLowerCase();
}

/**
 * Validazione codici lingua (formati accettati): it, en, de, fr, en-gb, ...
 */
function isValidLangCode(code) {
  // accettiamo codici tipo: it, en, de, fr, en-gb
  return typeof code === 'string' && /^[a-z]{2}(-[a-z]{2})?$/.test(code);
}

/**
 * Restituisce le lingue supportate configurate in AdminConfig.
 * Garanzia: 'it' è sempre presente.
 */
async function getSupportedLangs() {
  const cfg = await getAdminConfig();
  const fromDb = Array.isArray(cfg?.languages) ? cfg.languages : [];
  const normalized = fromDb.map((l) => normalizeLangCode(l)).filter(Boolean);

  const unique = Array.from(new Set(normalized)).filter(isValidLangCode);
  // Ensure at least IT exists.
  if (!unique.includes('it')) unique.unshift('it');
  return unique;
}

/**
 * Risolve la lingua richiesta:
 * - se lang query è ammessa, usa quella
 * - altrimenti usa defaultLang in config
 * - fallback finale: it
 */
async function resolveLang(input) {
  const raw = normalizeLangCode(input);
  const allowed = await getSupportedLangs();
  if (allowed.includes(raw)) return raw;

  const cfg = await getAdminConfig();
  const def = normalizeLangCode(cfg?.defaultLang);
  if (def && allowed.includes(def)) return def;
  return 'it';
}

/**
 * Normalizza e valida la sezione richiesta (home/about/contact).
 */
function normalizeSection(input) {
  const raw = (typeof input === 'string' ? input : '').trim().toLowerCase();
  if (SUPPORTED_SECTIONS.includes(raw)) return raw;
  return null;
}

/**
 * Default contenuti “pieni” (Italiano) per una sezione.
 */
function getSectionDefault(section) {
  if (section === 'home') return DEFAULT_CONTENT.home;
  if (section === 'about') return DEFAULT_CONTENT.about;
  if (section === 'contact') return DEFAULT_CONTENT.contact;
  return null;
}

/**
 * Base di contenuto per la lingua richiesta:
 * - it: DEFAULT_CONTENT (testi completi)
 * - altre lingue: TRANSLATION_SEED (stessa struttura, stringhe vuote)
 */
function getSectionBaseForLang(lang, section) {
  if (lang === 'it') return getSectionDefault(section);
  if (section === 'home') return TRANSLATION_SEED.home;
  if (section === 'about') return TRANSLATION_SEED.about;
  if (section === 'contact') return TRANSLATION_SEED.contact;
  return null;
}

/**
 * Meta pubblica: lista lingue + defaultLang.
 * Utile al frontend per selettore lingua e fallback.
 */
app.get('/api/meta/languages', async (req, res) => {
  try {
    const cfg = await getAdminConfig();
    const languages = await getSupportedLangs();
    const defaultLang = normalizeLangCode(cfg?.defaultLang) || 'it';
    res.json({ languages, defaultLang: languages.includes(defaultLang) ? defaultLang : 'it' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Admin (protetto): aggiunge una lingua alla config.
 * Body: { code: "en", setDefault: true|false }
 */
app.post('/api/admin/languages', authRequired, async (req, res) => {
  try {
    const { code, setDefault } = req.body || {};
    const lang = normalizeLangCode(code);
    if (!isValidLangCode(lang)) {
      return res.status(400).json({ error: 'Invalid language code (expected: it, en, de, en-gb, ...)' });
    }

    const cfg = await getAdminConfig();
    const current = Array.isArray(cfg.languages) ? cfg.languages : [];
    const normalized = current.map((l) => normalizeLangCode(l)).filter(Boolean);

    // Dedup + validazione
    const next = Array.from(new Set([...normalized, lang])).filter(isValidLangCode);

    // Garantisce 'it'
    if (!next.includes('it')) next.unshift('it');

    cfg.languages = next;
    if (setDefault === true) cfg.defaultLang = lang;
    await cfg.save();

    res.json({ ok: true, languages: next, defaultLang: cfg.defaultLang || 'it' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Admin (protetto): rimuove una lingua (mai 'it').
 * Query opzionale: ?purge=1 per eliminare dal DB le ContentSection di quella lingua.
 */
app.delete('/api/admin/languages/:code', authRequired, async (req, res) => {
  try {
    const lang = normalizeLangCode(req.params.code);
    if (!isValidLangCode(lang)) {
      return res.status(400).json({ error: 'Invalid language code' });
    }
    if (lang === 'it') {
      return res.status(400).json({ error: 'Cannot remove it' });
    }

    const cfg = await getAdminConfig();
    const current = Array.isArray(cfg.languages) ? cfg.languages : [];
    const normalized = current.map((l) => normalizeLangCode(l)).filter(Boolean);

    // Filtra la lingua rimossa, poi dedup
    const filtered = normalized.filter((l) => l !== lang);
    const next = Array.from(new Set(filtered)).filter(isValidLangCode);
    if (!next.includes('it')) next.unshift('it');

    const wasPresent = normalized.includes(lang);
    cfg.languages = next;

    // Se il defaultLang non è più valido, fallback a it
    const currentDefault = normalizeLangCode(cfg.defaultLang);
    if (!currentDefault || !next.includes(currentDefault) || currentDefault === lang) {
      cfg.defaultLang = 'it';
    }

    await cfg.save();

    // Purge opzionale dei contenuti di quella lingua
    const purge = String(req.query.purge || '').trim() === '1' || String(req.query.purge || '').toLowerCase() === 'true';
    let purgedCount = 0;
    if (purge && wasPresent) {
      const result = await ContentSection.deleteMany({ lang });
      purgedCount = result?.deletedCount || 0;
    }

    res.json({ ok: true, removed: wasPresent, purged: purge ? purgedCount : 0, languages: next, defaultLang: cfg.defaultLang || 'it' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Utility: true se l'input è un oggetto “plain” (non array, non null).
 * Serve per merge/validazione dei dati contenuto.
 */
function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Merge profondo:
 * - se base è array: override sostituisce solo se è array (altrimenti ignora)
 * - se base è oggetto: merge ricorsivo per le chiavi presenti in override
 * - per primitivi: override se definito
 *
 * Obiettivo: mantenere la “shape” del default ed applicare solo ciò che arriva dal DB/client.
 */
function mergeDeep(base, override) {
  if (Array.isArray(base)) {
    if (override === undefined) return base;
    return Array.isArray(override) ? override : base;
  }

  if (isPlainObject(base)) {
    const result = { ...base };

    if (isPlainObject(override)) {
      for (const key of Object.keys(override)) {
        const nextVal = override[key];
        if (nextVal === undefined) continue; // undefined = “non toccare”

        const prevVal = result[key];
        if (isPlainObject(prevVal) && isPlainObject(nextVal)) {
          result[key] = mergeDeep(prevVal, nextVal);
        } else if (Array.isArray(prevVal) && Array.isArray(nextVal)) {
          result[key] = nextVal; // arrays: replace
        } else {
          result[key] = nextVal; // primitive o change di tipo: replace
        }
      }
      return result;
    }

    return override === undefined ? result : override;
  }

  return override === undefined ? base : override;
}

/**
 * deepEqual minimale (no funzioni, no Date, ecc.).
 * Usato per capire se l'auto-heal ha modificato davvero la sezione prima di salvare.
 */
function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return a === b;

  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) return false;
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }

  if (isPlainObject(a) || isPlainObject(b)) {
    if (!isPlainObject(a) || !isPlainObject(b)) return false;
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    for (const key of keysA) {
      if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
      if (!deepEqual(a[key], b[key])) return false;
    }
    return true;
  }

  return false;
}

/**
 * Recupera o crea il documento ContentSection per (lang, section).
 * Comportamento:
 * - se non esiste:
 *   - seed = default della lingua/sezione
 * - se esiste:
 *   - “auto-heal”: riempie eventuali campi mancanti usando il default/seed
 */
async function getOrCreateSectionDoc(lang, section) {
  const sectionDefault = getSectionBaseForLang(lang, section);
  if (!sectionDefault) throw new Error(`Invalid section: ${section}`);

  let doc = await ContentSection.findOne({ lang, section });
  if (!doc) {
    doc = await ContentSection.create({ lang, section, data: sectionDefault });
    return doc;
  }

  // Auto-heal: riempie i campi mancanti nella sezione.
  const current = isPlainObject(doc.data) ? doc.data : {};
  const healed = mergeDeep(sectionDefault, current);
  if (!deepEqual(current, healed)) {
    doc.set({ data: healed });
    await doc.save();
  }
  return doc;
}

/**
 * Migrazione “one-shot” dal vecchio Content (collezione `contents`) a `ContentSection`.
 *
 * Obiettivi:
 * - dopo la migrazione il progetto usa solo `ContentSection`
 * - idempotente (può girare a ogni avvio senza fare danni)
 * - non sovrascrive modifiche già fatte su `ContentSection` (se differiscono dal default)
 * - elimina i documenti legacy solo quando la migrazione è completa
 */
async function migrateLegacyContentToContentSections() {
  const isProd = process.env.NODE_ENV === 'production';
  const legacyCollection = mongoose.connection.collection('contents');

  let legacyDoc;
  try {
    legacyDoc = await legacyCollection.findOne(
      {},
      {
        projection: {
          home: 1,
          about: 1,
          contact: 1
        }
      }
    );
  } catch (err) {
    if (!isProd) console.warn('[migration] Legacy collection lookup failed:', err?.message || err);
    return;
  }

  if (!legacyDoc) return;

  const lang = 'it';
  let touchedAny = false;

  for (const section of SUPPORTED_SECTIONS) {
    const sectionDefault = getSectionBaseForLang(lang, section);
    if (!sectionDefault) continue;

    const legacySection = isPlainObject(legacyDoc?.[section]) ? legacyDoc[section] : {};
    const legacyMerged = mergeDeep(sectionDefault, legacySection);

    const existing = await ContentSection.findOne({ lang, section });
    if (!existing) {
      await ContentSection.create({ lang, section, data: legacyMerged });
      touchedAny = true;
      continue;
    }

    const existingData = isPlainObject(existing.data) ? existing.data : {};
    const healedExisting = mergeDeep(sectionDefault, existingData);

    let nextData = healedExisting;
    let shouldSave = !deepEqual(existingData, healedExisting);

    // Se la sezione è ancora identica al default seed, ma il legacy ha dati diversi,
    // preferiamo migrare il legacy (per recuperare i contenuti reali pre-esistenti).
    if (deepEqual(healedExisting, sectionDefault) && !deepEqual(legacyMerged, sectionDefault)) {
      nextData = legacyMerged;
      shouldSave = true;
    }

    if (shouldSave) {
      existing.set({ data: nextData });
      await existing.save();
      touchedAny = true;
    }
  }

  // Verifica che tutte le sezioni esistano prima di eliminare il legacy.
  const migratedDocs = await ContentSection.find(
    { lang, section: { $in: SUPPORTED_SECTIONS } },
    { section: 1 }
  ).lean();

  const migratedSections = new Set(migratedDocs.map((d) => d.section));
  const complete = SUPPORTED_SECTIONS.every((s) => migratedSections.has(s));

  if (!complete) {
    if (!isProd) console.warn('[migration] Legacy not deleted: incomplete sections in ContentSection');
    return;
  }

  // Eliminazione definitiva del legacy (una volta per tutte).
  try {
    const result = await legacyCollection.deleteMany({});
    if (!isProd && (touchedAny || (result?.deletedCount || 0) > 0)) {
      console.log(`[migration] Legacy Content removed (deleted ${result?.deletedCount || 0} docs)`);
    }
  } catch (err) {
    if (!isProd) console.warn('[migration] Legacy delete failed:', err?.message || err);
  }
}

/**
 * Restituisce l'intero contenuto del sito per una lingua:
 * - legge/crea home/about/contact
 * - fallback a DEFAULT_CONTENT se qualcosa manca
 */
async function getSiteContentByLang(lang) {
  const docs = await Promise.all(
    SUPPORTED_SECTIONS.map((section) => getOrCreateSectionDoc(lang, section))
  );

  const map = new Map(docs.map((d) => [d.section, d]));
  return {
    home: map.get('home')?.data || DEFAULT_CONTENT.home,
    about: map.get('about')?.data || DEFAULT_CONTENT.about,
    contact: map.get('contact')?.data || DEFAULT_CONTENT.contact
  };
}

/**
 * Upsert di una singola sezione:
 * - base = default/seed lingua
 * - merge con dato esistente in DB
 * - merge con incoming dal client
 * - salva e ritorna la sezione risultante
 */
async function upsertSection(lang, section, incomingData) {
  const sectionDefault = getSectionBaseForLang(lang, section);
  if (!sectionDefault) throw new Error(`Invalid section: ${section}`);

  const existing = await ContentSection.findOne({ lang, section });
  const existingData = existing && isPlainObject(existing.data) ? existing.data : {};
  const incoming = isPlainObject(incomingData) ? incomingData : {};

  const merged = mergeDeep(mergeDeep(sectionDefault, existingData), incoming);

  const updated = await ContentSection.findOneAndUpdate(
    { lang, section },
    { $set: { data: merged } },
    {
      new: true,
      upsert: true,
      setDefaultsOnInsert: true
    }
  );

  return updated?.data || merged;
}

/**
 * Multer upload:
 * - storage su disco in ./uploads
 * - filename randomizzato (evita collisioni)
 * - fileFilter: accetta solo image/*
 * - limits: 5MB
 */
const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadsDir),
    filename: (req, file, cb) => {
      // Estensione “sanitizzata”: prende solo l'ext, in lowercase
      const safeExt = path.extname(file.originalname || '').toLowerCase();
      const base = `upload-${Date.now()}-${Math.round(Math.random() * 1e9)}`;
      cb(null, `${base}${safeExt}`);
    }
  }),
  fileFilter: (req, file, cb) => {
    // Blocca tipi non immagine per ridurre rischio upload malevoli
    if (file.mimetype && file.mimetype.startsWith('image/')) return cb(null, true);
    return cb(new Error('Solo file immagine consentiti'));
  },
  limits: {
    fileSize: 5 * 1024 * 1024
  }
});

/**
 * Upload immagine (protetto):
 * - riceve multipart/form-data con campo "file"
 * - risponde con URL pubblico /uploads/<filename>
 */
app.post('/api/upload', authRequired, upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Nessun file caricato' });
    const baseUrl = `${req.protocol}://${req.get('host')}`;
    const url = `${baseUrl}/uploads/${req.file.filename}`;
    res.json({ url });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Login admin:
 * - verifica password confrontando bcrypt hash (ADMIN_PASSWORD_HASH)
 * - se 2FA abilitata:
 *   - richiede otp
 *   - verifica otp TOTP
 * - emette JWT con flag mfa coerente allo stato 2FA
 */
app.post('/api/auth/login', async (req, res) => {
  try {
    const { password, otp } = req.body || {};
    if (typeof password !== 'string' || password.length === 0) {
      return res.status(400).json({ error: 'Password richiesta' });
    }

    const hash = process.env.ADMIN_PASSWORD_HASH;
    if (!hash) {
      return res.status(500).json({ error: 'Server misconfigured (ADMIN_PASSWORD_HASH missing)' });
    }

    const ok = await bcrypt.compare(password, hash);
    if (!ok) return res.status(401).json({ error: 'Credenziali non valide' });

    const cfg = await getAdminConfig();
    const is2faEnabled = !!cfg?.totp?.enabled;

    if (is2faEnabled) {
      if (typeof otp !== 'string' || otp.trim().length === 0) {
        return res.status(401).json({ error: '2fa_required', requires2fa: true });
      }

      const secret = decryptTotpSecret(cfg.totp);
      if (!secret) {
        return res.status(500).json({ error: '2fa_misconfigured' });
      }

      const valid = speakeasy.totp.verify({
        secret,
        encoding: 'base32',
        token: otp.replace(/\s+/g, ''),
        window: 1
      });

      if (!valid) {
        return res.status(401).json({ error: '2fa_invalid', requires2fa: true });
      }
    }

    const token = signAdminToken(is2faEnabled);
    return res.json({ token, requires2fa: false });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

/**
 * Verifica token corrente (session restore lato frontend).
 * Se authRequired passa, il token è valido e (se necessario) MFA-compliant.
 */
app.get('/api/auth/me', authRequired, (req, res) => {
  res.json({ ok: true, user: req.user || null });
});

/**
 * Stato 2FA (protetto).
 * Utile per UI admin (mostrare se è attiva).
 */
app.get('/api/auth/2fa/status', authRequired, async (req, res) => {
  try {
    const cfg = await getAdminConfig();
    res.json({ enabled: !!cfg?.totp?.enabled });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Setup 2FA (protetto):
 * - genera un nuovo secret TOTP
 * - salva nel DB il secret cifrato (enabled: false)
 * - ritorna otpauthUrl e QR code DataURL per scannerizzare con Authenticator
 *
 * Nota: ritorna anche secretBase32 (utile debug/backup); in prod si può omettere.
 */
app.post('/api/auth/2fa/setup', authRequired, async (req, res) => {
  try {
    const cfg = await getAdminConfig();

    const secret = speakeasy.generateSecret({
      name: 'Il Ciliegio Admin',
      issuer: 'Il Ciliegio'
    });

    const enc = encryptTotpSecret(secret.base32);
    cfg.totp = {
      enabled: false,
      ...enc
    };
    await cfg.save();

    const otpauthUrl = secret.otpauth_url;
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUrl);

    const isProd = process.env.NODE_ENV === 'production';
    const payload = {
      otpauthUrl,
      qrCodeDataUrl
    };
    if (!isProd) {
      payload.secretBase32 = secret.base32;
    }

    res.json(payload);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Error handler per multer e altri errori non catturati esplicitamente
app.use((err, req, res, next) => {
  if (!err) return next();

  if (err instanceof multer.MulterError) {
    return res.status(400).json({ error: err.message });
  }

  if (typeof err?.message === 'string' && err.message.includes('Solo file immagine consentiti')) {
    return res.status(400).json({ error: 'Solo file immagine consentiti' });
  }

  const isProd = process.env.NODE_ENV === 'production';
  // log server-side, senza esporre stack in prod
  console.error(err);
  return res.status(500).json({ error: isProd ? 'Internal server error' : err.message });
});

/**
 * Enable 2FA (protetto):
 * - verifica OTP su secret salvato
 * - se valido: enabled=true
 */
app.post('/api/auth/2fa/enable', authRequired, async (req, res) => {
  try {
    const { otp } = req.body || {};
    if (typeof otp !== 'string' || otp.trim().length === 0) {
      return res.status(400).json({ error: 'OTP richiesto' });
    }

    const cfg = await getAdminConfig();
    const secret = decryptTotpSecret(cfg.totp);
    if (!secret) return res.status(400).json({ error: '2fa_not_setup' });

    const valid = speakeasy.totp.verify({
      secret,
      encoding: 'base32',
      token: otp.replace(/\s+/g, ''),
      window: 1
    });
    if (!valid) return res.status(401).json({ error: '2fa_invalid' });

    cfg.totp.enabled = true;
    await cfg.save();
    res.json({ ok: true, enabled: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Disable 2FA (protetto):
 * - richiede OTP valido (sicurezza: evita disable con sola sessione rubata)
 * - se valido: enabled=false
 */
app.post('/api/auth/2fa/disable', authRequired, async (req, res) => {
  try {
    const { otp } = req.body || {};
    if (typeof otp !== 'string' || otp.trim().length === 0) {
      return res.status(400).json({ error: 'OTP richiesto' });
    }

    const cfg = await getAdminConfig();
    const secret = decryptTotpSecret(cfg.totp);
    if (!secret) return res.status(400).json({ error: '2fa_not_setup' });

    const valid = speakeasy.totp.verify({
      secret,
      encoding: 'base32',
      token: otp.replace(/\s+/g, ''),
      window: 1
    });
    if (!valid) return res.status(401).json({ error: '2fa_invalid' });

    cfg.totp.enabled = false;
    await cfg.save();
    res.json({ ok: true, enabled: false });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET contenuti:
 * - risolve lingua (query ?lang=)
 * - ritorna {home, about, contact}
 */
app.get('/api/content', async (req, res) => {
  try {
    const lang = await resolveLang(req.query.lang);
    const site = await getSiteContentByLang(lang);
    res.json(site);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET singola sezione (utile per caching/integrazioni):
 * - /api/content/section/home?lang=en
 */
app.get('/api/content/section/:section', async (req, res) => {
  try {
    const lang = await resolveLang(req.query.lang);
    const section = normalizeSection(req.params.section);
    if (!section) return res.status(400).json({ error: 'Invalid section' });

    const doc = await getOrCreateSectionDoc(lang, section);
    res.json({ lang, section, data: doc.data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * PUT singola sezione (protetto):
 * - riduce conflitti rispetto ad update “monolitico”
 * - /api/content/section/about?lang=it
 */
app.put('/api/content/section/:section', authRequired, async (req, res) => {
  try {
    const lang = await resolveLang(req.query.lang);
    const section = normalizeSection(req.params.section);
    if (!section) return res.status(400).json({ error: 'Invalid section' });

    const data = await upsertSection(lang, section, req.body);
    res.json({ lang, section, data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * PUT contenuti completi (protetto):
 * - aggiorna home/about/contact in sequenza
 * - poi rilegge lo stato completo e lo ritorna
 */
app.put('/api/content', authRequired, async (req, res) => {
  try {
    const lang = await resolveLang(req.query.lang);
    const incoming = req.body && typeof req.body === 'object' ? req.body : {};

    await upsertSection(lang, 'home', incoming.home);
    await upsertSection(lang, 'about', incoming.about);
    await upsertSection(lang, 'contact', incoming.contact);

    const site = await getSiteContentByLang(lang);
    res.json(site);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Backward-compat (protetto): alcuni client potrebbero ancora usare POST /api/content.
 * Internamente fa la stessa cosa del PUT.
 */
app.post('/api/content', authRequired, async (req, res) => {
  try {
    const lang = await resolveLang(req.query.lang);
    const incoming = req.body && typeof req.body === 'object' ? req.body : {};

    await upsertSection(lang, 'home', incoming.home);
    await upsertSection(lang, 'about', incoming.about);
    await upsertSection(lang, 'contact', incoming.contact);

    const site = await getSiteContentByLang(lang);
    res.json(site);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * Avvio server HTTP.
 * Porta configurabile via env PORT (fallback 5000).
 */
const PORT = Number(process.env.PORT || process.env.NODE_PORT || process.env.APP_PORT) || 3000;

// Minimal health endpoint (useful on hosting panels)
app.get('/health', (req, res) => {
  res.json({ ok: true, db: dbReady ? 'up' : 'down' });
});

function redactMongoUri(uri) {
  try {
    const u = new URL(uri);
    if (u.username) u.username = '***';
    if (u.password) u.password = '***';
    return u.toString();
  } catch {
    return uri ? '[invalid mongo uri]' : '';
  }
}

async function connectMongoWithRetry(isProd) {
  const maxAttempts = Number(process.env.MONGO_CONNECT_ATTEMPTS) || 10;
  const baseDelayMs = Number(process.env.MONGO_CONNECT_DELAY_MS) || 1500;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await mongoose.connect(mongoDbUrl, {
        serverSelectionTimeoutMS: 10_000
      });
      dbReady = true;
      if (!isProd) console.log('✅ Connesso al Database');
      return true;
    } catch (err) {
      dbReady = false;
      const msg = err?.message || err;
      console.error(
        `[mongo] connect failed (attempt ${attempt}/${maxAttempts}): ${msg}. uri=${redactMongoUri(
          mongoDbUrl
        )}`
      );
      const delay = baseDelayMs * attempt;
      await new Promise((r) => setTimeout(r, delay));
    }
  }

  return false;
}

async function bootstrap() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!mongoDbUrl) {
    throw new Error('Missing MongoDB config: set MONGO_URI or DB_HOST + DB_NAME (and optionally DB_USER/DB_PASSWD)');
  }

  // Start listening immediately (Hostinger health-check compatibility)
  app.listen(PORT, () => {
    console.log(`Server backend attivo sulla porta ${PORT}`);
  });

  // Connect to Mongo (retry); only run DB migrations once connected.
  const connected = await connectMongoWithRetry(isProd);
  if (!connected) {
    if (isProd) {
      throw new Error('MongoDB connection failed after retries');
    }
    console.warn('[mongo] connection not established; continuing without DB in non-production');
    return;
  }

  await migrateLegacyContentToContentSections();
}
  // Error handler per multer e altri errori non catturati esplicitamente
bootstrap().catch((err) => {
  console.error('Fatal error during bootstrap:', err);
  process.exit(1);
});