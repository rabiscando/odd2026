#!/usr/bin/env node
/**
 * Servidor HTTP + SSE em tempo real para Old Dragon Day 2026.
 * Funciona na raiz (/) ou sob subcaminho (/odd2026/) com zero dependências externas.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = __dirname;
const DATA_PATH = path.join(ROOT, ".od", "data", "personagens.json");
const ESCUDO_PRIVATE_PATH = path.join(ROOT, ".od", "private", "escudo-app.html");
const RUNTIME_DIR = path.join(ROOT, ".od", "runtime");
const MESAS_DIR = process.env.MESAS_DIR
  || (process.env.STATE_FILE
    ? path.join(path.dirname(process.env.STATE_FILE), `mesas-${path.basename(process.env.STATE_FILE, path.extname(process.env.STATE_FILE))}`)
    : path.join(RUNTIME_DIR, "mesas"));
const SECRET_PATH = path.join(RUNTIME_DIR, "session-secret.txt");

const PORT = Number(process.env.PORT || 3040);
const HOST = process.env.HOST || "0.0.0.0";
const MAX_MESAS = Math.max(10, Number(process.env.MAX_MESAS || 100));
const MESA_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const COOKIE_NAME = "odd2026_mestre";
const MAX_BODY_BYTES = 256 * 1024;

fs.mkdirSync(RUNTIME_DIR, { recursive: true });
fs.mkdirSync(MESAS_DIR, { recursive: true });

function loadSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  try {
    if (fs.existsSync(SECRET_PATH)) {
      const existing = fs.readFileSync(SECRET_PATH, "utf8").trim();
      if (existing.length >= 32) return existing;
    }
  } catch { }
  const generated = crypto.randomBytes(32).toString("hex");
  try { fs.writeFileSync(SECRET_PATH, generated, "utf8"); } catch { }
  return generated;
}

const SESSION_SECRET = loadSessionSecret();
const BASE_DATA = JSON.parse(fs.readFileSync(DATA_PATH, "utf8"));
const PJ_BY_ID = Object.fromEntries(BASE_DATA.personagens.map(p => [p.id, p]));

function sha256(str) {
  return crypto.createHash("sha256").update(String(str)).digest();
}

function timingSafeEqualStr(a, b) {
  return crypto.timingSafeEqual(sha256(a), sha256(b));
}

function normalizeMesaCode(raw) {
  const s = String(raw || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  return (s.length >= 3 && s.length <= 16) ? s : "";
}

function hashPassword(password, saltHex = crypto.randomBytes(16).toString("hex")) {
  const dk = crypto.scryptSync(String(password), saltHex, 32).toString("hex");
  return { salt: saltHex, hash: dk };
}

function verifyPassword(password, saltHex, expectedHex) {
  if (!saltHex || !expectedHex) return false;
  try {
    const actual = crypto.scryptSync(String(password), saltHex, 32);
    const expected = Buffer.from(String(expectedHex), "hex");
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function generateMesaCode(existingCheckFn) {
  for (let attempt = 0; attempt < 30; attempt++) {
    const rnd = crypto.randomBytes(6);
    let code = "";
    for (let i = 0; i < 6; i++) code += MESA_ALPHABET[rnd[i] % MESA_ALPHABET.length];
    if (!existingCheckFn(code)) return code;
  }
  return ("M" + crypto.randomBytes(4).toString("hex").toUpperCase()).slice(0, 8);
}

function signToken(payload) {
  const b64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(b64).digest("base64url");
  return `${b64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [b64, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(b64).digest("base64url");
  if (!timingSafeEqualStr(sig, expected)) return null;
  try {
    const data = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
    if (!data || data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const raw = req.headers.cookie || "";
  const out = {};
  raw.split(";").forEach(part => {
    const i = part.indexOf("=");
    if (i <= 0) return;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    out[k] = decodeURIComponent(v);
  });
  return out;
}

function getAuthMesasMap(req) {
  const cookies = parseCookies(req);
  const tok = verifyToken(cookies[COOKIE_NAME]);
  if (!tok || tok.role !== "mestre") return {};
  const now = Date.now();
  const out = {};
  if (tok.mesas && typeof tok.mesas === "object") {
    Object.entries(tok.mesas).forEach(([code, exp]) => {
      const c = normalizeMesaCode(code);
      if (c && Number(exp) > now) out[c] = Number(exp);
    });
  }
  return out;
}

function isMestre(req, mesaCode) {
  const c = normalizeMesaCode(mesaCode);
  if (!c) return false;
  const map = getAuthMesasMap(req);
  return Boolean(map[c] && map[c] > Date.now());
}

function buildMestreCookie(req, mesasMap) {
  const entries = Object.entries(mesasMap).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const isHttps = req.socket.encrypted || String(req.headers["x-forwarded-proto"] || "").includes("https") || String(req.headers["cf-visitor"] || "").includes("https");
  if (!entries.length) {
    return `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isHttps ? "; Secure" : ""}`;
  }
  const clean = Object.fromEntries(entries);
  const exp = Math.max(...entries.map(e => e[1]));
  const token = signToken({ role: "mestre", mesas: clean, exp });
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${isHttps ? "; Secure" : ""}`;
}

const COND_KEYS = ["bencao", "escudoArcano", "protecao", "caido", "enredado", "exausto"];
const COND_LABELS = {
  bencao: "Bênção +1",
  escudoArcano: "Escudo Arcano",
  protecao: "Proteção +2",
  caido: "Caído",
  enredado: "Enredado",
  exausto: "Exausto -2"
};

function sanitizeCondicoes(raw = {}) {
  const out = {};
  COND_KEYS.forEach(k => { out[k] = Boolean(raw && raw[k]); });
  return out;
}

function defaultCharState(pj) {
  const slotsGastos = {};
  if (pj.magias) Object.keys(pj.magias.slots).forEach(k => { slotsGastos[k] = 0; });
  const habUsos = {};
  (pj.habilidadesClasse || []).forEach(h => { if (h.usesPerDay) habUsos[h.nome] = 0; });
  return {
    savedAt: 0,
    ajuste: 0,
    pvAtual: pj.pv.total,
    xpAtual: pj.xp.atual,
    moedas: { ...pj.moedas },
    equipamentos: pj.equipamentos.map(it => ({ ...it })),
    slotsGastos,
    habUsos,
    condicoes: sanitizeCondicoes({}),
    apararUsado: false,
    heroicaAtiva: false,
    heroicaUsada: false,
    orcInimigo: false,
    ataqueFurtivo: false,
    autoLimparFurtivo: true,
    descontarFlecha: true,
    notas: "",
    log: []
  };
}

function calcCharSummary(pj, state) {
  const equips = Array.isArray(state.equipamentos) ? state.equipamentos : pj.equipamentos;
  const itensPeso = equips.reduce((acc, it) => {
    const q = Math.max(0, Number(it.qtd) || 0);
    const u = Math.max(0, Number(it.carga) || 0);
    return acc + q * u;
  }, 0);
  const moedas = state.moedas || pj.moedas;
  const totalMoedas = (Number(moedas.po) || 0) + (Number(moedas.pp) || 0) + (Number(moedas.pc) || 0);
  const moedasKg = Math.floor(totalMoedas / 100);
  const cargaAtual = Math.floor(itensPeso + moedasKg);
  const temMochila = equips.some(it => it.tipo === "recipiente" && (Number(it.qtd) || 0) > 0 && (it.mochilaBonus || /mochila/i.test(it.nome)));
  const cargaMax = Math.max(pj.atributos.FOR.val, pj.atributos.CON.val) + (temMochila ? 5 : 0);
  const sobrecarga = cargaAtual > cargaMax;
  const cond = sanitizeCondicoes(state.condicoes);
  const mv = cond.enredado ? 0 : Math.max(1, pj.movimento.base - (sobrecarga ? 3 : 0));

  let armBonus = 0;
  let escBonus = 0;
  equips.forEach(it => {
    if ((Number(it.qtd) || 0) <= 0) return;
    if (it.tipo === "armadura") armBonus = Math.max(armBonus, Number(it.caBonus) || 0);
    if (it.tipo === "escudo") escBonus = Math.max(escBonus, Number(it.caBonus) || 0);
  });
  let ca = 10 + pj.ca.des + armBonus + escBonus;
  if (cond.escudoArcano) ca = Math.max(ca, 14);
  if (cond.protecao) ca += 2;
  const pvAtual = Math.max(-20, Math.min(pj.pv.total, Number.isFinite(Number(state.pvAtual)) ? Number(state.pvAtual) : pj.pv.total));
  const condTags = COND_KEYS.filter(k => cond[k]).map(k => COND_LABELS[k]);

  return {
    pvAtual,
    pvMax: pj.pv.total,
    xpAtual: Math.max(0, Math.trunc(Number(state.xpAtual) || pj.xp.atual || 0)),
    ca,
    caBase: pj.ca.total,
    mv,
    mvBase: pj.movimento.base,
    cargaAtual,
    cargaMax,
    sobrecarga,
    agonizando: pvAtual <= 0,
    jpd: pj.jp.jpd.total,
    jpc: pj.jp.jpc.total,
    jps: pj.jp.jps.total,
    apararUsado: Boolean(state.apararUsado),
    heroicaUsada: Boolean(state.heroicaUsada),
    condTags
  };
}

function sanitizeEquipItem(it = {}) {
  const out = {
    nome: String(it.nome || "Item").trim().slice(0, 80) || "Item",
    qtd: Math.max(0, Math.min(9999, Number(it.qtd) || 0)),
    carga: Math.max(0, Math.min(200, Number(it.carga) || 0)),
    tipo: String(it.tipo || "item").slice(0, 24),
    desc: String(it.desc || "").slice(0, 300)
  };
  if (it.mochilaBonus) out.mochilaBonus = Number(it.mochilaBonus);
  if (it.caBonus) out.caBonus = Number(it.caBonus);
  if (it.cura) out.cura = String(it.cura).slice(0, 20);
  if (it.dano) out.dano = String(it.dano).slice(0, 20);
  if (Number.isFinite(Number(it.atqBonus)) && Number(it.atqBonus) !== 0) out.atqBonus = Math.trunc(Number(it.atqBonus));
  if (Number.isFinite(Number(it.danoBonus)) && Number(it.danoBonus) !== 0) out.danoBonus = Math.trunc(Number(it.danoBonus));
  if (it.atkModo && ["bac", "bad", "ambos"].includes(String(it.atkModo))) out.atkModo = String(it.atkModo);
  const rawUrl = String(it.officialUrl || "").trim().slice(0, 200);
  if (/^https?:\/\/[a-z0-9.-]+/i.test(rawUrl)) out.officialUrl = rawUrl;
  if (Number(it.usesPerDay) > 0) {
    out.usesPerDay = Math.max(1, Math.min(99, Math.trunc(Number(it.usesPerDay))));
    out.gastosHoje = Math.max(0, Math.min(out.usesPerDay, Math.trunc(Number(it.gastosHoje) || 0)));
  }
  return out;
}

function applyLootToChar(pj, charEntry, { po = 0, pp = 0, pc = 0, item = null }) {
  const st = charEntry.state;
  const addPo = Math.max(0, Math.trunc(Number(po) || 0));
  const addPp = Math.max(0, Math.trunc(Number(pp) || 0));
  const addPc = Math.max(0, Math.trunc(Number(pc) || 0));
  st.moedas.po = Math.max(0, (Number(st.moedas.po) || 0) + addPo);
  st.moedas.pp = Math.max(0, (Number(st.moedas.pp) || 0) + addPp);
  st.moedas.pc = Math.max(0, (Number(st.moedas.pc) || 0) + addPc);
  if (item && String(item.nome || "").trim() && (Number(item.qtd) || 0) > 0) {
    const clean = sanitizeEquipItem(item);
    const same = st.equipamentos.find(
      ex => ex.nome.toLowerCase() === clean.nome.toLowerCase()
        && ex.tipo === clean.tipo
        && (ex.atqBonus || 0) === (clean.atqBonus || 0)
        && (ex.danoBonus || 0) === (clean.danoBonus || 0)
        && (ex.dano || "") === (clean.dano || "")
        && (ex.cura || "") === (clean.cura || "")
    );
    if (same) {
      same.qtd = Math.min(9999, (Number(same.qtd) || 0) + clean.qtd);
      if (clean.usesPerDay) {
        same.usesPerDay = clean.usesPerDay;
        if (same.gastosHoje === undefined) same.gastosHoje = 0;
      }
      if (clean.desc && !same.desc) same.desc = clean.desc;
      if (clean.officialUrl && !same.officialUrl) same.officialUrl = clean.officialUrl;
    } else if (st.equipamentos.length < 80) {
      st.equipamentos.push(clean);
    }
  }
  st.savedAt = Date.now();
  charEntry.srvVer = (charEntry.srvVer || 0) + 1;
  charEntry.summary = calcCharSummary(pj, st);
  charEntry.updatedAt = Date.now();
}

function sanitizeIncomingState(pj, prevState, incoming) {
  const base = defaultCharState(pj);
  const next = {
    savedAt: Date.now(),
    ajuste: [-5, -2, 0, 2, 5].includes(Number(incoming.ajuste)) ? Number(incoming.ajuste) : prevState.ajuste,
    pvAtual: Math.max(-20, Math.min(pj.pv.total, Number.isFinite(Number(incoming.pvAtual)) ? Math.trunc(Number(incoming.pvAtual)) : prevState.pvAtual)),
    xpAtual: Math.max(0, Number.isFinite(Number(incoming.xpAtual)) ? Math.trunc(Number(incoming.xpAtual)) : prevState.xpAtual),
    moedas: {
      po: Math.max(0, Math.trunc(Number(incoming.moedas?.po ?? prevState.moedas.po) || 0)),
      pp: Math.max(0, Math.trunc(Number(incoming.moedas?.pp ?? prevState.moedas.pp) || 0)),
      pc: Math.max(0, Math.trunc(Number(incoming.moedas?.pc ?? prevState.moedas.pc) || 0))
    },
    equipamentos: Array.isArray(incoming.equipamentos)
      ? incoming.equipamentos.slice(0, 80).map(sanitizeEquipItem)
      : prevState.equipamentos,
    slotsGastos: { ...base.slotsGastos },
    habUsos: { ...base.habUsos },
    condicoes: sanitizeCondicoes(incoming.condicoes ?? prevState.condicoes),
    apararUsado: Boolean(incoming.apararUsado),
    heroicaAtiva: Boolean(incoming.heroicaAtiva),
    heroicaUsada: Boolean(incoming.heroicaUsada),
    orcInimigo: Boolean(incoming.orcInimigo),
    ataqueFurtivo: Boolean(incoming.ataqueFurtivo),
    autoLimparFurtivo: incoming.autoLimparFurtivo === undefined ? (prevState.autoLimparFurtivo ?? true) : Boolean(incoming.autoLimparFurtivo),
    descontarFlecha: incoming.descontarFlecha === undefined ? prevState.descontarFlecha : Boolean(incoming.descontarFlecha),
    notas: String(incoming.notas ?? prevState.notas ?? "").slice(0, 4000),
    log: Array.isArray(incoming.log) ? incoming.log.slice(0, 20).map(x => String(x).slice(0, 240)) : prevState.log
  };

  Object.keys(base.slotsGastos).forEach(k => {
    const max = pj.magias?.slots?.[k] || 0;
    const raw = Number(incoming.slotsGastos?.[k] ?? prevState.slotsGastos?.[k] ?? 0);
    next.slotsGastos[k] = Math.max(0, Math.min(max, Math.trunc(raw) || 0));
  });
  Object.keys(base.habUsos).forEach(k => {
    const h = (pj.habilidadesClasse || []).find(x => x.nome === k);
    const max = h?.usesPerDay || 9;
    const raw = Number(incoming.habUsos?.[k] ?? prevState.habUsos?.[k] ?? 0);
    next.habUsos[k] = Math.max(0, Math.min(max, Math.trunc(raw) || 0));
  });

  return next;
}

function sanitizeFeedItem(raw = {}) {
  return {
    id: String(raw.id || crypto.randomUUID()).slice(0, 64),
    ts: Number(raw.ts) || Date.now(),
    kind: ["attack", "check", "spell", "item", "hp", "mestre", "inic"].includes(raw.kind) ? raw.kind : "check",
    charId: String(raw.charId || "").slice(0, 40),
    charName: String(raw.charName || "Mesa").slice(0, 40),
    playerName: String(raw.playerName || "").slice(0, 30),
    title: String(raw.title || "").replace(/<[^>]*>/g, "").slice(0, 140),
    detail: String(raw.detail || "").replace(/<[^>]*>/g, "").slice(0, 320),
    tone: ["ok", "crit", "fail"].includes(raw.tone) ? raw.tone : "",
    secret: Boolean(raw.secret),
    senderClientId: String(raw.senderClientId || "").slice(0, 80)
  };
}

function defaultEscudoState() {
  return {
    est: 2,
    aba: "mapa",
    area: null,
    vis: {},
    rito: {},
    estado: {},
    camadas: { rito: true, pistas: false },
    ponte: [{ n: "", m: 0 }, { n: "", m: 0 }, { n: "", m: 0 }, { n: "", m: 0 }],
    gema: null,
    retirar: { ok: 0, falha: 0 },
    encontros: {}
  };
}

function sanitizeCombate(raw = {}) {
  const entries = Array.isArray(raw.entries) ? raw.entries.slice(0, 24).map(e => ({
    id: String(e?.id || crypto.randomUUID()).slice(0, 48),
    nome: String(e?.nome || "Combatente").replace(/<[^>]*>/g, "").slice(0, 48),
    grupo: ["antes", "monstros", "depois"].includes(e?.grupo) ? e.grupo : "antes",
    acted: Boolean(e?.acted),
    isMonstro: Boolean(e?.isMonstro),
    nota: String(e?.nota || "").replace(/<[^>]*>/g, "").slice(0, 60)
  })) : [];
  return {
    ativo: Boolean(raw.ativo),
    rodada: Math.max(1, Math.min(999, Math.trunc(Number(raw.rodada) || 1))),
    entries
  };
}

function sanitizeNotaMesa(n = {}) {
  return {
    id: String(n.id || crypto.randomUUID()).slice(0, 64),
    ts: Number(n.ts) || Date.now(),
    author: String(n.author || "Grupo").replace(/<[^>]*>/g, "").slice(0, 40),
    charId: String(n.charId || "").slice(0, 30),
    isMestre: Boolean(n.isMestre),
    pinned: Boolean(n.pinned),
    text: String(n.text || "").replace(/<[^>]*>/g, "").trim().slice(0, 280)
  };
}

function buildCharsMap(savedChars = null) {
  const chars = {};
  for (const pj of BASE_DATA.personagens) {
    const prev = savedChars?.[pj.id];
    const st = prev?.state ? sanitizeIncomingState(pj, defaultCharState(pj), prev.state) : defaultCharState(pj);
    const claim = prev?.claim && prev.claim.clientId && prev.claim.playerName
      ? {
        clientId: String(prev.claim.clientId).slice(0, 80),
        playerName: String(prev.claim.playerName).slice(0, 30),
        claimedAt: Number(prev.claim.claimedAt) || Date.now()
      }
      : null;
    chars[pj.id] = {
      id: pj.id,
      nome: pj.nome,
      classe: pj.classe,
      raca: pj.raca,
      nivel: pj.nivel,
      claim,
      state: st,
      summary: calcCharSummary(pj, st),
      srvVer: Number(prev?.srvVer) || 0,
      updatedAt: Number(prev?.updatedAt) || Date.now()
    };
  }
  return chars;
}

function sanitizeMesaRecord(saved, code) {
  const now = Date.now();
  return {
    code,
    nome: String(saved?.nome || "").replace(/<[^>]*>/g, "").trim().slice(0, 40),
    createdAt: Number(saved?.createdAt) || now,
    lastActivityAt: Number(saved?.lastActivityAt) || Number(saved?.updatedAt) || now,
    passSalt: String(saved?.passSalt || ""),
    passHash: String(saved?.passHash || ""),
    revision: Number(saved?.revision) || 1,
    updatedAt: Number(saved?.updatedAt) || now,
    chars: buildCharsMap(saved?.chars),
    feed: Array.isArray(saved?.feed) ? saved.feed.slice(0, 100).map(sanitizeFeedItem) : [],
    rewards: saved?.rewards && typeof saved.rewards === "object" && !Array.isArray(saved.rewards) ? saved.rewards : {},
    escudo: saved?.escudo && typeof saved.escudo === "object" && !Array.isArray(saved.escudo)
      ? { ...defaultEscudoState(), ...saved.escudo, est: 2 }
      : defaultEscudoState(),
    combate: sanitizeCombate(saved?.combate || {}),
    prompt: saved?.prompt && typeof saved.prompt === "object" && saved.prompt.id ? saved.prompt : null,
    notasMesa: Array.isArray(saved?.notasMesa) ? saved.notasMesa.slice(0, 30).map(sanitizeNotaMesa).filter(n => n.text) : [],
    sseClients: new Set()
  };
}

const MESAS = new Map();

function mesaFilePath(code) {
  return path.join(MESAS_DIR, `${code}.json`);
}

function listDiskMesaCodes() {
  try {
    return fs.readdirSync(MESAS_DIR)
      .filter(f => f.endsWith(".json") && !f.endsWith(".tmp"))
      .map(f => normalizeMesaCode(f.slice(0, -5)))
      .filter(Boolean);
  } catch {
    return [];
  }
}

function getMesa(rawCode) {
  const code = normalizeMesaCode(rawCode);
  if (!code) return null;
  if (MESAS.has(code)) return MESAS.get(code);
  const fp = mesaFilePath(code);
  if (!fs.existsSync(fp)) return null;
  try {
    const saved = JSON.parse(fs.readFileSync(fp, "utf8"));
    const mesa = sanitizeMesaRecord(saved, code);
    MESAS.set(code, mesa);
    return mesa;
  } catch {
    return null;
  }
}

function persistMesa(mesa) {
  mesa.revision += 1;
  mesa.updatedAt = Date.now();
  mesa.lastActivityAt = mesa.updatedAt;
  fs.mkdirSync(MESAS_DIR, { recursive: true });
  const fp = mesaFilePath(mesa.code);
  const tmp = fp + `.${process.pid}.tmp`;
  const serializable = {
    code: mesa.code,
    nome: mesa.nome,
    createdAt: mesa.createdAt,
    lastActivityAt: mesa.lastActivityAt,
    passSalt: mesa.passSalt,
    passHash: mesa.passHash,
    revision: mesa.revision,
    updatedAt: mesa.updatedAt,
    chars: mesa.chars,
    feed: mesa.feed,
    rewards: mesa.rewards,
    escudo: mesa.escudo,
    combate: mesa.combate,
    prompt: mesa.prompt,
    notasMesa: mesa.notasMesa
  };
  fs.writeFileSync(tmp, JSON.stringify(serializable), "utf8");
  fs.renameSync(tmp, fp);
}

function pruneIdleMesasIfNeeded() {
  const codes = listDiskMesaCodes();
  if (codes.length < MAX_MESAS) return codes.length;
  const idleCutoff = Date.now() - 30 * 24 * 3600 * 1000;
  for (const code of codes) {
    const m = getMesa(code);
    if (!m) continue;
    const anyClaimed = Object.values(m.chars).some(c => c.claim?.playerName);
    if (!anyClaimed && m.sseClients.size === 0 && m.lastActivityAt < idleCutoff) {
      MESAS.delete(code);
      try { fs.unlinkSync(mesaFilePath(code)); } catch { }
    }
  }
  return listDiskMesaCodes().length;
}

function createMesaRecord({ nome = "", password }) {
  const code = generateMesaCode(c => MESAS.has(c) || fs.existsSync(mesaFilePath(c)));
  const { salt, hash } = hashPassword(password);
  const now = Date.now();
  const mesa = sanitizeMesaRecord({
    code,
    nome,
    createdAt: now,
    lastActivityAt: now,
    passSalt: salt,
    passHash: hash,
    revision: 0,
    updatedAt: now
  }, code);
  MESAS.set(code, mesa);
  persistMesa(mesa);
  return mesa;
}

function getPublicPayload(mesa, isMaster = false) {
  const payload = {
    mesa: { code: mesa.code, nome: mesa.nome },
    revision: mesa.revision,
    updatedAt: mesa.updatedAt,
    chars: mesa.chars,
    feed: isMaster ? mesa.feed : mesa.feed.filter(ev => !ev.secret),
    combate: mesa.combate,
    prompt: mesa.prompt,
    notasMesa: mesa.notasMesa
  };
  if (isMaster) {
    payload.rewards = mesa.rewards;
    payload.escudo = mesa.escudo;
  }
  return payload;
}

function broadcastState(mesa, masterOnly = false) {
  let pubFrame = null;
  let secFrame = null;
  for (const client of mesa.sseClients) {
    if (masterOnly && !client.isMaster) continue;
    try {
      if (client.isMaster) {
        if (!secFrame) secFrame = `event: state\ndata: ${JSON.stringify(getPublicPayload(mesa, true))}\n\n`;
        client.res.write(secFrame);
      } else {
        if (!pubFrame) pubFrame = `event: state\ndata: ${JSON.stringify(getPublicPayload(mesa, false))}\n\n`;
        client.res.write(pubFrame);
      }
    } catch {
      mesa.sseClients.delete(client);
    }
  }
}

function appendFeed(mesa, raw, shouldPersist = true) {
  const evt = sanitizeFeedItem(raw);
  mesa.feed.unshift(evt);
  if (mesa.feed.length > 100) mesa.feed.length = 100;
  if (shouldPersist) persistMesa(mesa);
  const frame = `event: feed\ndata: ${JSON.stringify(evt)}\n\n`;
  for (const client of mesa.sseClients) {
    if (evt.secret && !client.isMaster) continue;
    try {
      client.res.write(frame);
    } catch {
      mesa.sseClients.delete(client);
    }
  }
  return evt;
}

setInterval(() => {
  for (const mesa of MESAS.values()) {
    for (const client of mesa.sseClients) {
      try {
        client.res.write(": ping\n\n");
      } catch {
        mesa.sseClients.delete(client);
      }
    }
  }
}, 25000).unref();

function normalizePath(rawUrl) {
  const u = new URL(rawUrl, "http://localhost");
  let p = decodeURIComponent(u.pathname);
  if (p === "/odd2026") p = "/";
  else if (p.startsWith("/odd2026/")) p = p.slice("/odd2026".length);
  return { pathname: p, query: u.searchParams, search: u.search || "" };
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", ch => {
      size += ch.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(ch);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".webp": "image/webp",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".ico": "image/x-icon"
};

function serveFile(res, filePath, noStore = false) {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Não encontrado");
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const base = path.basename(filePath);
  const headers = {
    "Content-Type": MIME[ext] || "application/octet-stream",
    "X-Content-Type-Options": "nosniff"
  };
  if (noStore) headers["Cache-Control"] = "no-store, private";
  else if (ext === ".html" || ext === ".webmanifest" || base === "sw.js") headers["Cache-Control"] = "no-cache";
  if (base === "sw.js") headers["Service-Worker-Allowed"] = "/";
  res.writeHead(200, headers);
  fs.createReadStream(filePath).pipe(res);
}

function resolveMesa(req, res, query, body = null) {
  const raw = query.get("mesa") || req.headers["x-mesa-code"] || body?.mesa || "";
  if (!String(raw).trim()) {
    sendJson(res, 400, { error: "Informe o código da mesa.", code: "MESA_REQUIRED" });
    return null;
  }
  const code = normalizeMesaCode(raw);
  if (!code) {
    sendJson(res, 404, { error: "Código de mesa inválido.", code: "MESA_NOT_FOUND" });
    return null;
  }
  const mesa = getMesa(code);
  if (!mesa) {
    sendJson(res, 404, { error: "Mesa não encontrada. Confira o código com o Mestre.", code: "MESA_NOT_FOUND" });
    return null;
  }
  mesa.lastActivityAt = Date.now();
  return mesa;
}

const server = http.createServer(async (req, res) => {
  try {
    const { pathname, query, search } = normalizePath(req.url || "/");
    const method = (req.method || "GET").toUpperCase();
    const rawPathname = new URL(req.url || "/", "http://localhost").pathname;

    if (method === "GET" && (pathname === "/personagens" || pathname === "/escudo-mestre" || rawPathname === "/odd2026")) {
      res.writeHead(302, { Location: rawPathname + "/" + search });
      res.end();
      return;
    }

    // API endpoints
    if (pathname === "/api/health" && method === "GET") {
      let clients = 0;
      for (const m of MESAS.values()) clients += m.sseClients.size;
      return sendJson(res, 200, { ok: true, clients, mesas: listDiskMesaCodes().length });
    }

    if (pathname === "/api/mesas" && method === "POST") {
      const body = await readJsonBody(req);
      const password = String(body.password || "").trim();
      if (password.length < 4) {
        return sendJson(res, 400, { error: "A senha do Mestre deve ter pelo menos 4 caracteres." });
      }
      if (password.length > 64) {
        return sendJson(res, 400, { error: "A senha deve ter no máximo 64 caracteres." });
      }
      const totalMesas = pruneIdleMesasIfNeeded();
      if (totalMesas >= MAX_MESAS) {
        return sendJson(res, 503, { error: "Limite máximo de mesas ativas atingido no servidor." });
      }
      const nome = String(body.nome || "").replace(/<[^>]*>/g, "").trim().slice(0, 40);
      const mesa = createMesaRecord({ nome, password });
      const authMap = getAuthMesasMap(req);
      authMap[mesa.code] = Date.now() + 7 * 24 * 3600 * 1000;
      return sendJson(
        res,
        201,
        { ok: true, mesa: { code: mesa.code, nome: mesa.nome, createdAt: mesa.createdAt } },
        { "Set-Cookie": buildMestreCookie(req, authMap) }
      );
    }

    if (pathname === "/api/mesas/check" && method === "GET") {
      const mesa = resolveMesa(req, res, query);
      if (!mesa) return;
      const chars = Object.values(mesa.chars);
      const livres = chars.filter(c => !(c.claim && c.claim.playerName)).length;
      return sendJson(res, 200, {
        ok: true,
        exists: true,
        code: mesa.code,
        nome: mesa.nome,
        livres,
        total: chars.length
      });
    }

    if (pathname === "/api/state" && method === "GET") {
      const mesa = resolveMesa(req, res, query);
      if (!mesa) return;
      return sendJson(res, 200, getPublicPayload(mesa, isMestre(req, mesa.code)));
    }

    if (pathname === "/api/stream" && method === "GET") {
      const mesa = resolveMesa(req, res, query);
      if (!mesa) return;
      const client = { res, isMaster: isMestre(req, mesa.code) };
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no"
      });
      res.write(`event: state\ndata: ${JSON.stringify(getPublicPayload(mesa, client.isMaster))}\n\n`);
      mesa.sseClients.add(client);
      req.on("close", () => mesa.sseClients.delete(client));
      return;
    }

    if (pathname === "/api/roll" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const charId = String(body.charId || "");
      const clientId = String(body.clientId || "").trim();
      const pj = PJ_BY_ID[charId];
      if (!pj) return sendJson(res, 404, { error: "Personagem inexistente." });
      const target = mesa.chars[charId];
      const mestre = isMestre(req, mesa.code);
      if (!mestre) {
        if (!target.claim) return sendJson(res, 403, { error: "Assuma o personagem para registrar na mesa." });
        if (target.claim.clientId !== clientId) return sendJson(res, 403, { error: `${target.nome} está controlado por ${target.claim.playerName}.` });
      }
      const pName = target.claim?.playerName || (mestre ? "Mestre" : "Jogador");
      let stateChanged = false;
      if (body.kind === "inic" && mesa.combate?.ativo) {
        const grp = body.tone === "ok" ? "antes" : "depois";
        const nota = String(body.detail || "").replace(/<[^>]*>/g, "").slice(0, 60);
        const existing = mesa.combate.entries.find(e => e.id === charId);
        if (existing) {
          existing.grupo = grp;
          existing.nota = nota;
        } else {
          mesa.combate.entries.push({ id: charId, nome: target.nome, grupo: grp, acted: false, isMonstro: false, nota });
        }
        const rank = { antes: 0, monstros: 1, depois: 2 };
        mesa.combate.entries.sort((a, b) => (rank[a.grupo] ?? 9) - (rank[b.grupo] ?? 9));
        stateChanged = true;
      }
      if (body.promptId && mesa.prompt && mesa.prompt.id === String(body.promptId)) {
        if (!mesa.prompt.responded || typeof mesa.prompt.responded !== "object") mesa.prompt.responded = {};
        mesa.prompt.responded[charId] = {
          nome: target.nome,
          ok: body.tone === "ok",
          tone: String(body.tone || ""),
          val: String(body.promptVal || body.title || "").replace(/<[^>]*>/g, "").slice(0, 80),
          ts: Date.now()
        };
        stateChanged = true;
      }
      if (stateChanged) {
        persistMesa(mesa);
        broadcastState(mesa);
      }
      const isBlind = Boolean(body.blindToPlayer) && !mestre;
      if (isBlind) {
        appendFeed(mesa, {
          kind: body.kind || "check",
          charId,
          charName: target.nome,
          playerName: pName,
          title: `Oculto: ${String(body.title || "").trim()}`,
          detail: String(body.detail || ""),
          tone: body.tone || "",
          secret: true,
          senderClientId: clientId
        });
        const pubNotice = appendFeed(mesa, {
          kind: body.kind || "check",
          charId,
          charName: target.nome,
          playerName: pName,
          title: String(body.publicTitle || `${String(body.title || "").split(":")[0]} (teste secreto)`),
          detail: "Resultado enviado às cegas ao Escudo do Mestre.",
          tone: "",
          secret: false,
          senderClientId: clientId
        });
        return sendJson(res, 200, { ok: true, blinded: true, event: pubNotice });
      }
      const evt = appendFeed(mesa, {
        kind: body.kind || "check",
        charId,
        charName: target.nome,
        playerName: pName,
        title: String(body.title || ""),
        detail: String(body.detail || ""),
        tone: body.tone || "",
        secret: Boolean(body.secret && mestre),
        senderClientId: clientId
      });
      return sendJson(res, 200, { ok: true, blinded: false, event: evt });
    }

    if (pathname === "/api/heal" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const fromId = String(body.fromCharId || "");
      const toId = String(body.toCharId || "");
      const clientId = String(body.clientId || "").trim();
      const toPj = PJ_BY_ID[toId];
      if (!toPj) return sendJson(res, 404, { error: "Personagem destinatário inválido." });
      const mestre = isMestre(req, mesa.code);
      const ownerOk = fromId && mesa.chars[fromId]?.claim?.clientId === clientId;
      const selfOk = mesa.chars[toId]?.claim?.clientId === clientId;
      if (!mestre && !ownerOk && !selfOk) {
        return sendJson(res, 403, { error: "Somente o dono da ficha ativa ou o Mestre pode aplicar cura." });
      }
      const amount = Math.max(1, Math.min(200, Math.trunc(Number(body.amount) || 0)));
      const target = mesa.chars[toId];
      const before = target.state.pvAtual;
      target.state.pvAtual = Math.min(toPj.pv.total, before + amount);
      target.state.savedAt = Date.now();
      target.srvVer = (target.srvVer || 0) + 1;
      target.summary = calcCharSummary(toPj, target.state);
      target.updatedAt = Date.now();
      const actor = mestre ? "Mestre" : (mesa.chars[fromId]?.nome || target.claim?.playerName || "Grupo");
      const evt = appendFeed(mesa, {
        kind: "hp",
        charId: toId,
        charName: target.nome,
        playerName: actor,
        title: `Curado +${amount} PV → ${target.state.pvAtual}/${toPj.pv.total}`,
        detail: `${String(body.sourceName || "Cura aplicada").replace(/<[^>]*>/g, "").slice(0, 100)} (${before} → ${target.state.pvAtual})`,
        tone: "ok",
        secret: false,
        senderClientId: clientId || "mestre"
      }, false);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, char: target, event: evt, revision: mesa.revision });
    }

    if (pathname === "/api/combate/acted" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const charId = String(body.charId || body.id || "");
      const clientId = String(body.clientId || "").trim();
      const mestre = isMestre(req, mesa.code);
      if (!mestre && mesa.chars[charId]?.claim?.clientId !== clientId) {
        return sendJson(res, 403, { error: "Sem permissão para alterar turno deste combatente." });
      }
      const entry = mesa.combate.entries.find(e => e.id === charId);
      if (!entry) return sendJson(res, 404, { error: "Combatente não listado na rodada." });
      entry.acted = body.acted === undefined ? !entry.acted : Boolean(body.acted);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, combate: mesa.combate });
    }

    if (pathname === "/api/notes" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const clientId = String(body.clientId || "").trim();
      const mestre = isMestre(req, mesa.code);
      const claimedChar = clientId ? Object.values(mesa.chars).find(c => c.claim && c.claim.clientId === clientId) : null;
      if (!mestre && !claimedChar) {
        return sendJson(res, 403, { error: "Assuma um personagem para escrever nas descobertas da mesa." });
      }
      const action = String(body.action || "add");
      if (action === "clear") {
        if (!mestre) return sendJson(res, 403, { error: "Somente o Mestre pode limpar o quadro." });
        mesa.notasMesa = [];
      } else if (action === "delete") {
        const nid = String(body.id || "");
        const idx = mesa.notasMesa.findIndex(n => n.id === nid);
        if (idx >= 0) {
          const item = mesa.notasMesa[idx];
          if (!mestre && (!claimedChar || item.charId !== claimedChar.id)) {
            return sendJson(res, 403, { error: "Sem permissão para remover esta anotação." });
          }
          mesa.notasMesa.splice(idx, 1);
        }
      } else if (action === "pin") {
        if (!mestre) return sendJson(res, 403, { error: "Somente o Mestre pode fixar descobertas." });
        const item = mesa.notasMesa.find(n => n.id === String(body.id || ""));
        if (item) item.pinned = !item.pinned;
      } else {
        const note = sanitizeNotaMesa({
          author: mestre ? "Mestre" : `${claimedChar.nome} (${claimedChar.claim.playerName})`,
          charId: mestre ? "" : claimedChar.id,
          isMestre: mestre,
          pinned: Boolean(mestre && body.pinned),
          text: body.text
        });
        if (!note.text) return sendJson(res, 400, { error: "Digite uma anotação." });
        mesa.notasMesa.unshift(note);
        if (mesa.notasMesa.length > 30) mesa.notasMesa.length = 30;
      }
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, notasMesa: mesa.notasMesa, revision: mesa.revision });
    }

    if (pathname === "/api/claim" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const charId = String(body.charId || "");
      const clientId = String(body.clientId || "").trim();
      const playerName = String(body.playerName || "").trim().slice(0, 24);
      const pj = PJ_BY_ID[charId];
      if (!pj) return sendJson(res, 404, { error: "Personagem inexistente." });
      if (clientId.length < 8 || clientId.length > 80) return sendJson(res, 400, { error: "Identificador de sessão inválido." });
      if (!playerName) return sendJson(res, 400, { error: "Informe seu nome para assumir o personagem." });

      const target = mesa.chars[charId];
      if (target.claim && target.claim.clientId !== clientId) {
        return sendJson(res, 409, {
          error: `${target.nome} já está sob controle de ${target.claim.playerName}.`,
          code: "CHAR_TAKEN",
          claim: target.claim
        });
      }

      const prevOwned = Object.values(mesa.chars).find(c => c.claim && c.claim.clientId === clientId && c.id !== charId);
      if (prevOwned) {
        if (!body.switchCharacter) {
          return sendJson(res, 409, {
            error: `Você já controla ${prevOwned.nome}. Libere antes ou confirme a troca.`,
            code: "ALREADY_CLAIMED",
            currentCharId: prevOwned.id,
            currentCharName: prevOwned.nome
          });
        }
        prevOwned.claim = null;
        prevOwned.updatedAt = Date.now();
      }

      target.claim = { clientId, playerName, claimedAt: Date.now() };
      target.updatedAt = Date.now();
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, char: target, revision: mesa.revision });
    }

    if (pathname === "/api/release" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const charId = String(body.charId || "");
      const clientId = String(body.clientId || "").trim();
      const target = mesa.chars[charId];
      if (!target) return sendJson(res, 404, { error: "Personagem inexistente." });

      if (target.claim && target.claim.clientId !== clientId && !isMestre(req, mesa.code)) {
        return sendJson(res, 403, { error: `Somente ${target.claim.playerName} ou o Mestre pode liberar este personagem.` });
      }
      target.claim = null;
      target.updatedAt = Date.now();
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, revision: mesa.revision });
    }

    if (pathname.startsWith("/api/sheet/") && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const charId = pathname.slice("/api/sheet/".length);
      const pj = PJ_BY_ID[charId];
      if (!pj) return sendJson(res, 404, { error: "Personagem inexistente." });

      const clientId = String(body.clientId || "").trim();
      const target = mesa.chars[charId];
      const mestre = isMestre(req, mesa.code);

      if (!mestre) {
        if (!target.claim) {
          return sendJson(res, 403, { error: "Assuma este personagem na tela de seleção para editar.", code: "NOT_CLAIMED" });
        }
        if (target.claim.clientId !== clientId) {
          return sendJson(res, 403, { error: `${target.nome} está controlado por ${target.claim.playerName}.`, code: "NOT_OWNER", claim: target.claim });
        }
      }

      target.state = sanitizeIncomingState(pj, target.state, body.state || {});
      target.summary = calcCharSummary(pj, target.state);
      target.updatedAt = Date.now();
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, char: target, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/session" && method === "GET") {
      const raw = query.get("mesa") || req.headers["x-mesa-code"] || "";
      const m = raw ? getMesa(raw) : null;
      return sendJson(res, 200, {
        authenticated: Boolean(m && isMestre(req, m.code)),
        mesa: m ? { code: m.code, nome: m.nome } : null
      });
    }

    if (pathname === "/api/mestre/login" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const pass = String(body.password || "").trim();
      if (!verifyPassword(pass, mesa.passSalt, mesa.passHash)) {
        return sendJson(res, 401, { error: "Senha incorreta." });
      }
      const authMap = getAuthMesasMap(req);
      authMap[mesa.code] = Date.now() + 7 * 24 * 3600 * 1000;
      return sendJson(
        res,
        200,
        { ok: true, mesa: { code: mesa.code, nome: mesa.nome } },
        { "Set-Cookie": buildMestreCookie(req, authMap) }
      );
    }

    if (pathname === "/api/mestre/logout" && method === "POST") {
      const body = await readJsonBody(req);
      const raw = query.get("mesa") || req.headers["x-mesa-code"] || body?.mesa || "";
      const code = normalizeMesaCode(raw);
      const authMap = getAuthMesasMap(req);
      if (code) delete authMap[code];
      else Object.keys(authMap).forEach(k => { delete authMap[k]; });
      return sendJson(res, 200, { ok: true }, { "Set-Cookie": buildMestreCookie(req, authMap) });
    }

    if (pathname === "/api/mestre/escudo" && method === "GET") {
      const mesa = resolveMesa(req, res, query);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      return serveFile(res, ESCUDO_PRIVATE_PATH, true);
    }

    if (pathname.startsWith("/api/mestre/char/") && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const charId = pathname.slice("/api/mestre/char/".length);
      const pj = PJ_BY_ID[charId];
      if (!pj) return sendJson(res, 404, { error: "Personagem inexistente." });
      const target = mesa.chars[charId];

      if (body.action === "release") {
        target.claim = null;
      } else if (body.action === "reset") {
        target.state = defaultCharState(pj);
        target.summary = calcCharSummary(pj, target.state);
      } else if (body.action === "pv") {
        const delta = Math.trunc(Number(body.delta) || 0);
        target.state.pvAtual = Math.max(-20, Math.min(pj.pv.total, target.state.pvAtual + delta));
        target.state.savedAt = Date.now();
        target.summary = calcCharSummary(pj, target.state);
      } else if (body.action === "setPv") {
        const val = Math.trunc(Number(body.pvAtual));
        if (Number.isFinite(val)) {
          target.state.pvAtual = Math.max(-20, Math.min(pj.pv.total, val));
          target.state.savedAt = Date.now();
          target.summary = calcCharSummary(pj, target.state);
        }
      } else {
        return sendJson(res, 400, { error: "Ação inválida." });
      }
      target.srvVer = (target.srvVer || 0) + 1;
      target.updatedAt = Date.now();
      let feedEv = null;
      if (body.action === "pv" || body.action === "setPv") {
        feedEv = {
          kind: "hp",
          charId,
          charName: target.nome,
          playerName: "Mestre",
          title: `PV ajustado p/ ${target.state.pvAtual}/${pj.pv.total}`,
          detail: body.action === "pv" ? `Ajuste rápido pelo Escudo (${Number(body.delta) > 0 ? "+" : ""}${Math.trunc(Number(body.delta) || 0)} PV)` : "Valor definido no Escudo",
          tone: target.state.pvAtual <= 0 ? "fail" : Number(body.delta) > 0 ? "ok" : "",
          secret: false,
          senderClientId: "mestre"
        };
      }
      if (feedEv) appendFeed(mesa, feedEv, false);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, char: target, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/roll" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const evt = appendFeed(mesa, {
        kind: "mestre",
        charId: "",
        charName: "Mestre",
        playerName: body.secret ? "Escudo (Secreto)" : "Escudo",
        title: String(body.title || "Rolagem do Mestre"),
        detail: String(body.detail || ""),
        tone: body.tone || "",
        secret: Boolean(body.secret),
        senderClientId: "mestre"
      });
      return sendJson(res, 200, { ok: true, event: evt });
    }

    if (pathname === "/api/mestre/feed/clear" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      mesa.feed = [];
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/rewards/clear" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      mesa.rewards = {};
      persistMesa(mesa);
      broadcastState(mesa, true);
      return sendJson(res, 200, { ok: true, rewards: mesa.rewards, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/escudo-state" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      if (body.reset) {
        mesa.escudo = defaultEscudoState();
        mesa.rewards = {};
      } else if (body.escudo && typeof body.escudo === "object") {
        const cur = mesa.escudo || defaultEscudoState();
        const inc = body.escudo;
        const allowedKeys = ["aba", "area", "vis", "rito", "estado", "camadas", "ponte", "gema", "retirar", "encontros"];
        allowedKeys.forEach(k => {
          if (inc[k] !== undefined) cur[k] = inc[k];
        });
        cur.est = 2;
        mesa.escudo = cur;
      }
      persistMesa(mesa);
      broadcastState(mesa, true);
      return sendJson(res, 200, { ok: true, escudo: mesa.escudo, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/combate" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const act = String(body.action || "");
      const rank = { antes: 0, monstros: 1, depois: 2 };
      const sortEntries = () => {
        mesa.combate.entries.sort((a, b) => (rank[a.grupo] ?? 9) - (rank[b.grupo] ?? 9));
      };
      if (act === "start") {
        const enemyLabel = String(body.enemyLabel || "Inimigos").replace(/<[^>]*>/g, "").slice(0, 40) || "Inimigos";
        const keep = body.keepPjs ? mesa.combate.entries.filter(e => !e.isMonstro).map(e => ({ ...e, acted: false })) : [];
        keep.push({ id: "monstros", nome: enemyLabel, grupo: "monstros", acted: false, isMonstro: true, nota: "" });
        mesa.combate = { ativo: true, rodada: 1, entries: keep };
        sortEntries();
        appendFeed(mesa, {
          kind: "inic", charId: "", charName: "Combate", playerName: "Mestre",
          title: `Encontro iniciado — Rodada 1`, detail: "Role Iniciativa (1d20 ≤ maior DES/SAB) para entrar na ordem.",
          tone: "crit", secret: false, senderClientId: "mestre"
        }, false);
      } else if (act === "nextRound") {
        if (!mesa.combate.ativo) mesa.combate.ativo = true;
        mesa.combate.rodada += 1;
        mesa.combate.entries.forEach(e => { e.acted = false; });
        appendFeed(mesa, {
          kind: "inic", charId: "", charName: "Combate", playerName: "Mestre",
          title: `Rodada ${mesa.combate.rodada} iniciada`, detail: "Turnos reiniciados.",
          tone: "", secret: false, senderClientId: "mestre"
        }, false);
      } else if (act === "end") {
        mesa.combate = { ativo: false, rodada: 1, entries: [] };
        appendFeed(mesa, {
          kind: "inic", charId: "", charName: "Combate", playerName: "Mestre",
          title: "Encontro encerrado", detail: "", tone: "ok", secret: false, senderClientId: "mestre"
        }, false);
      } else if (act === "toggleActed") {
        const ent = mesa.combate.entries.find(e => e.id === String(body.id || ""));
        if (ent) ent.acted = !ent.acted;
      } else if (act === "setGrupo") {
        const ent = mesa.combate.entries.find(e => e.id === String(body.id || ""));
        if (ent && ["antes", "monstros", "depois"].includes(String(body.grupo))) {
          ent.grupo = String(body.grupo);
          sortEntries();
        }
      } else if (act === "addEntry") {
        const nome = String(body.nome || "").replace(/<[^>]*>/g, "").trim().slice(0, 48);
        if (nome && mesa.combate.entries.length < 24) {
          mesa.combate.ativo = true;
          mesa.combate.entries.push({
            id: String(body.id || crypto.randomUUID()).slice(0, 48),
            nome,
            grupo: ["antes", "monstros", "depois"].includes(String(body.grupo)) ? String(body.grupo) : "antes",
            acted: false,
            isMonstro: Boolean(body.isMonstro),
            nota: String(body.nota || "").replace(/<[^>]*>/g, "").slice(0, 60)
          });
          sortEntries();
        }
      } else if (act === "removeEntry") {
        mesa.combate.entries = mesa.combate.entries.filter(e => e.id !== String(body.id || ""));
      }
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, combate: mesa.combate, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/prompt" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      if (body.clear) {
        mesa.prompt = null;
      } else {
        const key = String(body.key || "JPD").slice(0, 24);
        const kind = ["jp", "attr", "inic"].includes(String(body.kind)) ? String(body.kind) : "jp";
        const label = String(body.label || `Pedido do Mestre: ${key}`).replace(/<[^>]*>/g, "").slice(0, 80);
        mesa.prompt = { id: crypto.randomUUID(), kind, key, label, createdAt: Date.now(), responded: {} };
        appendFeed(mesa, {
          kind: "check", charId: "", charName: "Mesa", playerName: "Mestre",
          title: `Pediu rolagem: ${label}`, detail: "Botão rápido exibido nas fichas dos jogadores.",
          tone: "", secret: false, senderClientId: "mestre"
        }, false);
      }
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, prompt: mesa.prompt, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/xp" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const rawRecs = Array.isArray(body.recipients) ? body.recipients : [];
      const recs = [...new Set(rawRecs.map(String).filter(id => Boolean(PJ_BY_ID[id])))];
      if (!recs.length) return sendJson(res, 400, { error: "Selecione pelo menos um personagem." });
      const totXp = Math.max(1, Math.min(100000, Math.trunc(Number(body.xp) || 0)));
      const mode = body.mode === "each" ? "each" : "split";
      const shares = recs.map((cid, idx) => mode === "each" ? totXp : (Math.floor(totXp / recs.length) + (idx < (totXp % recs.length) ? 1 : 0)));
      recs.forEach((cid, idx) => {
        const ch = mesa.chars[cid];
        const pj = PJ_BY_ID[cid];
        ch.state.xpAtual = Math.max(0, (Number(ch.state.xpAtual) || 0) + shares[idx]);
        ch.state.savedAt = Date.now();
        ch.srvVer = (ch.srvVer || 0) + 1;
        ch.summary = calcCharSummary(pj, ch.state);
        ch.updatedAt = Date.now();
      });
      const recNames = recs.map((cid, idx) => `${mesa.chars[cid].nome} (+${shares[idx]})`).join(" · ");
      const evt = appendFeed(mesa, {
        kind: "item",
        charId: recs.length === 1 ? recs[0] : "",
        charName: recs.length === 1 ? mesa.chars[recs[0]].nome : `Grupo (${recs.length} PJs)`,
        playerName: "Mestre",
        title: `XP concedido: ${mode === "each" ? totXp + " XP/PJ" : totXp + " XP total"}`,
        detail: `${recNames}${body.label ? " · " + String(body.label).slice(0, 60) : ""}`,
        tone: "ok", secret: false, senderClientId: "mestre"
      }, false);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, event: evt, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/rest" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const kind = body.kind === "curto" ? "curto" : "completo";
      const rawRecs = Array.isArray(body.recipients) ? body.recipients : [];
      const recs = rawRecs.length
        ? [...new Set(rawRecs.map(String).filter(id => Boolean(PJ_BY_ID[id])))]
        : Object.values(mesa.chars).filter(c => c.claim?.playerName).map(c => c.id);
      const targets = recs.length ? recs : Object.keys(PJ_BY_ID);
      targets.forEach(cid => {
        const ch = mesa.chars[cid];
        const pj = PJ_BY_ID[cid];
        if (kind === "completo") {
          Object.keys(ch.state.slotsGastos || {}).forEach(k => { ch.state.slotsGastos[k] = 0; });
          Object.keys(ch.state.habUsos || {}).forEach(k => { ch.state.habUsos[k] = 0; });
          (ch.state.equipamentos || []).forEach(it => { if (it.usesPerDay) it.gastosHoje = 0; });
          ch.state.apararUsado = false;
          ch.state.heroicaUsada = false;
          ch.state.heroicaAtiva = false;
          ch.state.pvAtual = pj.pv.total;
        } else {
          const heal = Math.max(1, 1 + (pj.atributos?.CON?.mod || 0));
          ch.state.pvAtual = Math.min(pj.pv.total, ch.state.pvAtual + heal);
        }
        ch.state.savedAt = Date.now();
        ch.srvVer = (ch.srvVer || 0) + 1;
        ch.summary = calcCharSummary(pj, ch.state);
        ch.updatedAt = Date.now();
      });
      const evt = appendFeed(mesa, {
        kind: "spell",
        charId: "",
        charName: `Grupo (${targets.length} PJs)`,
        playerName: "Mestre",
        title: kind === "completo" ? "Descanso Completo concedido" : "Descanso Curto concedido",
        detail: kind === "completo" ? "PV cheio, magias, usos diários e relíquias 1×/dia restaurados." : "Recuperação rápida de PV aplicada.",
        tone: "ok", secret: false, senderClientId: "mestre"
      }, false);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, event: evt, revision: mesa.revision });
    }

    if (pathname === "/api/mestre/group-pv" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const rawRecs = Array.isArray(body.recipients) ? body.recipients : [];
      const recs = [...new Set(rawRecs.map(String).filter(id => Boolean(PJ_BY_ID[id])))];
      if (!recs.length) return sendJson(res, 400, { error: "Selecione pelo menos um personagem." });
      const delta = Math.trunc(Number(body.delta) || 0);
      if (!delta) return sendJson(res, 400, { error: "Informe um valor de dano/cura." });
      const halfSet = new Set(Array.isArray(body.halfIds) ? body.halfIds.map(String) : []);
      const detParts = [];
      recs.forEach(cid => {
        const ch = mesa.chars[cid];
        const pj = PJ_BY_ID[cid];
        const d = halfSet.has(cid)
          ? (delta < 0 ? -Math.floor(Math.abs(delta) / 2) : Math.floor(delta / 2))
          : delta;
        ch.state.pvAtual = Math.max(-20, Math.min(pj.pv.total, ch.state.pvAtual + d));
        ch.state.savedAt = Date.now();
        ch.srvVer = (ch.srvVer || 0) + 1;
        ch.summary = calcCharSummary(pj, ch.state);
        ch.updatedAt = Date.now();
        detParts.push(`${ch.nome} (${d > 0 ? "+" : ""}${d} → ${ch.state.pvAtual}/${pj.pv.total})`);
      });
      const evt = appendFeed(mesa, {
        kind: "hp",
        charId: recs.length === 1 ? recs[0] : "",
        charName: recs.length === 1 ? mesa.chars[recs[0]].nome : `Grupo (${recs.length} PJs)`,
        playerName: "Mestre",
        title: `${delta < 0 ? "Dano em grupo" : "Cura em grupo"} (${delta > 0 ? "+" : ""}${delta} PV)`,
        detail: `${body.source ? String(body.source).slice(0, 60) + ": " : ""}${detParts.join(" · ")}`,
        tone: delta < 0 ? "fail" : "ok",
        secret: false,
        senderClientId: "mestre"
      }, false);
      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, event: evt, revision: mesa.revision });
    }

    const shareVal = (tot, n, idx) => Math.floor(tot / n) + (idx < (tot % n) ? 1 : 0);
    const fmtCoins = ({ po = 0, pp = 0, pc = 0 }) => {
      const p = [];
      if (po) p.push(`${po} PO`);
      if (pp) p.push(`${pp} PP`);
      if (pc) p.push(`${pc} PC`);
      return p.join(" + ");
    };

    if (pathname === "/api/mestre/award" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      if (!isMestre(req, mesa.code)) return sendJson(res, 401, { error: "Autenticação do Mestre necessária." });
      const rawItem = body.item && String(body.item.nome || "").trim() ? sanitizeEquipItem(body.item) : null;
      const totQtd = rawItem ? Math.max(1, Math.trunc(Number(rawItem.qtd) || 1)) : 0;

      let allocs = [];
      if (body.mode === "custom" && Array.isArray(body.distributions)) {
        const seen = new Set();
        for (const d of body.distributions) {
          const cid = String(d?.charId || d?.toCharId || "");
          if (!PJ_BY_ID[cid] || seen.has(cid)) continue;
          const po = Math.max(0, Math.trunc(Number(d.po) || 0));
          const pp = Math.max(0, Math.trunc(Number(d.pp) || 0));
          const pc = Math.max(0, Math.trunc(Number(d.pc) || 0));
          if (po + pp + pc > 0) {
            seen.add(cid);
            allocs.push({ cid, po, pp, pc, itemShare: null });
          }
        }
        if (!allocs.length) return sendJson(res, 400, { error: "Informe ao menos uma moeda para algum personagem." });
      } else {
        const rawRecs = Array.isArray(body.recipients) ? body.recipients : [];
        const recipients = [...new Set(rawRecs.map(x => String(x)).filter(id => Boolean(PJ_BY_ID[id])))];
        if (!recipients.length) return sendJson(res, 400, { error: "Selecione pelo menos um personagem." });
        const mode = body.mode === "split" && recipients.length > 1 ? "split" : "single";
        const targetIds = mode === "single" ? [recipients[0]] : recipients;
        const n = targetIds.length;
        const totPo = Math.max(0, Math.trunc(Number(body.po) || 0));
        const totPp = Math.max(0, Math.trunc(Number(body.pp) || 0));
        const totPc = Math.max(0, Math.trunc(Number(body.pc) || 0));
        if ((totPo + totPp + totPc) <= 0 && !rawItem) {
          return sendJson(res, 400, { error: "Informe moedas ou um item para entregar." });
        }
        allocs = targetIds.map((cid, idx) => {
          let itemShare = null;
          if (rawItem) {
            const q = mode === "split" ? (totQtd >= n ? shareVal(totQtd, n, idx) : (idx === 0 ? totQtd : 0)) : totQtd;
            if (q > 0) itemShare = { ...rawItem, qtd: q };
          }
          return {
            cid,
            po: mode === "split" ? shareVal(totPo, n, idx) : totPo,
            pp: mode === "split" ? shareVal(totPp, n, idx) : totPp,
            pc: mode === "split" ? shareVal(totPc, n, idx) : totPc,
            itemShare
          };
        });
      }

      let sumPo = 0, sumPp = 0, sumPc = 0;
      allocs.forEach(a => {
        sumPo += a.po; sumPp += a.pp; sumPc += a.pc;
        applyLootToChar(PJ_BY_ID[a.cid], mesa.chars[a.cid], {
          po: a.po, pp: a.pp, pc: a.pc, item: a.itemShare
        });
      });

      const parts = [];
      const cTxt = fmtCoins({ po: sumPo, pp: sumPp, pc: sumPc });
      if (cTxt) parts.push(cTxt);
      if (rawItem) parts.push(`${totQtd > 1 ? totQtd + "× " : ""}${rawItem.nome}`);
      const lootTxt = parts.join(" + ");
      const recNames = allocs.map(a => mesa.chars[a.cid].nome).join(", ");
      const recDetail = allocs.length > 1
        ? allocs.map(a => {
          const p = [];
          const cc = fmtCoins(a);
          if (cc) p.push(cc);
          if (a.itemShare) p.push(`${a.itemShare.qtd > 1 ? a.itemShare.qtd + "× " : ""}${a.itemShare.nome}`);
          return `${mesa.chars[a.cid].nome} (+${p.join(" + ")})`;
        }).join(" · ")
        : `Para ${recNames}`;
      const areaNote = String(body.areaName || "").trim();
      const rewardId = String(body.rewardId || "").trim().slice(0, 64);

      if (rewardId) {
        if (!Array.isArray(mesa.rewards[rewardId])) mesa.rewards[rewardId] = [];
        mesa.rewards[rewardId].unshift({
          ts: Date.now(),
          label: String(body.rewardLabel || lootTxt).slice(0, 120),
          to: recNames
        });
        if (mesa.rewards[rewardId].length > 10) mesa.rewards[rewardId].length = 10;
      }

      const evt = appendFeed(mesa, {
        kind: "item",
        charId: allocs.length === 1 ? allocs[0].cid : "",
        charName: allocs.length === 1 ? mesa.chars[allocs[0].cid].nome : `Grupo (${allocs.length} PJs)`,
        playerName: "Mestre",
        title: `Tesouro entregue: ${lootTxt}`,
        detail: `${recDetail}${areaNote ? " · Local: " + areaNote : ""}`,
        tone: "ok",
        secret: false,
        senderClientId: "mestre"
      }, false);

      persistMesa(mesa);
      broadcastState(mesa);
      return sendJson(res, 200, { ok: true, rewards: mesa.rewards, event: evt, revision: mesa.revision });
    }

    if (pathname === "/api/transfer" && method === "POST") {
      const body = await readJsonBody(req);
      const mesa = resolveMesa(req, res, query, body);
      if (!mesa) return;
      const fromId = String(body.fromCharId || "");
      const fromPj = PJ_BY_ID[fromId];
      if (!fromPj) return sendJson(res, 400, { error: "Personagem de origem inválido." });
      const fromChar = mesa.chars[fromId];
      const clientId = String(body.clientId || "").trim();
      const mestre = isMestre(req, mesa.code);
      if (!mestre) {
        if (!fromChar.claim || fromChar.claim.clientId !== clientId) {
          return sendJson(res, 403, { error: "Somente quem controla o personagem pode transferir itens.", code: "NOT_OWNER" });
        }
      }

      let descTxt = "";
      let detailTxt = "";
      const updatedChars = {};
      if (body.kind === "moedas") {
        let allocs = [];
        if (Array.isArray(body.distributions) && body.distributions.length) {
          const seen = new Set();
          for (const d of body.distributions) {
            const toId = String(d?.toCharId || d?.charId || "");
            if (!PJ_BY_ID[toId] || toId === fromId || seen.has(toId)) continue;
            const po = Math.max(0, Math.trunc(Number(d.po) || 0));
            const pp = Math.max(0, Math.trunc(Number(d.pp) || 0));
            const pc = Math.max(0, Math.trunc(Number(d.pc) || 0));
            if (po + pp + pc > 0) {
              seen.add(toId);
              allocs.push({ toId, po, pp, pc });
            }
          }
        } else {
          const rawTargets = Array.isArray(body.toCharIds) ? body.toCharIds : [body.toCharId];
          const targets = [...new Set(rawTargets.map(String).filter(id => PJ_BY_ID[id] && id !== fromId))];
          if (!targets.length) return sendJson(res, 400, { error: "Selecione pelo menos um destinatário válido." });
          const po = Math.max(0, Math.trunc(Number(body.po) || 0));
          const pp = Math.max(0, Math.trunc(Number(body.pp) || 0));
          const pc = Math.max(0, Math.trunc(Number(body.pc) || 0));
          const splitMode = body.mode === "split" && targets.length > 1;
          const usedTargets = splitMode ? targets : [targets[0]];
          const n = usedTargets.length;
          allocs = usedTargets.map((toId, idx) => ({
            toId,
            po: splitMode ? shareVal(po, n, idx) : po,
            pp: splitMode ? shareVal(pp, n, idx) : pp,
            pc: splitMode ? shareVal(pc, n, idx) : pc
          }));
        }

        const needPo = allocs.reduce((s, a) => s + a.po, 0);
        const needPp = allocs.reduce((s, a) => s + a.pp, 0);
        const needPc = allocs.reduce((s, a) => s + a.pc, 0);
        if (needPo + needPp + needPc <= 0) return sendJson(res, 400, { error: "Informe uma quantidade de moedas para entregar." });
        if (fromChar.state.moedas.po < needPo || fromChar.state.moedas.pp < needPp || fromChar.state.moedas.pc < needPc) {
          return sendJson(res, 400, { error: "Saldo de moedas insuficiente." });
        }

        fromChar.state.moedas.po -= needPo;
        fromChar.state.moedas.pp -= needPp;
        fromChar.state.moedas.pc -= needPc;
        fromChar.state.savedAt = Date.now();
        fromChar.summary = calcCharSummary(fromPj, fromChar.state);
        fromChar.updatedAt = Date.now();
        allocs.forEach(a => {
          applyLootToChar(PJ_BY_ID[a.toId], mesa.chars[a.toId], { po: a.po, pp: a.pp, pc: a.pc });
          updatedChars[a.toId] = mesa.chars[a.toId];
        });
        descTxt = fmtCoins({ po: needPo, pp: needPp, pc: needPc });
        const destLabel = allocs.length === 1 ? mesa.chars[allocs[0].toId].nome : `Grupo (${allocs.length} PJs)`;
        detailTxt = allocs.length > 1
          ? allocs.map(a => `${mesa.chars[a.toId].nome}: +${fmtCoins(a)}`).join(" · ")
          : `Transferência da mochila de ${fromChar.nome} para ${destLabel}`;
      } else {
        const toId = String(body.toCharId || "");
        const toPj = PJ_BY_ID[toId];
        if (!toPj || fromId === toId) return sendJson(res, 400, { error: "Personagem de destino inválido." });
        const toChar = mesa.chars[toId];
        const idx = Math.trunc(Number(body.itemIdx));
        const qty = Math.max(1, Math.trunc(Number(body.qtd) || 1));
        const srcIt = Array.isArray(fromChar.state.equipamentos) ? fromChar.state.equipamentos[idx] : null;
        if (!srcIt || (Number(srcIt.qtd) || 0) < qty) {
          return sendJson(res, 400, { error: "Item indisponível na quantidade informada." });
        }
        const clone = { ...srcIt, qtd: qty };
        srcIt.qtd = Math.max(0, (Number(srcIt.qtd) || 0) - qty);
        if (srcIt.qtd === 0 && srcIt.tipo !== "municao") {
          fromChar.state.equipamentos.splice(idx, 1);
        }
        fromChar.state.savedAt = Date.now();
        fromChar.summary = calcCharSummary(fromPj, fromChar.state);
        fromChar.updatedAt = Date.now();
        applyLootToChar(toPj, toChar, { item: clone });
        updatedChars[toId] = toChar;
        descTxt = `${qty > 1 ? qty + "× " : ""}${clone.nome}`;
        detailTxt = `Transferência da mochila de ${fromChar.nome} para ${toChar.nome}`;
      }

      const targetNames = Object.values(updatedChars).map(c => c.nome);
      const evt = appendFeed(mesa, {
        kind: "item",
        charId: fromId,
        charName: fromChar.nome,
        playerName: fromChar.claim?.playerName || (mestre ? "Mestre" : ""),
        title: `Entregou p/ ${targetNames.length > 1 ? `${targetNames.length} PJs` : targetNames[0]}: ${descTxt}`,
        detail: detailTxt,
        tone: "ok",
        secret: false,
        senderClientId: clientId || "mestre"
      }, false);

      persistMesa(mesa);
      broadcastState(mesa);
      const firstTo = Object.values(updatedChars)[0] || null;
      return sendJson(res, 200, { ok: true, fromChar, toChar: firstTo, updatedChars, event: evt, revision: mesa.revision });
    }

    // Protected Escudo HTML route (same public URL /escudo-mestre/index.html)
    if (method === "GET" && (pathname === "/escudo-mestre" || pathname === "/escudo-mestre/" || pathname === "/escudo-mestre/index.html")) {
      if (isMestre(req) && fs.existsSync(ESCUDO_PRIVATE_PATH)) {
        return serveFile(res, ESCUDO_PRIVATE_PATH, true);
      }
      return serveFile(res, path.join(ROOT, "escudo-mestre", "index.html"), true);
    }

    // Static file guard: block hidden files, .od, regras, markdown, node scripts
    if (
      method !== "GET" ||
      pathname.includes("..") ||
      pathname.startsWith("/.") ||
      pathname.startsWith("/regras") ||
      pathname.startsWith("/escudo-mestre/") ||
      pathname.endsWith(".md") ||
      pathname.endsWith(".mjs") ||
      pathname.endsWith(".py") ||
      pathname.endsWith(".json")
    ) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Acesso restrito");
      return;
    }

    let rel = pathname === "/" ? "/index.html" : pathname;
    if (rel === "/personagens" || rel === "/personagens/") rel = "/personagens/index.html";
    const resolved = path.resolve(ROOT, "." + rel);
    if (!resolved.startsWith(ROOT + path.sep)) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Acesso negado");
      return;
    }
    return serveFile(res, resolved);
  } catch (err) {
    if (err.message === "BODY_TOO_LARGE") return sendJson(res, 413, { error: "Corpo muito grande." });
    if (err.message === "INVALID_JSON") return sendJson(res, 400, { error: "JSON inválido." });
    console.error("[ERR]", err);
    return sendJson(res, 500, { error: "Erro interno do servidor." });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`ODDAY 2026 sync server listening at http://${HOST}:${PORT} (prefix /odd2026 also supported)`);
});
