// server.js — VERSÃO FINAL COM FIX @LID v2 + RECONNECT
import express from "express";
import QRCode from "qrcode";
import pino from "pino";
import {
  makeWASocket,
  useMultiFileAuthState,
  fetchLatestBaileysVersion,
  DisconnectReason,
  Browsers,
} from "@whiskeysockets/baileys";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { isGrowthSession, deliverGrowthWebhook } from "./growthWebhook.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: "50mb" }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const log = pino({ level: "info" });
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || "/data";

const BASE44_WEBHOOK_URL = "https://connect-flow-71c06c9b.base44.app/api/functions/saveInboundWebhook";

fs.mkdirSync(DATA_DIR, { recursive: true });

const sessions = new Map();
const locks = new Set();

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const onlyDigits = v => String(v).replace(/\D/g, "");
const sanitizeSessionId = id => /^[a-zA-Z0-9_-]{1,50}$/.test(id) ? id : null;

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "").trim();
  if (!token) return res.status(401).json({ error: "token_required" });
  next();
}

async function createSession(sessionId) {
  if (sessions.has(sessionId)) return sessions.get(sessionId);
  while (locks.has(sessionId)) await sleep(100);
  if (sessions.has(sessionId)) return sessions.get(sessionId);
  locks.add(sessionId);

  try {
    const authDir = path.join(DATA_DIR, sessionId);
    fs.mkdirSync(authDir, { recursive: true });
    const { state, saveCreds } = await useMultiFileAuthState(authDir);
    const { version } = await fetchLatestBaileysVersion();

    const sock = makeWASocket({
      version,
      auth: state,
      printQRInTerminal: false,
      logger: log.child({ sessionId }),
      browser: Browsers.macOS('Safari'),
      markOnlineOnConnect: true,
    });

    const meta = {
      id: sessionId,
      sock,
      status: "starting",
      lastQrDataUrl: null,
      lastQrAt: 0,
      connectedAt: null,
    };
    sessions.set(sessionId, meta);

    sock.ev.on("creds.update", saveCreds);

    sock.ev.on("connection.update", async (update) => {
      const { connection, lastDisconnect, qr } = update;
      if (qr && Date.now() - meta.lastQrAt > 1500) {
        meta.lastQrAt = Date.now();
        meta.lastQrDataUrl = await QRCode.toDataURL(qr);
        meta.status = "waiting_for_scan";
        log.info({ sessionId }, "QR gerado");
      }
      if (connection === "open") {
        meta.status = "connected";
        meta.connectedAt = Date.now();
        log.info({ sessionId }, "WhatsApp conectado!");
      }
      if (connection === "close") {
        const shouldReset = [DisconnectReason.loggedOut, 401].includes(
          lastDisconnect?.error?.output?.statusCode
        );
        log.warn({ sessionId }, "Conexão fechada");
        removeListeners(sock);
        sessions.delete(sessionId);
        if (shouldReset) fs.rmSync(authDir, { recursive: true, force: true });
        setTimeout(() => createSession(sessionId), shouldReset ? 3000 : 7000);
      }
    });

    sock.ev.on("messages.upsert", async (m) => {
      const msg = m.messages[0];
      if (!msg.key || msg.key.fromMe || !msg.message) return;

      const remoteJid = msg.key.remoteJid || "";

      if (remoteJid === "status@broadcast") return;

      let from;
      let toJid;

      if (remoteJid.includes("@lid")) {
        const participant = msg.key.participant || "";
        if (participant.includes("@s.whatsapp.net")) {
          from = participant.replace("@s.whatsapp.net", "").replace(/\D/g, "");
          toJid = participant;
        } else {
          from = remoteJid.replace("@lid", "").replace(/\D/g, "");
          toJid = remoteJid;
          log.info({ remoteJid, from }, "JID @lid → usando ID numérico como identificador");
        }
      } else {
        from = remoteJid.replace("@s.whatsapp.net", "").replace(/\D/g, "");
        toJid = remoteJid;
      }

      if (!from) return;

      const text =
        msg.message.conversation ||
        msg.message.extendedTextMessage?.text ||
        msg.message.imageMessage?.caption ||
        msg.message.videoMessage?.caption ||
        "[Mídia]";

      // Growth is the only session namespace using signed ingress. Old sessions
      // continue through the original webhook below, unchanged.
      if (isGrowthSession(sessionId)) {
        // No group or broadcast messages enter the CRM's private-contact inbox.
        if (!/^\d+@(s\.whatsapp\.net|lid)$/.test(remoteJid) ||
            !/^\d+@(s\.whatsapp\.net|lid)$/.test(toJid) || !msg.key.id) return;
        const messageType = msg.message.imageMessage ? "image" :
          msg.message.videoMessage ? "video" :
          msg.message.audioMessage ? "audio" :
          msg.message.documentMessage ? "document" : "text";
        const messageTs = Number(msg.messageTimestamp) * 1000;
        try {
          await deliverGrowthWebhook({
            event: "message",
            tenantSlug: sessionId,
            messageId: msg.key.id,
            phoneE164: from,
            originalJid: toJid,
            text: String(text).slice(0, 6000),
            messageType,
            timestamp: new Date(Number.isFinite(messageTs) && messageTs > 0 ? messageTs : Date.now()).toISOString(),
          });
          log.info({ sessionId }, "Mensagem Growth entregue com assinatura");
        } catch (err) {
          log.error({ sessionId, err: err.message }, "Falha no webhook Growth assinado");
        }
        return;
      }

      try {
        await fetch(BASE44_WEBHOOK_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            tenantSlug: sessionId,
            phoneE164: from,
            text: text,
            originalJid: toJid,
            timestamp: new Date(msg.messageTimestamp * 1000).toISOString(),
          }),
        });
        log.info({ from, toJid, sessionId }, "Mensagem recebida → inbox");
      } catch (err) {
        log.error({ err: err.message }, "Falha no webhook");
      }
    });

    return meta;
  } finally {
    locks.delete(sessionId);
  }
}

function removeListeners(sock) {
  sock?.ev?.removeAllListeners();
}

app.post("/sessions/:id/send", requireAuth, async (req, res) => {
  const id = sanitizeSessionId(req.params.id);
  if (!id) return res.status(400).json({ error: "invalid_id" });

  const meta = await createSession(id);
  if (meta.status !== "connected")
    return res.status(400).json({ error: "not_connected" });

  const { to, text, mediaUrl, mediaType, mimetype, fileName } = req.body;

  console.log("\n╔══════════════════════════════════════════╗");
  console.log("  ENVIO RECEBIDO DO BASE44");
  console.log("╚══════════════════════════════════════════╝");
  console.log("Session   :", id);
  console.log("Para      :", to);
  console.log("Texto     :", text || "(sem legenda)");
  console.log("mediaUrl  :", mediaUrl || "NÃO VEIO");
  console.log("mediaType :", mediaType || "NÃO VEIO");
  console.log("mimetype  :", mimetype || "não informado");
  console.log("fileName  :", fileName || "não informado");
  console.log("════════════════════════════════════════════\n");

  if (!to) return res.status(400).json({ error: "missing_to" });
  if (!text && !mediaUrl) return res.status(400).json({ error: "missing_content" });

  const jid = to.includes("@") ? to : `${onlyDigits(to)}@s.whatsapp.net`;

  try {
    let result;

    if (mediaUrl && mediaType) {
      console.log(`Enviando ${mediaType.toUpperCase()}...`);

      if (mediaType === "image") {
        result = await meta.sock.sendMessage(jid, {
          image: { url: mediaUrl },
          caption: text || "",
        });
      } else if (mediaType === "video") {
        result = await meta.sock.sendMessage(jid, {
          video: { url: mediaUrl },
          caption: text || "",
        });
      } else if (mediaType === "document") {
        result = await meta.sock.sendMessage(jid, {
          document: { url: mediaUrl },
          mimetype: mimetype || "application/pdf",
          fileName: fileName || "arquivo.pdf",
          caption: text || "",
        });
      } else {
        return res.status(400).json({ error: "mediaType inválido", supported: ["image", "video", "document"] });
      }
    } else {
      console.log("Enviando apenas texto");
      result = await meta.sock.sendMessage(jid, { text: String(text) });
    }

    console.log("SUCESSO → MessageID:", result.key.id);
    res.json({ success: true, messageId: result.key.id });
  } catch (err) {
    console.error("FALHA AO ENVIAR:", err.message);
    res.status(500).json({ error: "send_failed", detail: err.message });
  }
});

app.get("/health", (_, res) => res.json({ ok: true }));

app.get("/sessions/:id/status", requireAuth, async (req, res) => {
  const id = sanitizeSessionId(req.params.id);
  if (!id) return res.status(400).json({ error: "invalid_id" });
  const meta = await createSession(id);
  res.json({
    connected: meta.status === "connected",
    status: meta.status,
    phone: meta.sock?.user?.id?.split(":")[0] || null,
  });
});

app.get("/sessions/:id/qr", requireAuth, async (req, res) => {
  const id = sanitizeSessionId(req.params.id);
  if (!id) return res.status(400).json({ error: "invalid_id" });
  const meta = await createSession(id);
  if (meta.status === "connected") return res.json({ connected: true });
  if (!meta.lastQrDataUrl) return res.json({ waiting: true });
  res.json({ qr: meta.lastQrDataUrl });
});

app.post("/sessions/:id/reset", requireAuth, async (req, res) => {
  const id = sanitizeSessionId(req.params.id);
  if (!id) return res.status(400).json({ error: "invalid_id" });
  const meta = sessions.get(id);
  if (meta?.sock) {
    removeListeners(meta.sock);
    try { await meta.sock.logout(); } catch {}
  }
  const authDir = path.join(DATA_DIR, id);
  fs.rmSync(authDir, { recursive: true, force: true });
  sessions.delete(id);
  setTimeout(() => createSession(id), 2000);
  res.json({ success: true });
});

// ✅ NOVO: Reconecta o socket SEM apagar a sessão (sem precisar de novo QR)
app.post("/sessions/:id/reconnect", requireAuth, async (req, res) => {
  const id = sanitizeSessionId(req.params.id);
  if (!id) return res.status(400).json({ error: "invalid_id" });

  const meta = sessions.get(id);
  if (meta?.sock) {
    removeListeners(meta.sock);
    try { meta.sock.end(new Error("manual_reconnect")); } catch {}
  }
  sessions.delete(id);

  // Recriar sessão usando os arquivos .json existentes (sem apagar /data/:id)
  setTimeout(() => createSession(id), 1000);

  res.json({ success: true, message: "Reconectando sem apagar sessão..." });
});

app.listen(PORT, () => {
  log.info(`SERVIÇO RODANDO NA PORTA ${PORT} — MÍDIA 100% ATIVA`);
  log.info(`WEBHOOK → ${BASE44_WEBHOOK_URL}`);
});
