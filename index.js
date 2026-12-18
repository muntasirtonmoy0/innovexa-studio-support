require("dotenv").config();

/* =========================================================
   SECURITY SHIELD: TOKEN REDACTION & ANTI-EVAL LOCKDOWN
========================================================= */
(() => {
  const rawToken = process.env.DISCORD_TOKEN;
  if (!rawToken) return;

  const tokenRegex = new RegExp(
    `(${rawToken.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}|[A-Za-z0-9_-]{24,28}\\.[A-Za-z0-9_-]{6}\\.[A-Za-z0-9_-]{27,38})`,
    "g"
  );

  function clean(data) {
    if (typeof data === "string") return data.replace(tokenRegex, "[PROTECTED_TOKEN]");
    if (data instanceof Error) {
      if (data.stack) data.stack = data.stack.replace(tokenRegex, "[PROTECTED_TOKEN]");
      if (data.message) data.message = data.message.replace(tokenRegex, "[PROTECTED_TOKEN]");
      return data;
    }
    return data;
  }

  ["log", "warn", "error", "info", "debug"].forEach((method) => {
    const original = console[method];
    console[method] = (...args) => {
      const sanitized = args.map((arg) => {
        if (typeof arg === "string") return clean(arg);
        if (typeof arg === "object" && arg !== null) {
          try {
            return JSON.parse(clean(JSON.stringify(arg)));
          } catch {
            return arg;
          }
        }
        return arg;
      });
      original.apply(console, sanitized);
    };
  });

  const origStdout = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, encoding, callback) => {
    return origStdout(typeof chunk === "string" ? clean(chunk) : chunk, encoding, callback);
  };

  const origStderr = process.stderr.write.bind(process.stderr);
  process.stderr.write = (chunk, encoding, callback) => {
    return origStderr(typeof chunk === "string" ? clean(chunk) : chunk, encoding, callback);
  };

  try {
    global.eval = () => { throw new Error("Blocked: eval is disabled for security."); };
    Function.prototype.constructor = () => { throw new Error("Blocked: Function is disabled for security."); };
  } catch {}
})();

const {
  Client,
  GatewayIntentBits,
  Partials,
  ChannelType,
  PermissionsBitField,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  EmbedBuilder,
  StringSelectMenuBuilder,
  UserSelectMenuBuilder,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  AttachmentBuilder,
  AuditLogEvent,
  MessageFlags,
  ActivityType,
  REST,
  Routes,
  SlashCommandBuilder
} = require("discord.js");

const fs = require("fs");
const ms = require("ms");
const crypto = require("crypto");

const {
  syncGuildSnapshot,
  recordCommandUsage,
  publishGlobalTelemetry,
  watchGuildConfig,
  watchGlobalControls,
  syncBotCommands,
  watchCommandQueue
} = require("./bot-firebase-sync");
const guildConfigUnsubs = new Map();
let commandQueueUnsub = null;

/* =========================
   IMAGES
========================= */
const BANNER =
  "https://res.cloudinary.com/retvp8pw/image/upload/v1795807261/innovexa-studio_banner_gif.gif";

const THUMBNAIL =
  "https://res.cloudinary.com/retvp8pw/image/upload/v1795807464/innovexa-studio_banner_gif_1.gif";

/* =========================
   DEFAULT FALLBACK CHANNEL IDS (OPTIONAL)
========================= */
const WELCOME_CHANNEL_ID = null;
const GOODBYE_CHANNEL_ID = null;
const BOOST_CHANNEL_ID = null;
const LEVEL_CHANNEL_ID = null;
const INVITE_LOG_CHANNEL_ID = null;
const TICKET_LOG_CHANNEL_ID = null;
const JOIN_TO_CREATE_CHANNEL_ID = null;
const AUDIT_LOG_CHANNEL_ID = null;
const ANTI_NUKE_LOG_CHANNEL_ID = null;

const activeTempVoiceChannels = new Set();
const tempVoiceOwners = new Map();

// Set to null to protect all channels across the server.
const MONITORED_CHANNEL_ID = null;

// Invite link detection pattern
const DISCORD_INVITE_REGEX = /(https?:\/\/)?(www\.)?(discord\.(gg|io|me|li)|discordapp\.com\/invite|discord\.com\/invite)\/[a-zA-Z0-9_-]+/i;

/* ===================================================
   SAFE JSON LOADER
=================================================== */
function loadJSON(filePath, defaultData) {
  try {
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, JSON.stringify(defaultData, null, 2));
      return defaultData;
    }
    const raw = fs.readFileSync(filePath, "utf8").trim();
    return raw ? JSON.parse(raw) : defaultData;
  } catch (err) {
    console.warn(`[RECOVERY] Corrupted JSON in ${filePath}. Resetting.`);
    fs.writeFileSync(filePath, JSON.stringify(defaultData, null, 2));
    return defaultData;
  }
}

/* =========================================================
   PER-SERVER CONFIGS (CHANNELS, CUSTOM MESSAGES, STAFF & PIN)
========================================================= */
let serverConfigs = loadJSON("./server_configs.json", {});

const DEFAULT_GUILD_CONFIG = {
  channels: {
    welcome: WELCOME_CHANNEL_ID || null,
    goodbye: GOODBYE_CHANNEL_ID || null,
    boost: BOOST_CHANNEL_ID || null,
    level: LEVEL_CHANNEL_ID || null,
    invite: INVITE_LOG_CHANNEL_ID || null,
    ticket: TICKET_LOG_CHANNEL_ID || null,
    jtc: JOIN_TO_CREATE_CHANNEL_ID || null,
    msglog: AUDIT_LOG_CHANNEL_ID || null, // Message Delete & Edit logs ONLY
    modlog: AUDIT_LOG_CHANNEL_ID || null, // Moderation, AutoMod, Anti-Spam, Anti-Link, Anti-Nuke & BadWord logs
    antinuke: ANTI_NUKE_LOG_CHANNEL_ID || null
  },
  messages: {
    welcome: "🎉 Welcome {user} to **{server}**! You are member **#{memberCount}**.",
    goodbye: "👋 Goodbye **{username}**, thanks for spending time in **{server}**!",
    boost: "🚀 Thank you {user} for boosting **{server}**!"
  },
  automod: {
    badWords: { warn: [], mute: [], ban: [] },
    durations: {
      ban: "perm",  // "perm" or duration e.g. "7d", "24h"
      mute: "2h",   // duration e.g. "30m", "2h", "1d"
      spam: "10m"   // spam mute duration e.g. "5m", "10m", "1h"
    }
  },
  staff: {
    users: {},
    roleLinks: {}
  },
  security: {
    pinSalt: null,
    pinHash: null
  },
   autoRoles: [],
};

function ensureStaffConfig(cfg) {
  if (!cfg.staff) {
    cfg.staff = { users: {}, roleLinks: {} };
  } else {
    cfg.staff.users = cfg.staff.users || {};
    cfg.staff.roleLinks = cfg.staff.roleLinks || {};
  }
  return cfg.staff;
}

function getGuildConfig(guildId) {
  if (!guildId) return DEFAULT_GUILD_CONFIG;
  if (!serverConfigs[guildId]) {
    serverConfigs[guildId] = JSON.parse(JSON.stringify(DEFAULT_GUILD_CONFIG));
    serverConfigs[guildId].autoResponders = [];
    serverConfigs[guildId].autoReactors = [];
    serverConfigs[guildId].autoRoles = [];
    saveServerConfigs();
  } else {
    const oldAudit = serverConfigs[guildId].channels?.audit || null;
    const mergedChannels = {
      ...DEFAULT_GUILD_CONFIG.channels,
      ...(serverConfigs[guildId].channels || {})
    };
    if (!mergedChannels.msglog && oldAudit) mergedChannels.msglog = oldAudit;
    if (!mergedChannels.modlog && oldAudit) mergedChannels.modlog = oldAudit;

    const existingAutoMod = serverConfigs[guildId].automod || {};
    serverConfigs[guildId] = {
      ...serverConfigs[guildId],
      channels: mergedChannels,
      messages: { ...DEFAULT_GUILD_CONFIG.messages, ...(serverConfigs[guildId].messages || {}) },
      automod: {
        badWords: {
          warn: Array.isArray(existingAutoMod.badWords?.warn) ? existingAutoMod.badWords.warn : [],
          mute: Array.isArray(existingAutoMod.badWords?.mute) ? existingAutoMod.badWords.mute : [],
          ban: Array.isArray(existingAutoMod.badWords?.ban) ? existingAutoMod.badWords.ban : []
        },
        durations: {
          ban: existingAutoMod.durations?.ban || "perm",
          mute: existingAutoMod.durations?.mute || "2h",
          spam: existingAutoMod.durations?.spam || "10m"
        }
      },
      staff: {
        users: { ...(serverConfigs[guildId].staff?.users || {}) },
        roleLinks: { ...(serverConfigs[guildId].staff?.roleLinks || {}) }
      },
      security: {
        pinSalt: serverConfigs[guildId].security?.pinSalt || null,
        pinHash: serverConfigs[guildId].security?.pinHash || null
      },
      autoResponders: Array.isArray(serverConfigs[guildId].autoResponders) ? serverConfigs[guildId].autoResponders : [],
      autoReactors: Array.isArray(serverConfigs[guildId].autoReactors) ? serverConfigs[guildId].autoReactors : [],
      autoRoles: Array.isArray(serverConfigs[guildId].autoRoles) ? serverConfigs[guildId].autoRoles : []
    };
  }
  return serverConfigs[guildId];
}

function saveServerConfigs() {
  fs.writeFileSync("./server_configs.json", JSON.stringify(serverConfigs, null, 2));
}

async function sendModLog(guild, embed, content = null) {
  if (!guild) return;
  const cfg = getGuildConfig(guild.id);
  const logId = cfg.channels.modlog || cfg.channels.antinuke;
  if (!logId) return;
  const ch = guild.channels.cache.get(logId) || await guild.channels.fetch(logId).catch(() => null);
  if (!ch || !ch.isTextBased()) return;
  await ch.send({ ...(content ? { content } : {}), embeds: [embed] }).catch(() => {});
}

/* =========================================================
   NEW FEATURE: /MODULE MANAGER (SINGLE/MULTI SELECT + PIN)
========================================================= */
const MODULE_CATALOG = {
  auto_responder: { label: "Auto Responder", group: "Automated Messages & Logs", desc: "Automatically replies when a message matches a configured server trigger." },
  auto_reactor: { label: "Auto Reactor", group: "Automated Messages & Logs", desc: "Automatically reacts with a configured emoji when a trigger is matched." },
  auto_ban: { label: "Auto Ban", group: "AutoMod & Protection", desc: "Automatically bans users matching Tier 3 ban words or severe abuse." },
  auto_mute: { label: "Auto Mute", group: "AutoMod & Protection", desc: "Automatically times out users matching Tier 2 mute words or spam." },
  auto_warning: { label: "Auto Warning", group: "AutoMod & Protection", desc: "Automatically warns users matching Tier 1 warn words or rule triggers." },
  anti_auto_ban: { label: "Anti Auto Ban", group: "AutoMod & Protection", desc: "Protects staff/whitelisted members from automated ban triggers." },
  anti_auto_mute: { label: "Anti Auto Mute", group: "AutoMod & Protection", desc: "Protects staff/whitelisted members from automated mute triggers." },
  anti_auto_warning: { label: "Anti Auto Warning", group: "AutoMod & Protection", desc: "Protects staff/whitelisted members from automated warning triggers." },
  anti_auto_nuke: { label: "Anti Auto Nuke", group: "Anti-Nuke & Security", desc: "Stops mass channel/role deletions & bans; punishes trigger user & bot executor." },
  anti_chats: { label: "Anti Chats", group: "AutoMod & Protection", desc: "Deletes messages in channels marked with [CHAT_LOCKED] for non-staff." },
  anti_spam: { label: "Anti Spam", group: "AutoMod & Protection", desc: "Detects and mutes rapid duplicate/burst messages." },
  anti_links: { label: "Anti Links", group: "AutoMod & Protection", desc: "Deletes unauthorized links and Discord invites from non-staff." },
  anti_auto_deletion_roles_channels: { label: "Anti Auto Deletion (Roles & Channels)", group: "Anti-Nuke & Security", desc: "Enforces anti-nuke & logs role/channel deletions to update channel." },
  invite_tracker: { label: "Invite Tracker", group: "Automated Messages & Logs", desc: "Tracks real, fake, and left invites when members join or leave." },
  invite_msg_log: { label: "Invite Msg Log", group: "Automated Messages & Logs", desc: "Sends automated invite join/leave log messages to the update/log channel." },
  boost_auto_msg: { label: "Boost Auto Msg", group: "Automated Messages & Logs", desc: "Automatically sends a boost thank-you message when someone boosts." },
  welcome_auto_msg: { label: "Welcome Auto Msg", group: "Automated Messages & Logs", desc: "Automatically sends a welcome message when a new member joins." },
  goodbye_auto_msg: { label: "Goodbye Auto Msg", group: "Automated Messages & Logs", desc: "Automatically sends a goodbye message when a member leaves." },
  level_auto_msg: { label: "Level Auto Msg", group: "Automated Messages & Logs", desc: "Automatically announces level-ups when members gain XP." },
  auto_role: { label: "Auto Role", group: "Automated Messages & Logs", desc: "Automatically assigns configured join role(s) when a new member joins." }
};

function getDefaultModules() {
  const obj = {};
  for (const key of Object.keys(MODULE_CATALOG)) {
    obj[key] = true;
  }
  return obj;
}

function getGuildModules(guildId) {
  const cfg = getGuildConfig(guildId);
  if (!cfg.modules || typeof cfg.modules !== "object") {
    cfg.modules = getDefaultModules();
    saveServerConfigs();
  } else {
    cfg.modules = { ...getDefaultModules(), ...cfg.modules };
  }
  return cfg.modules;
}

function isModuleEnabled(guildId, moduleKey) {
  if (!guildId) return true;
  const mods = getGuildModules(guildId);
  return mods[moduleKey] !== false;
}

function getModuleUpdateChannel(guild, preferredKey = null) {
  if (!guild) return null;
  const cfg = getGuildConfig(guild.id);
  const chIds = [
    preferredKey ? cfg.channels?.[preferredKey] : null,
    cfg.channels?.antinuke,
    cfg.channels?.audit,
    cfg.channels?.invite,
    cfg.channels?.welcome
  ].filter(Boolean);

  for (const id of chIds) {
    const ch = guild.channels.cache.get(id);
    if (ch && ch.isTextBased()) return ch;
  }
  return null;
}

const pendingModuleSelections = new Map();
const spamTracker = new Map();

/* =========================================================
   CUSTOM EMOJI PALETTE (1 - 36)
========================================================= */
const CUSTOM_EMOJI = {
  announcement: "<:Announcement:1579161477108072588>",
  giveawayReact: "<:Glveaway_react:1579161587590242504>",
  home: "<:Home:1579161117643776141>",
  option: "<:Option:1579161425698365493>",
  share: "<:Share:1579161371772321822>",
  boostStatic: "<:boost:1579160796477526206>",
  giveaway: "<:giveaway:1579160945513599078>",
  pinLock: "<:pin_lock:1579160347703517416>",
  pinUnlock: "<:pin_unlock:1579160283488850153>",
  shop: "<:shop:1579160103246897363>",
  boostAnim: "<a:Boost:1578809546724483112>",
  cyanAnim: "<a:CYAN:1578809220814340186>",
  shubnubAnim: "<a:Shubnub:1578810454443040838>",
  heartBlueAnim: "<a:a_heart_blue:1578805917129113701>",
  arrow123: "<a:arrow_123:1578804707491578080>",
  arrow13: "<a:arrow_13:1578804549567778888>",
  checkAnim: "<a:emoji_147:1578806831252508823>",
  crossAnim: "<a:ewno:1578810847109718206>",
  pinAnim: "<a:pin_a:1507788340856885369>",
  onlineAnim: "<a:Online:1578809013280440531>",
  offlineAnim: "<a:offline:1578809084361056407>",
  congratsAnim: "<a:congrats:1578805614040064041>",
  arrowStatic: "<a:arrow:1507782135212150845>",
  redArrowAnim: "<a:red_arrow:1507787736554410126>",
  magicBookAnim: "<a:magic_book:1507790392945410299>",
  noteAnim: "<a:861488007927693313:1578807823276449894>",
  disclaimerAnim: "<a:disclaimer_a:1507787788526026852>",
  warningAnim: "<a:Warning:1578811100923695175>",
  twinkleAnim: "<a:twinkle_twinkle:1507788149030392000>",
  moneyAnim: "<a:MoneySoaring:1579292948426920106>",
  rank: "<:rank:1579570295587741848>",
  game: "<:game:1579570323391520930>",
  notification: "<:notification:1579570352399319050>",
  chatModeration: "<:chatmoderation:1579570384917758052>",
  chat: "<:chat:1579570413959127120>",
  settings: "<:settings:1579570443453595770>"
};

const MODULE_ONLINE_EMOJI = "<a:Online:1578809013280440531>";
const MODULE_OFFLINE_EMOJI = "<a:offline:1578809084361056407>";

function buildModulePanelPayload(guildId, state) {
  const mods = getGuildModules(guildId);
  const statusLines = Object.entries(MODULE_CATALOG).map(([mKey, meta]) => {
    const isOn = mods[mKey] === true;
    const picked = state.selected.includes(mKey) ? " ◀️" : "";
    return `${isOn ? MODULE_ONLINE_EMOJI : MODULE_OFFLINE_EMOJI} **${meta.label}** — **${isOn ? "ON" : "OFF"}**${picked}`;
  });

  const embed = new EmbedBuilder()
    .setColor(0x7C3AED)
    .setTitle("🧩 Server Module Control Panel")
    .setDescription(
      `Mode: **${state.mode === "multi" ? "Multiple" : "Single"}**\n\n` +
      statusLines.join("\n")
    )
    .setTimestamp();

  const maxVals = state.mode === "single" ? 1 : Math.min(25, Object.keys(MODULE_CATALOG).length);
  const selectMenu = new StringSelectMenuBuilder()
    .setCustomId("module_select_menu")
    .setPlaceholder(state.mode === "single" ? "Select 1 module..." : "Select 1 or more modules...")
    .setMinValues(1)
    .setMaxValues(maxVals)
    .addOptions(
      Object.entries(MODULE_CATALOG).slice(0, 25).map(([mKey, meta]) => {
        const isOn = mods[mKey] === true;
        return {
          label: meta.label,
          value: mKey,
          description: isOn ? "Status: ON" : "Status: OFF",
          emoji: isOn ? { id: "1578809013280440531", name: "Online", animated: true } : { id: "1578809084361056407", name: "offline", animated: true }
        };
      })
    );

  const btnRow = new ActionRowBuilder().addComponents(
    new ButtonBuilder().setCustomId("module_toggle_mode").setLabel(state.mode === "multi" ? "Mode: Multiple" : "Mode: Single").setStyle(ButtonStyle.Secondary),
    new ButtonBuilder().setCustomId("module_confirm_activate").setLabel("Activate (PIN)").setEmoji("✅").setStyle(ButtonStyle.Success),
    new ButtonBuilder().setCustomId("module_confirm_deactivate").setLabel("Turn Off (PIN)").setEmoji("⛔").setStyle(ButtonStyle.Danger)
  );

  return {
    embeds: [embed],
    components: [new ActionRowBuilder().addComponents(selectMenu), btnRow],
    flags: MessageFlags.Ephemeral
  };
}

/* =========================================================
   AUTO RESPONDER & AUTO REACTOR HELPERS
========================================================= */
function matchesCustomTrigger(content, trigger, matchType = "contains") {
  if (!content || !trigger) return false;
  const text = content.toLowerCase().trim();
  const trig = trigger.toLowerCase().trim();
  if (!trig) return false;

  if (matchType === "exact") {
    return text === trig;
  }
  if (trig.includes(" ")) {
    return text.includes(trig);
  }
  const escaped = trig.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const regex = new RegExp(`(^|[^a-zA-Z0-9_])${escaped}(?=[^a-zA-Z0-9_]|$)`, "i");
  return regex.test(text);
}

function parseEmojiForReact(rawEmoji) {
  const clean = String(rawEmoji || "").trim();
  const customMatch = clean.match(/^<a?:([a-zA-Z0-9_]+):(\d+)>$/);
  if (customMatch) return customMatch[2]; // Discord.js message.react() accepts the custom emoji ID
  return clean;
}

function parseEmojiListForReact(rawEmojiInput) {
  const raw = String(rawEmojiInput || "").trim();
  if (!raw) return [];

  // Extract custom emojis (<:name:id> / <a:name:id>) and space/comma-separated Unicode emojis
  const tokens = [];
  const customRegex = /<a?:[a-zA-Z0-9_]+:(\d+)>/g;
  let lastIndex = 0;
  let match;

  while ((match = customRegex.exec(raw)) !== null) {
    const before = raw.slice(lastIndex, match.index).trim();
    if (before) {
      for (const part of before.split(/[\s,]+/)) {
        if (part) tokens.push(part);
      }
    }
    tokens.push(match[1]); // Custom emoji ID for message.react()
    lastIndex = customRegex.lastIndex;
  }

  const tail = raw.slice(lastIndex).trim();
  if (tail) {
    for (const part of tail.split(/[\s,]+/)) {
      if (part) tokens.push(part);
    }
  }

  // Deduplicate while preserving order, up to 10 reactions per trigger
  return [...new Set(tokens)].slice(0, 10);
}

function formatTemplate(template, { member, guild, level }) {
  const userObj = member?.user || member;
  return String(template || "")
    .replace(/\{user\}/gi, userObj ? `<@${userObj.id}>` : "")
    .replace(/\{username\}/gi, userObj?.username || member?.displayName || "Member")
    .replace(/\{server\}/gi, guild?.name || "Server")
    .replace(/\{memberCount\}/gi, String(guild?.memberCount ?? ""))
    .replace(/\{level\}/gi, String(level ?? ""));
}

/* =========================================================
   MIMU-LIKE EMBED BUILDER & VARIABLE ENGINE
========================================================= */
const EMBED_EVENT_TYPES = ["level", "welcome", "goodbye", "boost"];

function isValidHttpUrl(val) {
  if (!val || typeof val !== "string") return false;
  const trimmed = val.trim();
  return /^https?:\/\/\S+$/i.test(trimmed);
}

function getDefaultEmbedConfig() {
  return {
    enabled: false,
    content: null,
    title: null,
    description: null,
    color: "#00A8FC",
    thumbnail: null, // e.g. "{server_thumbnail}", "{user_avatar}", or URL
    banner: null,    // Custom banner link or placeholder
    footer: null,
    timestamp: true
  };
}

function ensureGuildEmbeds(cfg) {
  if (!cfg.embeds || typeof cfg.embeds !== "object") {
    cfg.embeds = {};
  }
  for (const key of EMBED_EVENT_TYPES) {
    cfg.embeds[key] = {
      ...getDefaultEmbedConfig(),
      ...(cfg.embeds[key] || {})
    };
  }
  return cfg.embeds;
}

function resolveEmbedVariables(rawText, ctx = {}) {
  if (!rawText || typeof rawText !== "string") return "";

  const member = ctx.member || null;
  const user = member?.user || ctx.user || null;
  const guild = ctx.guild || member?.guild || null;
  const botUser = ctx.client?.user || (typeof client !== "undefined" ? client.user : null);

  const serverIconUrl = guild?.iconURL({ dynamic: true, size: 512 }) || null;
  const serverBannerUrl = guild?.bannerURL({ dynamic: true, size: 1024 }) || null;
  const userAvatarUrl = user?.displayAvatarURL({ dynamic: true, size: 512 }) || null;
  const botAvatarUrl = botUser?.displayAvatarURL({ dynamic: true, size: 512 }) || null;

  const replacements = {
    "{user}": user ? `<@${user.id}>` : "",
    "{user_id}": user ? user.id : "",
    "{username}": user?.username || member?.displayName || "Member",
    "{displayname}": member?.displayName || user?.username || "Member",
    "{tag}": user?.tag || user?.username || "Member",
    "{user_avatar}": userAvatarUrl || "",
    "{server}": guild?.name || "Server",
    "{server_id}": guild?.id || "",
    "{membercount}": String(guild?.memberCount ?? 0),
    "{member_count}": String(guild?.memberCount ?? 0),
    "{server_icon}": serverIconUrl || "",
    "{server_thumbnail}": serverIconUrl || THUMBNAIL || "",
    "{server_banner}": serverBannerUrl || BANNER || "",
    "{bot_avatar}": botAvatarUrl || THUMBNAIL || "",
    "{level}": ctx.level !== undefined ? String(ctx.level) : "",
    "{xp}": ctx.xp !== undefined ? String(ctx.xp) : "",
    "{needed_xp}": ctx.neededXp !== undefined ? String(ctx.neededXp) : "",
    "{global_level}": ctx.globalLevel !== undefined ? String(ctx.globalLevel) : "",
    "{global_xp}": ctx.globalXp !== undefined ? String(ctx.globalXp) : "",
    "{reward}": ctx.reward !== undefined ? String(ctx.reward) : "",
    "{boosts}": String(guild?.premiumSubscriptionCount ?? 0),
    "{boost_tier}": String(guild?.premiumTier ?? 0)
  };

  let out = rawText;
  for (const [token, value] of Object.entries(replacements)) {
    const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), value);
  }
  return out;
}

function resolveMediaUrl(rawInput, ctx = {}, fallbackUrl = null) {
  if (!rawInput || typeof rawInput !== "string") return fallbackUrl;
  const trimmed = rawInput.trim();
  if (!trimmed) return fallbackUrl;

  const lower = trimmed.toLowerCase();
  const member = ctx.member || null;
  const user = member?.user || ctx.user || null;
  const guild = ctx.guild || member?.guild || null;
  const botUser = ctx.client?.user || (typeof client !== "undefined" ? client.user : null);

  if (lower === "{server_thumbnail}" || lower === "{server_icon}") {
    return guild?.iconURL({ dynamic: true, size: 512 }) || THUMBNAIL || fallbackUrl;
  }
  if (lower === "{server_banner}") {
    return guild?.bannerURL({ dynamic: true, size: 1024 }) || BANNER || fallbackUrl;
  }
  if (lower === "{user_avatar}") {
    return user?.displayAvatarURL({ dynamic: true, size: 512 }) || fallbackUrl;
  }
  if (lower === "{bot_avatar}") {
    return botUser?.displayAvatarURL({ dynamic: true, size: 512 }) || THUMBNAIL || fallbackUrl;
  }

  const expanded = resolveEmbedVariables(trimmed, ctx).trim();
  if (isValidHttpUrl(expanded)) return expanded;
  return fallbackUrl;
}

function parseHexColor(rawColor, fallbackHex = 0x00A8FC) {
  if (!rawColor) return fallbackHex;
  const clean = String(rawColor).trim().replace(/^#/, "");
  if (/^[0-9a-fA-F]{6}$/.test(clean)) {
    return parseInt(clean, 16);
  }
  return fallbackHex;
}

function buildCustomEventMessagePayload(guild, eventKey, ctx = {}, fallbackFn = null) {
  const cfg = getGuildConfig(guild.id);
  const embedsMap = ensureGuildEmbeds(cfg);
  const conf = embedsMap[eventKey];

  if (!conf || !conf.enabled) {
    return typeof fallbackFn === "function" ? fallbackFn() : null;
  }

  const resolvedTitle = conf.title ? resolveEmbedVariables(conf.title, ctx).slice(0, 256) : null;
  const resolvedDesc = conf.description ? resolveEmbedVariables(conf.description, ctx).slice(0, 4096) : null;
  const resolvedFooter = conf.footer ? resolveEmbedVariables(conf.footer, ctx).slice(0, 2048) : null;
  const resolvedContent = conf.content ? resolveEmbedVariables(conf.content, ctx).slice(0, 2000) : null;

  const defaultThumb = eventKey === "level"
    ? (ctx.user?.displayAvatarURL({ dynamic: true, size: 256 }) || THUMBNAIL)
    : (guild.iconURL({ dynamic: true, size: 256 }) || THUMBNAIL);

  const defaultBanner = eventKey === "level" ? null : BANNER;

  const thumbUrl = conf.thumbnail !== null && conf.thumbnail !== undefined
    ? resolveMediaUrl(conf.thumbnail, ctx, defaultThumb)
    : defaultThumb;

  const bannerUrl = conf.banner !== null && conf.banner !== undefined
    ? resolveMediaUrl(conf.banner, ctx, defaultBanner)
    : defaultBanner;

  const embed = new EmbedBuilder().setColor(parseHexColor(conf.color, 0x00A8FC));
  if (resolvedTitle) embed.setTitle(resolvedTitle);
  if (resolvedDesc) embed.setDescription(resolvedDesc);
  if (thumbUrl && isValidHttpUrl(thumbUrl)) embed.setThumbnail(thumbUrl);
  if (bannerUrl && isValidHttpUrl(bannerUrl)) embed.setImage(bannerUrl);
  if (resolvedFooter) embed.setFooter({ text: resolvedFooter });
  if (conf.timestamp !== false) embed.setTimestamp();

  const payload = { embeds: [embed] };
  if (resolvedContent) payload.content = resolvedContent;
  return payload;
}

/* =========================================================
   PER-SERVER OWNER 2FA / PIN AUTHENTICATION
========================================================= */
const unlockedOwnerSessions = new Map();
const OWNER_SESSION_DURATION_MS = 10 * 60 * 1000; // 10 minutes

function hashPinWithSalt(pin, salt) {
  return crypto.createHash("sha256").update(`${salt}:${String(pin).trim()}`).digest("hex");
}

function setGuildOwnerPin(guildId, newPin) {
  const cfg = getGuildConfig(guildId);
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashPinWithSalt(newPin, salt);
  cfg.security = { pinSalt: salt, pinHash: hash };
  saveServerConfigs();
}

function hasGuildOwnerPin(guildId) {
  const cfg = getGuildConfig(guildId);
  return Boolean(cfg.security?.pinHash && cfg.security?.pinSalt);
}

function verifyGuildOwnerPin(guildId, inputPin) {
  const cfg = getGuildConfig(guildId);
  if (!cfg.security?.pinHash || !cfg.security?.pinSalt || !inputPin) return false;
  const inputHash = hashPinWithSalt(inputPin, cfg.security.pinSalt);
  const a = Buffer.from(inputHash, "hex");
  const b = Buffer.from(cfg.security.pinHash, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isOwnerSessionUnlocked(guildId, userId) {
  const key = `${guildId}:${userId}`;
  const expiresAt = unlockedOwnerSessions.get(key);
  if (!expiresAt) return false;
  if (Date.now() > expiresAt) {
    unlockedOwnerSessions.delete(key);
    return false;
  }
  return true;
}

async function requireOwnerAuth(interaction) {
  if (!isServerOwner(interaction.user, interaction.guild)) return true;

  if (!hasGuildOwnerPin(interaction.guildId)) {
    await interaction.reply({
      content: "🔐 **Owner PIN Not Set:** Before running major actions, set your personal security PIN with `/setpin pin:<your_pin>`.",
      flags: MessageFlags.Ephemeral
    });
    return false;
  }

  if (isOwnerSessionUnlocked(interaction.guildId, interaction.user.id)) return true;

  await interaction.reply({
    content: "🔐 **Security Lock Active:** Run `/unlock pin:<your_pin>` to unlock major actions for 10 minutes.",
    flags: MessageFlags.Ephemeral
  });
  return false;
}

/* =========================================================
   PER-SERVER OWNER & STAFF ROLE HIERARCHY ENGINE
========================================================= */
const STAFF_ROLES_META = {
  ceo: { label: "CEO / Chief", rank: 2 },
  senior_admin: { label: "Senior Admin", rank: 3 },
  junior_admin: { label: "Junior Admin", rank: 4 },
  manager: { label: "Manager", rank: 5 },
  senior_moderator: { label: "Senior Moderator", rank: 6 },
  junior_moderator: { label: "Junior Moderator", rank: 7 },
  support_staff: { label: "Support Staff", rank: 8 }
};

function isServerOwner(memberOrUser, guild) {
  const userId = memberOrUser?.id || memberOrUser?.user?.id;
  const g = guild || memberOrUser?.guild;
  if (!userId || !g) return false;
  return userId === g.ownerId;
}

function getMemberStaffRank(member) {
  if (!member || !member.guild) return 99;
  if (member.id === member.guild.ownerId) return 1;

  const cfg = getGuildConfig(member.guild.id);
  const staffCfg = ensureStaffConfig(cfg);

  let bestRank = 99;
  const assignedRoles = Array.isArray(staffCfg.users[member.id]) ? staffCfg.users[member.id] : [];

  for (const rKey of assignedRoles) {
    const meta = STAFF_ROLES_META[rKey];
    if (meta && meta.rank < bestRank) bestRank = meta.rank;
  }

  for (const [rKey, discordRoleId] of Object.entries(staffCfg.roleLinks)) {
    if (discordRoleId && member.roles?.cache?.has(discordRoleId)) {
      const meta = STAFF_ROLES_META[rKey];
      if (meta && meta.rank < bestRank) bestRank = meta.rank;
    }
  }

  return bestRank;
}

function hasStaffRole(member, roleKey) {
  if (!member || !member.guild) return false;
  if (member.id === member.guild.ownerId) return true;

  const cfg = getGuildConfig(member.guild.id);
  const staffCfg = ensureStaffConfig(cfg);

  const userRoles = Array.isArray(staffCfg.users[member.id]) ? staffCfg.users[member.id] : [];
  if (userRoles.includes(roleKey)) return true;

  const linkedDiscordRoleId = staffCfg.roleLinks[roleKey];
  if (linkedDiscordRoleId && member.roles?.cache?.has(linkedDiscordRoleId)) return true;

  return false;
}

function canViewAllPrivate(member) {
  return getMemberStaffRank(member) <= 3;
}

function canManageTickets(member) {
  return getMemberStaffRank(member) <= 8;
}

function canWarn(member) {
  return getMemberStaffRank(member) <= 7;
}

function canMute(member) {
  return getMemberStaffRank(member) <= 7;
}

function canManageChat(member) {
  return getMemberStaffRank(member) <= 6;
}

function canBan(member) {
  return getMemberStaffRank(member) <= 4;
}

function isGuildAdmin(member) {
  return getMemberStaffRank(member) <= 3;
}

function isStaff(member) {
  return getMemberStaffRank(member) <= 8;
}

function canActOnTarget(actor, targetMember) {
  if (!actor || !targetMember) return true;
  if (actor.id === actor.guild?.ownerId) return true;
  if (targetMember.id === actor.guild?.ownerId) return false;

  const actorRank = getMemberStaffRank(actor);
  const targetRank = getMemberStaffRank(targetMember);

  if (hasStaffRole(actor, "manager") && targetRank <= 4) {
    return false;
  }

  return actorRank < targetRank;
}

/* =========================================================
   TICKET CLAIM LOCK & ELEVATION HELPERS
========================================================= */
function parseTicketTopic(topic = "") {
  const openerMatch = topic.match(/Ticket Opener:\s*(\d+)/);
  const claimedByMatch = topic.match(/ClaimedBy:\s*(\d+)/);
  const statusMatch = topic.match(/Status:\s*([^|]+)/);
  return {
    openerId: openerMatch ? openerMatch[1] : null,
    claimedById: claimedByMatch ? claimedByMatch[1] : null,
    status: statusMatch ? statusMatch[1].trim() : "Unclaimed"
  };
}

function buildTicketTopic({ openerId, claimedById, status }) {
  const parts = [];
  if (openerId) parts.push(`Ticket Opener: ${openerId}`);
  if (claimedById) parts.push(`ClaimedBy: ${claimedById}`);
  parts.push(`Status: ${status}`);
  return parts.join(" | ");
}

function isTicketChannel(channel) {
  return Boolean(channel && channel.type === ChannelType.GuildText && channel.topic && channel.topic.includes("Ticket Opener:"));
}

function getServerCeoTargets(guild) {
  if (!guild) return { userIds: [], roleIds: [] };
  const cfg = getGuildConfig(guild.id);
  const staffCfg = ensureStaffConfig(cfg);
  const userIds = [];

  for (const [uid, roles] of Object.entries(staffCfg.users || {})) {
    if (Array.isArray(roles) && roles.includes("ceo")) {
      userIds.push(uid);
    }
  }

  const roleIds = [];
  if (staffCfg.roleLinks?.ceo) {
    roleIds.push(staffCfg.roleLinks.ceo);
  }

  return { userIds, roleIds };
}

/* =========================
   TIERED AUTOMOD LOADER
========================= */
const DEFAULT_BAD_WORDS = { warn: [], mute: [], ban: [] };

function loadBadWords() {
  try {
    if (!fs.existsSync("./bad_words.json")) {
      fs.writeFileSync("./bad_words.json", JSON.stringify(DEFAULT_BAD_WORDS, null, 2));
      return DEFAULT_BAD_WORDS;
    }
    const raw = fs.readFileSync("./bad_words.json", "utf8").trim();
    return raw ? JSON.parse(raw) : DEFAULT_BAD_WORDS;
  } catch (err) {
    console.error("[AUTOMOD] Error reading bad_words.json:", err);
    return DEFAULT_BAD_WORDS;
  }
}

let badWordsDB = loadBadWords();
console.log(`[AUTOMOD LOADED] Warn: ${badWordsDB.warn?.length || 0} | Mute: ${badWordsDB.mute?.length || 0} | Ban: ${badWordsDB.ban?.length || 0}`);

function issueAutoWarning(userId, reason) {
  if (!warnings[userId]) warnings[userId] = [];
  warnings[userId].push({
    reason: `[AutoMod] ${reason}`,
    date: Date.now()
  });
  saveWarnings();
}

function findMatchedTerm(content, wordList) {
  if (!Array.isArray(wordList)) return null;
  const lower = content.toLowerCase();

  for (const term of wordList) {
    const cleanTerm = term.toLowerCase().trim();
    if (!cleanTerm) continue;

    if (cleanTerm.includes(" ")) {
      if (lower.includes(cleanTerm)) return term;
    } else {
      const escaped = cleanTerm.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const regex = new RegExp(`(^|[^a-zA-Z0-9_])${escaped}(?=[^a-zA-Z0-9_]|$)`, "i");
      if (regex.test(lower)) return term;
    }
  }
  return null;
}

/* =========================
   ANTI-NUKE CONFIGURATION
========================= */
const nukeTracker = new Map();

const NUKE_LIMITS = {
  CHANNEL_DELETE: 2,
  ROLE_DELETE: 2,
  MEMBER_BAN: 3,
  WINDOW_MS: 10000
};

function recordNukeAction(userId, actionType) {
  const now = Date.now();
  if (!nukeTracker.has(userId)) {
    nukeTracker.set(userId, { channelDeletes: [], roleDeletes: [], memberBans: [] });
  }

  const userData = nukeTracker.get(userId);
  const timestamps = userData[actionType];

  const validTimestamps = timestamps.filter(t => now - t < NUKE_LIMITS.WINDOW_MS);
  validTimestamps.push(now);
  userData[actionType] = validTimestamps;

  return validTimestamps.length;
}

async function triggerNukeDefense(guild, executor, actionName, count) {
  if (!executor || executor.id === guild.ownerId || executor.id === client.user.id) return;

  try {
    await guild.members.ban(executor.id, {
      reason: `[ANTI-NUKE] Exceeded ${actionName} threshold (${count} actions within 10s)`
    });

    console.warn(`[ANTI-NUKE ACTIVATED] Banned ${executor.tag} (${executor.id}) for mass ${actionName} in ${guild.name}.`);

    const cfg = getGuildConfig(guild.id);
    const alertEmbed = new EmbedBuilder()
      .setColor(0xFF0000)
      .setTitle("🚨 EMERGENCY: SERVER NUKE ATTEMPT NEUTRALIZED")
      .setDescription(
        `**Malicious Account:** ${executor} (\`${executor.id}\`)\n` +
        `**Violated Action:** ${actionName}\n` +
        `**Velocity:** \`${count}\` actions within 10 seconds\n` +
        `**System Response:** 🔨 **Permanent Ban Issued Instantly**`
      )
      .setImage(BANNER)
      .setFooter({ text: `${guild.name} • Core Shield` })
      .setTimestamp();

    const logChannel = cfg.channels.antinuke ? guild.channels.cache.get(cfg.channels.antinuke) : null;
    if (logChannel) {
      await logChannel.send({ content: `<@${guild.ownerId}> ⚠️ **URGENT SECURITY ALERT**`, embeds: [alertEmbed] }).catch(() => {});
    }

    const owner = await client.users.fetch(guild.ownerId).catch(() => null);
    if (owner) {
      await owner.send({
        content: `🚨 **SECURITY ALERT:** Anti-Nuke detected and banned **${executor.tag}** for mass ${actionName} on **${guild.name}**!`,
        embeds: [alertEmbed]
      }).catch(() => {});
    }
  } catch (err) {
    console.error("Anti-nuke defense execution failed (check bot role hierarchy):", err);
  }
}

async function punishNukeActors(guild, triggerUser, actionName, count) {
  const targets = [];
  if (triggerUser && triggerUser.id !== guild.ownerId && triggerUser.id !== client.user.id) {
    targets.push(triggerUser);
  }
  if (triggerUser?.bot && triggerUser.id !== client.user.id && !targets.some(t => t.id === triggerUser.id)) {
    targets.push(triggerUser);
  }

  const results = [];
  for (const actor of targets) {
    const targetMember = await guild.members.fetch(actor.id).catch(() => null);
    let actionTaken = "Ban attempted";
    try {
      await guild.members.ban(actor.id, { reason: `[ANTI-NUKE] ${actionName} (${count} in 10s)` });
      actionTaken = "🔨 Banned";
    } catch {
      if (targetMember?.moderatable) {
        await targetMember.timeout(28 * 24 * 60 * 60 * 1000, `[ANTI-NUKE] ${actionName}`).catch(() => {});
        actionTaken = "🔇 Muted (28d)";
      } else {
        actionTaken = "⚠️ Failed (check bot role hierarchy)";
      }
    }
    results.push(`• ${actor} (\`${actor.id}\`${actor.bot ? " • BOT" : ""}) → **${actionTaken}**`);
  }

  if (results.length === 0) return;

  const embed = new EmbedBuilder()
    .setColor(0xFF0000)
    .setTitle("🚨 Anti-Nuke Enforcement Report")
    .setDescription(
      `**Event:** ${actionName} (\`${count}\` within 10s)\n` +
      `**Punished Accounts (Trigger & Bot):**\n${results.join("\n")}`
    )
    .setTimestamp();

  const updateChannel = getModuleUpdateChannel(guild, "antinuke");
  if (updateChannel) {
    await updateChannel.send({ content: `<@${guild.ownerId}>`, embeds: [embed] }).catch(() => {});
  }
  await sendModLog(guild, embed, `<@${guild.ownerId}>`);
}

/* =========================
   MODERATION STORAGE
========================= */
let warnings = loadJSON("./warnings.json", {});
let levels = loadJSON("./levels.json", {});
let mutes = loadJSON("./mutes.json", {});
let bans = loadJSON("./bans.json", {});
let activeGiveaways = loadJSON("./giveaways.json", []);

function saveWarnings() {
  fs.writeFileSync("./warnings.json", JSON.stringify(warnings, null, 2));
}

function saveLevels() {
  fs.writeFileSync("./levels.json", JSON.stringify(levels, null, 2));
}

// ===== START BLOCK 1: PASTE RIGHT AFTER saveLevels() CLOSES =====
let globalLevels = loadJSON("./global_levels.json", {});

function saveGlobalLevels() {
  fs.writeFileSync("./global_levels.json", JSON.stringify(globalLevels, null, 2));
}

function getGuildUserLevel(guildId, userId) {
  if (!guildId || !userId) return { xp: 0, level: 1 };

  // Migrate any legacy global entry into globalLevels if needed
  if (levels[userId] && typeof levels[userId].level === "number" && !levels[guildId]) {
    if (!globalLevels[userId]) {
      globalLevels[userId] = { xp: levels[userId].xp || 0, level: levels[userId].level || 1 };
      saveGlobalLevels();
    }
    delete levels[userId];
    saveLevels();
  }

  if (!levels[guildId] || typeof levels[guildId] !== "object") {
    levels[guildId] = {};
  }

  if (!levels[guildId][userId]) {
    levels[guildId][userId] = { xp: 0, level: 1 };
    saveLevels();
  }

  levels[guildId][userId].xp = Number.isFinite(levels[guildId][userId].xp) ? levels[guildId][userId].xp : 0;
  levels[guildId][userId].level = Number.isFinite(levels[guildId][userId].level) ? levels[guildId][userId].level : 1;
  return levels[guildId][userId];
}

function getGlobalUserLevel(userId) {
  if (!userId) return { xp: 0, level: 1 };

  if (!globalLevels[userId] || typeof globalLevels[userId] !== "object") {
    globalLevels[userId] = { xp: 0, level: 1 };
    saveGlobalLevels();
  }

  globalLevels[userId].xp = Number.isFinite(globalLevels[userId].xp) ? globalLevels[userId].xp : 0;
  globalLevels[userId].level = Number.isFinite(globalLevels[userId].level) ? globalLevels[userId].level : 1;
  return globalLevels[userId];
}
// ===== END BLOCK 1 =====
         
function saveMutes() {
  fs.writeFileSync("./mutes.json", JSON.stringify(mutes, null, 2));
}

function saveBans() {
  fs.writeFileSync("./bans.json", JSON.stringify(bans, null, 2));
}

function saveGiveaways() {
  fs.writeFileSync("./giveaways.json", JSON.stringify(activeGiveaways, null, 2));
}

const GW_THEME_BLUE = 0x00A8FC;
const GW_REACT_EMOJI = "<:Glveaway_react:1579161587590242504>";
const GW_REACT_ID = "1579161587590242504";
const GW_PRIZE_EMOJI = "<:giveaway:1579160945513599078>";
const GW_ARROW_EMOJI = "<a:arrow_13:1578804549567778888>";

function formatEndsAtDate(msTimestamp) {
  const d = new Date(msTimestamp);
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const yyyy = d.getFullYear();
  return `${mm}/${dd}/${yyyy}`;
}

function buildGiveawayEmbed(gw, ended = false) {
  const endSec = Math.floor(gw.endsAt / 1000);
  const entryCount = Array.isArray(gw.entries) ? gw.entries.length : 0;

  if (!ended) {
    return new EmbedBuilder()
      .setColor(GW_THEME_BLUE)
      .setTitle(`${GW_REACT_EMOJI} New Giveaway ${GW_REACT_EMOJI}`)
      .setDescription(
        `${GW_PRIZE_EMOJI} **${gw.prize}** ${GW_PRIZE_EMOJI}\n` +
        `${GW_ARROW_EMOJI} **Winners:** ${gw.winnerCount}\n` +
        `${GW_ARROW_EMOJI} **Ends:** <t:${endSec}:R> (<t:${endSec}:f>)\n` +
        `${GW_ARROW_EMOJI} **Hosted by:** <@${gw.hostId}>\n\n` +
        `${GW_ARROW_EMOJI} **React with ${GW_REACT_EMOJI} to participate!**`
      )
      .setFooter({ text: `Entries: ${entryCount} • Ends at | ${formatEndsAtDate(gw.endsAt)}` })
      .setTimestamp(gw.endsAt);
  }

  const winnersPool = [...(gw.entries || [])];
  const winners = [];
  while (winners.length < gw.winnerCount && winnersPool.length > 0) {
    const idx = Math.floor(Math.random() * winnersPool.length);
    winners.push(winnersPool.splice(idx, 1)[0]);
  }
  gw.winners = winners;

  const winnersText = winners.length > 0
    ? winners.map(id => `${GW_ARROW_EMOJI} <@${id}>`).join("\n")
    : `${GW_ARROW_EMOJI} *No valid entries*`;

  return new EmbedBuilder()
    .setColor(GW_THEME_BLUE)
    .setTitle(`${GW_PRIZE_EMOJI} Giveaway Ended ${GW_PRIZE_EMOJI}`)
    .setDescription(
      `${GW_PRIZE_EMOJI} **${gw.prize}** ${GW_PRIZE_EMOJI}\n` +
      `${GW_ARROW_EMOJI} **Winners:**\n${winnersText}\n` +
      `${GW_ARROW_EMOJI} **Hosted by:** <@${gw.hostId}>`
    )
    .setFooter({ text: `Total Entries: ${entryCount} • Ended at | ${formatEndsAtDate(gw.endsAt)}` })
    .setTimestamp(gw.endsAt);
}

/* =========================
   INVITES SYSTEM
========================= */
let invites = loadJSON("./invites.json", {});

function createInviteData() {
  return {
    total: 0,
    current: 0,
    left: 0,
    fake: 0,
    history: []
  };
}

function getInvite(userId) {
  if (!invites[userId]) {
    invites[userId] = createInviteData();
  }
  return invites[userId];
}

for (const userId in invites) {
  invites[userId] = {
    ...createInviteData(),
    ...invites[userId]
  };

  if (!Array.isArray(invites[userId].history)) {
    invites[userId].history = [];
  }

  invites[userId].total = invites[userId].total || 0;
  invites[userId].current = invites[userId].current || 0;
  invites[userId].left = invites[userId].left || 0;
  invites[userId].fake = invites[userId].fake || 0;
}

function saveInvites() {
  fs.writeFileSync("./invites.json", JSON.stringify(invites, null, 2));
}

/* ===================================================
   MESSAGES STATS & AFK SYSTEM STORAGE
=================================================== */
let messageStats = loadJSON("./messages.json", {});
let afkData = loadJSON("./afk.json", {});

function saveMessageStats() {
  fs.writeFileSync("./messages.json", JSON.stringify(messageStats, null, 2));
}

function saveAfkData() {
  fs.writeFileSync("./afk.json", JSON.stringify(afkData, null, 2));
}

function trackUserMessage(userId) {
  const now = new Date();
  if (!messageStats[userId]) {
    messageStats[userId] = {
      allTime: 0,
      today: 0,
      weekly: 0,
      monthly: 0,
      lastDaily: now.toDateString(),
      lastWeekly: getWeekNumber(now),
      lastMonthly: now.getMonth()
    };
  }

  const u = messageStats[userId];

  if (u.lastDaily !== now.toDateString()) {
    u.today = 0;
    u.lastDaily = now.toDateString();
  }

  if (u.lastWeekly !== getWeekNumber(now)) {
    u.weekly = 0;
    u.lastWeekly = getWeekNumber(now);
  }

  if (u.lastMonthly !== now.getMonth()) {
    u.monthly = 0;
    u.lastMonthly = now.getMonth();
  }

  u.allTime = (u.allTime || 0) + 1;
  u.today = (u.today || 0) + 1;
  u.weekly = (u.weekly || 0) + 1;
  u.monthly = (u.monthly || 0) + 1;

  saveMessageStats();
}

function getWeekNumber(d) {
  const date = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  date.setUTCDate(date.getUTCDate() + 4 - (date.getUTCDay() || 7));
  const yearStart = new Date(Date.UTC(date.getUTCFullYear(), 0, 1));
  return Math.ceil((((date - yearStart) / 86400000) + 1) / 7);
}

function getResetTimers() {
  const now = new Date();

  const tomorrow = new Date(now);
  tomorrow.setHours(24, 0, 0, 0);
  const hoursLeftDaily = Math.max(0, Math.round((tomorrow - now) / 3600000));

  const endOfWeek = new Date(now);
  const day = now.getDay();
  const diff = (7 - day) % 7 || 7;
  endOfWeek.setDate(now.getDate() + diff);
  endOfWeek.setHours(0, 0, 0, 0);
  const daysLeftWeekly = Math.max(0, Math.ceil((endOfWeek - now) / 86400000));

  const nextMonth = new Date(now.getFullYear(), now.getMonth() + 1, 1);
  const daysLeftMonthly = Math.max(0, Math.ceil((nextMonth - now) / 86400000));

  return { daily: `${hoursLeftDaily}h`, weekly: `${daysLeftWeekly}d`, monthly: `${daysLeftMonthly}d` };
}

/* =========================================================
   BUILD 1: PREFIX, ECONOMY, 30 DINOSAURS, QUESTS & AUCTION
========================================================= */
const ALLOWED_PREFIXES = ["I", "In", "Inx", "Ins", "Innovexa", "Is"];
const HUNT_COST = 10;
const MAX_WARRIORS = 3;

const DINO_TIERS = {
  common: {
    label: "Common",
    weight: 50,
    color: 0x9CA3AF,
    baseHp: 90,
    baseAtk: 18,
    baseHeal: 8,
    dinos: [
      { id: "compsognathus", name: "Compsognathus", emoji: "<:Compsognathus:1580458110391164980>" },
      { id: "gallimimus", name: "Gallimimus", emoji: "<:Gallimimus:1580458200656773221>" },
      { id: "pachycephalosaurus", name: "Pachycephalosaurus", emoji: "<:Pachycephalosaurus:1580458948211773562>" },
      { id: "parasaurolophus", name: "Parasaurolophus", emoji: "<:Parasaurolophus:1580459010077753435>" },
      { id: "microraptor", name: "Microraptor", emoji: "<:Microraptor:1580458471357153300>" }
    ]
  },
  uncommon: {
    label: "Uncommon",
    weight: 25,
    color: 0x22C55E,
    baseHp: 125,
    baseAtk: 26,
    baseHeal: 12,
    dinos: [
      { id: "dilophosaurus", name: "Dilophosaurus", emoji: "<:Dilophosaurus:1580458148139900978>" },
      { id: "iguanodon", name: "Iguanodon", emoji: "<:Iguanodon:1580458323751206912>" },
      { id: "ankylosaurus", name: "Ankylosaurus", emoji: "<:Ankylosaurus:1580458008494866515>" },
      { id: "stegosaurus", name: "Stegosaurus", emoji: "<:Stegosaurus:1580460001707827221>" },
      { id: "baryonyx", name: "Baryonyx", emoji: "<:Baryonyx:1580458039436255342>" }
    ]
  },
  rare: {
    label: "Rare",
    weight: 13,
    color: 0x3B82F6,
    baseHp: 165,
    baseAtk: 36,
    baseHeal: 18,
    dinos: [
      { id: "velociraptor", name: "Velociraptor", emoji: "<:Velociraptor:1580460359754453023>" },
      { id: "triceratops", name: "Triceratops", emoji: "<:Triceratops:1580459512035541124>" },
      { id: "carnotaurus", name: "Carnotaurus", emoji: "<:Carnotaurus:1580458073292537856>" },
      { id: "allosaurus", name: "Allosaurus", emoji: "<:Allosaurus:1580457961191383152>" },
      { id: "pteranodon", name: "Pteranodon", emoji: "<:Pteranodon:1580459073369931938>" }
    ]
  },
  epic: {
    label: "Epic",
    weight: 7,
    color: 0xA855F7,
    baseHp: 220,
    baseAtk: 50,
    baseHeal: 25,
    dinos: [
      { id: "trex", name: "Tyrannosaurus Rex", emoji: "<:Tyrannosaurus_Rex:1580460104694632579>" },
      { id: "spinosaurus", name: "Spinosaurus", emoji: "<:Spinosaurus:1580459126167965796>" },
      { id: "therizinosaurus", name: "Therizinosaurus", emoji: "<:Therizinosaurus:1580459432360280064>" },
      { id: "kentrosaurus", name: "Kentrosaurus", emoji: "<:Kentrosaurus:1580458376628801646>" },
      { id: "mosasaurus", name: "Mosasaurus", emoji: "<:Mosasaurus:1580458890687160337>" }
    ]
  },
  legendary: {
    label: "Legendary",
    weight: 3.8,
    color: 0xF59E0B,
    baseHp: 295,
    baseAtk: 68,
    baseHeal: 36,
    dinos: [
      { id: "giganotosaurus", name: "Giganotosaurus", emoji: "<:Giganotosaurus:1580458241295384648>" },
      { id: "brachiosaurus", name: "Brachiosaurus", emoji: "<:Brachiosaurus:1580460885518848091>" },
      { id: "argentinosaurus", name: "Argentinosaurus", emoji: "<:Argentinosaurus:1580460655859736667>" },
      { id: "indominus", name: "Indominus Rex", emoji: "<:Indominus_Rex:1580461007656976434>" },
      { id: "quetzalcoatlus", name: "Quetzalcoatlus", emoji: "<:Quetzalcoatlus:1580461110098665554>" }
    ]
  },
  mythic: {
    label: "Mythic",
    weight: 1.2,
    color: 0xEC4899,
    baseHp: 390,
    baseAtk: 92,
    baseHeal: 52,
    dinos: [
      { id: "chrono_rex", name: "Chrono Rex", emoji: "<:Chrono_Rex:1580460961477697556>" },
      { id: "astral_wyvern", name: "Astral Wyvern", emoji: "<:Astral_Wyvern:1580460837200728125>" },
      { id: "abyssal_leviathan", name: "Abyssal Leviathan", emoji: "<:Abyssal_Leviathan:1580460545885339771>" },
      { id: "solar_titan", name: "Solar Titan", emoji: "<:Solar_Titan:1580461152633364670>" },
      { id: "omega_drake", name: "Omega Drake", emoji: "<:Omega_Drake:1580461066071318598>" }
    ]
  }
};

const WEAPON_CATALOG = [
  { id: "bone_club", name: "Bone Club", emoji: "🦴", atk: 12, hp: 15, heal: 0 },
  { id: "obsidian_fang", name: "Obsidian Fang", emoji: "🗡️", atk: 24, hp: 0, heal: 5 },
  { id: "amber_aegis", name: "Amber Aegis", emoji: "🛡️", atk: 5, hp: 55, heal: 10 },
  { id: "vital_totem", name: "Vital Totem", emoji: "🌿", atk: 4, hp: 25, heal: 28 },
  { id: "starfall_glaive", name: "Starfall Glaive", emoji: "⚔️", atk: 38, hp: 35, heal: 15 }
];

// ===== START BLOCK 1: VEXA/VEXAS, 10s COOLDOWN, ZOO POINTS/SELL, STASH & GIVE =====
const BOT_FOUNDER_IDS = new Set(["1354755206528630894"]); // Add your bot founder Discord ID(s) here
const ECO_COOLDOWN_MS = 10 * 1000;
const ecoCooldowns = new Map();

const DINO_TIER_STATS = {
  common:    { points: 10,  unitPrice: 2 },
  uncommon:  { points: 25,  unitPrice: 5 },
  rare:      { points: 60,  unitPrice: 10 },
  epic:      { points: 140, unitPrice: 18 },
  legendary: { points: 320, unitPrice: 28 },
  mythic:    { points: 750, unitPrice: 40 }
};

function formatVexa(amount) {
  const n = Math.max(0, Math.floor(Number(amount) || 0));
  return `${n.toLocaleString()} ${n === 1 ? "VEXA" : "VEXAS"}`;
}

function getDinoUnitValue(tierKey) {
  return Math.min(40, Math.max(1, DINO_TIER_STATS[tierKey]?.unitPrice ?? 2));
}

function getDinoPoints(tierKey) {
  return DINO_TIER_STATS[tierKey]?.points ?? 10;
}

function checkEcoCooldown(userId, commandLabel = "economy") {
  const now = Date.now();
  const key = `${userId}:${commandLabel}`;
  const expiresAt = ecoCooldowns.get(key) || 0;
  if (now < expiresAt) {
    const secs = Math.max(1, Math.ceil((expiresAt - now) / 1000));
    return `⏳ Slow down! Wait **${secs}s** before using **${commandLabel}** again.`;
  }
  ecoCooldowns.set(key, now + ECO_COOLDOWN_MS);
  return null;
}

function computeZooSummary(u) {
  let totalDinos = 0;
  let zooPoints = 0;
  let zooNetworth = 0;

  const grouped = {};
  for (const [tierKey, tData] of Object.entries(DINO_TIERS)) {
    const unitVal = getDinoUnitValue(tierKey);
    const ptsPer = getDinoPoints(tierKey);
    const items = [];

    for (const d of tData.dinos) {
      const count = u.dinos[d.id] || 0;
      if (count > 0) {
        totalDinos += count;
        zooPoints += count * ptsPer;
        zooNetworth += count * unitVal;
        items.push({ ...d, count, unitVal, totalVal: count * unitVal });
      }
    }
    grouped[tierKey] = { label: tData.label, unitVal, items };
  }

  return { totalDinos, zooPoints, zooNetworth, grouped };
}

function buildCategoryZooEmbed(targetUser) {
  const u = getEconomyUser(targetUser.id);
  const { totalDinos, zooPoints, zooNetworth, grouped } = computeZooSummary(u);

  const categoryBlocks = Object.entries(grouped).map(([, g]) => {
    const heading = `**${g.label} Dinos** (*${formatVexa(g.unitVal)} each*)`;
    if (!g.items.length) return `${heading}\n*None in this category*`;
    const line = g.items
      .map(d => `${d.emoji} **${d.name}** ×${d.count} *(${formatVexa(d.totalVal)})*`)
      .join(" • ");
    return `${heading}\n${line}`;
  });

  return new EmbedBuilder()
    .setColor(0x00A8FC)
    .setTitle(`${CUSTOM_EMOJI.cyanAnim} ${targetUser.username}'s Zoo`)
    .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
    .setDescription(
      `**Total Dinosaurs:** ${totalDinos.toLocaleString()}\n` +
      `**Zoo Points:** ${zooPoints.toLocaleString()}\n` +
      `**Zoo Networth:** ${formatVexa(zooNetworth)}\n\n` +
      categoryBlocks.join("\n\n")
    )
    .setFooter({ text: "Sell all with sell all or sell <dino> [amount]" })
    .setTimestamp();
}

function sellZooOrDino(userId, targetArg, qtyArg) {
  const u = getEconomyUser(userId);
  const cleanTarget = String(targetArg || "").trim().toLowerCase();

  if (!cleanTarget) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Specify \`all\` or a dinosaur name (e.g., \`sell all\` or \`sell velociraptor 2\`).` };
  }

  if (cleanTarget === "all" || cleanTarget === "zoo") {
    let soldCount = 0;
    let earned = 0;
    for (const [tierKey, tData] of Object.entries(DINO_TIERS)) {
      const unitVal = getDinoUnitValue(tierKey);
      for (const d of tData.dinos) {
        const count = u.dinos[d.id] || 0;
        if (count > 0) {
          soldCount += count;
          earned += count * unitVal;
          u.dinos[d.id] = 0;
        }
      }
    }
    if (soldCount <= 0) {
      return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Your zoo has no dinosaurs to sell.` };
    }
    u.warriors = [];
    u.balance += earned;
    saveEconomy();
    return {
      ok: true,
      text: `${CUSTOM_EMOJI.checkAnim} Sold **${soldCount.toLocaleString()}** dinosaur(s) for **${formatVexa(earned)}**! New balance: **${formatVexa(u.balance)}**.`
    };
  }

  const dino = findDinoByIdOrName(cleanTarget);
  if (!dino) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Unknown dinosaur \`${targetArg}\`.` };
  }

  const owned = u.dinos[dino.id] || 0;
  if (owned <= 0) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} You don't own any **${dino.name}**.` };
  }

  const parsedQty = qtyArg ? parseInt(qtyArg, 10) : 1;
  const sellQty = Number.isFinite(parsedQty) && parsedQty > 0 ? Math.min(owned, parsedQty) : 1;
  const unitVal = getDinoUnitValue(dino.tierKey);
  const payout = sellQty * unitVal;

  u.dinos[dino.id] = owned - sellQty;
  if (u.dinos[dino.id] <= 0) {
    u.warriors = u.warriors.filter(id => id !== dino.id);
  }
  u.balance += payout;
  saveEconomy();

  return {
    ok: true,
    text: `${CUSTOM_EMOJI.checkAnim} Sold ${dino.emoji} **${dino.name}** ×${sellQty} for **${formatVexa(payout)}**! New balance: **${formatVexa(u.balance)}**.`
  };
}

function buildStashEmbed(targetUser, guildId) {
  const u = getEconomyUser(targetUser.id);
  const globalLvl = getGlobalUserLevel(targetUser.id);
  const serverLvl = guildId ? getGuildUserLevel(guildId, targetUser.id) : { level: 1, xp: 0 };

  const dinoCountsLine = Object.values(DINO_TIERS)
    .flatMap(t => t.dinos)
    .map(d => ({ ...d, count: u.dinos[d.id] || 0 }))
    .filter(d => d.count > 0)
    .map(d => `${d.emoji} ×${d.count}`)
    .join(" • ") || "*None*";

  const weaponsLine = u.weapons.length
    ? u.weapons
        .map(wId => WEAPON_CATALOG.find(w => w.id === wId))
        .filter(Boolean)
        .map(w => `${w.emoji} **${w.name}**${u.equippedWeaponId === w.id ? " *(Equipped)*" : ""}`)
        .join(" • ")
    : "*None*";

  return new EmbedBuilder()
    .setColor(0x00A8FC)
    .setTitle(`${CUSTOM_EMOJI.noteAnim} ${targetUser.username}'s Stash`)
    .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
    .setDescription(
      `${CUSTOM_EMOJI.moneyAnim} **Cash:** ${formatVexa(u.balance)}\n` +
      `${CUSTOM_EMOJI.rank} **Level:** Server **Lv.${serverLvl.level}** • Global **Lv.${globalLvl.level}**\n` +
      `${CUSTOM_EMOJI.boostAnim} **Gems:** ${u.gems.toLocaleString()}\n` +
      `${CUSTOM_EMOJI.giveaway} **Lootboxes Available:** ${u.lootboxes.toLocaleString()}\n` +
      `${CUSTOM_EMOJI.shop} **Weapon Crates Available:** ${u.weaponCrates.toLocaleString()}\n\n` +
      `**Weapons Collection:**\n${weaponsLine}\n\n` +
      `**Dinosaurs:**\n${dinoCountsLine}`
    )
    .setTimestamp();
}

function executeGiveCurrency(actorUser, recipientUser, amount) {
  const amt = Math.floor(Number(amount) || 0);
  if (!recipientUser || recipientUser.bot) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Mention a valid non-bot user.` };
  }
  if (!Number.isFinite(amt) || amt <= 0) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Enter a positive amount greater than 0.` };
  }

  const isFounder = BOT_FOUNDER_IDS.has(actorUser.id);
  const recipientEcon = getEconomyUser(recipientUser.id);

  if (isFounder) {
    recipientEcon.balance += amt;
    saveEconomy();
    return {
      ok: true,
      text: `${CUSTOM_EMOJI.checkAnim} Granted **${formatVexa(amt)}** to ${recipientUser} (Founder Grant). Their balance: **${formatVexa(recipientEcon.balance)}**.`
    };
  }

  if (recipientUser.id === actorUser.id) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} You cannot send ${formatVexa(1)} to yourself.` };
  }

  const senderEcon = getEconomyUser(actorUser.id);
  if (senderEcon.balance < amt) {
    return {
      ok: false,
      text: `${CUSTOM_EMOJI.crossAnim} Insufficient balance! You have **${formatVexa(senderEcon.balance)}**, needed **${formatVexa(amt)}**.`
    };
  }

  senderEcon.balance -= amt;
  recipientEcon.balance += amt;
  saveEconomy();

  return {
    ok: true,
    text: `${CUSTOM_EMOJI.checkAnim} ${actorUser} sent **${formatVexa(amt)}** to ${recipientUser}! Your balance: **${formatVexa(senderEcon.balance)}**.`
  };
}
// ===== END BLOCK 1 =====

let economyDB = loadJSON("./economy.json", {});
let auctionsDB = loadJSON("./auctions.json", []);
let ecoServerConfigs = loadJSON("./server_configs.json", {});

function saveEconomy() {
  fs.writeFileSync("./economy.json", JSON.stringify(economyDB, null, 2));
}

function saveAuctions() {
  fs.writeFileSync("./auctions.json", JSON.stringify(auctionsDB, null, 2));
}

function saveEcoServerConfigs() {
  fs.writeFileSync("./server_configs.json", JSON.stringify(ecoServerConfigs, null, 2));
}

function getSelectedServerPrefix(guildId) {
  if (!guildId) return "In";
  const p = ecoServerConfigs[guildId]?.prefix;
  return ALLOWED_PREFIXES.includes(p) ? p : "In";
}

function setSelectedServerPrefix(guildId, prefix) {
  if (!guildId || !ALLOWED_PREFIXES.includes(prefix)) return;
  ecoServerConfigs[guildId] = { ...(ecoServerConfigs[guildId] || {}), prefix };
  saveEcoServerConfigs();
}

function makeDailyQuests() {
  return [
    { id: "hunt", label: "Hunt 10 dinosaurs", progress: 0, target: 10, rewardCoins: 150, rewardXp: 60, claimed: false },
    { id: "battle", label: "Complete 3 battles", progress: 0, target: 3, rewardCoins: 200, rewardXp: 90, claimed: false },
    { id: "gamble", label: "Play 5 gamble/mini-games", progress: 0, target: 5, rewardCoins: 180, rewardXp: 75, claimed: false }
  ];
}

function getEconomyUser(userId) {
  if (!economyDB[userId]) {
    economyDB[userId] = {
      balance: 250,
      gems: 0,
      lootboxes: 1,
      weaponCrates: 1,
      weapons: [],
      equippedWeaponId: null,
      dinos: {},
      warriors: [],
      lastDaily: 0,
      questDay: new Date().toDateString(),
      quests: makeDailyQuests()
    };
    saveEconomy();
  }
  const u = economyDB[userId];
  u.balance = Number.isFinite(u.balance) ? u.balance : 250;
  u.gems = Number.isFinite(u.gems) ? u.gems : 0;
  u.lootboxes = Number.isFinite(u.lootboxes) ? u.lootboxes : 0;
  u.weaponCrates = Number.isFinite(u.weaponCrates) ? u.weaponCrates : 0;
  u.weapons = Array.isArray(u.weapons) ? u.weapons : [];
  u.dinos = u.dinos && typeof u.dinos === "object" ? u.dinos : {};
  u.warriors = Array.isArray(u.warriors) ? u.warriors.slice(0, MAX_WARRIORS) : [];
  u.lastDaily = u.lastDaily || 0;

  if (u.questDay !== new Date().toDateString() || !Array.isArray(u.quests)) {
    u.questDay = new Date().toDateString();
    u.quests = makeDailyQuests();
  }
  return u;
}

function advanceQuest(userId, questId, amount = 1) {
  const u = getEconomyUser(userId);
  for (const q of u.quests) {
    if (q.id === questId && !q.claimed) {
      q.progress = Math.min(q.target, (q.progress || 0) + amount);
      if (q.progress >= q.target) {
        q.claimed = true;
        u.balance += q.rewardCoins;
        if (!levels[userId]) levels[userId] = { xp: 0, level: 1 };
        levels[userId].xp += q.rewardXp;
        saveLevels();
      }
    }
  }
  saveEconomy();
}

function findDinoByIdOrName(query) {
  if (!query) return null;
  const q = query.trim().toLowerCase().replace(/\s+/g, "_");
  for (const [tierKey, tierData] of Object.entries(DINO_TIERS)) {
    for (const d of tierData.dinos) {
      if (d.id === q || d.name.toLowerCase() === query.trim().toLowerCase()) {
        return { ...d, tierKey, tierLabel: tierData.label, tierData };
      }
    }
  }
  return null;
}

function rollRandomDino() {
  const entries = Object.entries(DINO_TIERS);
  const totalWeight = entries.reduce((acc, [, t]) => acc + t.weight, 0);
  let r = Math.random() * totalWeight;
  for (const [tierKey, tierData] of entries) {
    r -= tierData.weight;
    if (r <= 0) {
      const dino = tierData.dinos[Math.floor(Math.random() * tierData.dinos.length)];
      return { ...dino, tierKey, tierLabel: tierData.label, tierData };
    }
  }
  const d = DINO_TIERS.common.dinos[0];
  return { ...d, tierKey: "common", tierLabel: "Common", tierData: DINO_TIERS.common };
}

function getHuntRollsFromGems(gems) {
  return 1 + Math.min(4, Math.floor((gems || 0) / 3));
}

function getEquippedWeapon(u) {
  return u.equippedWeaponId ? WEAPON_CATALOG.find(w => w.id === u.equippedWeaponId) || null : null;
}

function performHunt(userId) {
  const u = getEconomyUser(userId);
  if (u.balance < HUNT_COST) {
    return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Hunting costs **${HUNT_COST}** currency. You have **${u.balance.toLocaleString()}**.` };
  }

  u.balance -= HUNT_COST;
  const rolls = getHuntRollsFromGems(u.gems);
  const caught = [];

  for (let i = 0; i < rolls; i++) {
    const dino = rollRandomDino();
    u.dinos[dino.id] = (u.dinos[dino.id] || 0) + 1;
    caught.push(dino);
  }

  let bonusDrop = null;
  const dropRoll = Math.random();
  if (dropRoll < 0.10) {
    u.weaponCrates += 1;
    bonusDrop = "🧰 **Weapon Crate x1**";
  } else if (dropRoll < 0.22) {
    u.lootboxes += 1;
    bonusDrop = "📦 **Lootbox x1**";
  }

  saveEconomy();
  advanceQuest(userId, "hunt", 1);

  const lines = caught.map(d => `${CUSTOM_EMOJI.arrow13} ${d.emoji} **${d.name}** (*${d.tierLabel}*)`);
  const embed = new EmbedBuilder()
    .setColor(caught[0]?.tierData?.color || 0x00A8FC)
    .setTitle(`${CUSTOM_EMOJI.game} Dinosaur Hunt Results`)
    .setDescription(
      `${CUSTOM_EMOJI.moneyAnim} Spent **${HUNT_COST}** currency • ${CUSTOM_EMOJI.boostAnim} Gems: **${u.gems}** (*${rolls} roll(s)*)\n\n` +
      `${lines.join("\n")}` +
      (bonusDrop ? `\n\n${CUSTOM_EMOJI.twinkleAnim} **Bonus Find:** ${bonusDrop}` : "")
    )
    .setFooter({ text: `Balance: ${u.balance.toLocaleString()}` })
    .setTimestamp();

  return { ok: true, embeds: [embed] };
}

function buildZooEmbed(targetUser) {
  const u = getEconomyUser(targetUser.id);
  const weapon = getEquippedWeapon(u);

  const tierSections = Object.entries(DINO_TIERS).map(([, tData]) => {
    const ownedInTier = tData.dinos
      .map(d => ({ ...d, count: u.dinos[d.id] || 0 }))
      .filter(d => d.count > 0);

    const text = ownedInTier.length
      ? ownedInTier.map(d => `${d.emoji} ${d.name} **x${d.count}**`).join(" • ")
      : "*None caught yet*";

    return `${CUSTOM_EMOJI.arrow13} **${tData.label}:** ${text}`;
  });

  const warriorText = u.warriors.length
    ? u.warriors.map((id, idx) => {
        const info = findDinoByIdOrName(id);
        return `${CUSTOM_EMOJI.rank} **#${idx + 1}** ${info ? `${info.emoji} ${info.name} (*${info.tierLabel}*)` : id}`;
      }).join("\n")
    : "*No warriors set yet (max 3)*";

  return new EmbedBuilder()
    .setColor(0x00A8FC)
    .setTitle(`${CUSTOM_EMOJI.cyanAnim} ${targetUser.username}'s Dino Zoo`)
    .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
    .setDescription(
      `${CUSTOM_EMOJI.moneyAnim} **Balance:** ${u.balance.toLocaleString()} | ${CUSTOM_EMOJI.boostAnim} **Gems:** ${u.gems} | 📦 **Lootboxes:** ${u.lootboxes} | 🧰 **Weapon Crates:** ${u.weaponCrates}\n` +
      `⚔️ **Equipped Weapon:** ${weapon ? `${weapon.emoji} **${weapon.name}** (+${weapon.atk} ATK, +${weapon.hp} HP, +${weapon.heal} Heal)` : "*None*"}\n\n` +
      `${CUSTOM_EMOJI.shubnubAnim} **Active Warriors (${u.warriors.length}/${MAX_WARRIORS}):**\n${warriorText}\n\n` +
      `${CUSTOM_EMOJI.magicBookAnim} **Dinosaur Collection:**\n${tierSections.join("\n")}`
    )
    .setTimestamp();
}

function performDaily(userId) {
  const u = getEconomyUser(userId);
  const now = Date.now();
  const oneDay = 24 * 60 * 60 * 1000;

  if (now - u.lastDaily < oneDay) {
    const remainingMs = oneDay - (now - u.lastDaily);
    const hours = Math.floor(remainingMs / 3600000);
    const mins = Math.floor((remainingMs % 3600000) / 60000);
    return { ok: false, text: `${CUSTOM_EMOJI.warningAnim} You already claimed your daily reward. Try again in **${hours}h ${mins}m**.` };
  }

  u.lastDaily = now;
  const coinReward = 350;
  const xpReward = 120;
  u.balance += coinReward;
  u.lootboxes += 1;

  if (!levels[userId]) levels[userId] = { xp: 0, level: 1 };
  levels[userId].xp += xpReward;
  saveLevels();
  saveEconomy();

  return {
    ok: true,
    text: `${CUSTOM_EMOJI.congratsAnim} **Daily Reward Claimed!** You received ${CUSTOM_EMOJI.moneyAnim} **+${coinReward}** currency, ${CUSTOM_EMOJI.twinkleAnim} **+${xpReward} XP**, and 📦 **+1 Lootbox**! Balance: **${u.balance.toLocaleString()}**.`
  };
}

function buildQuestEmbed(targetUser) {
  const u = getEconomyUser(targetUser.id);
  const lines = u.quests.map((q, i) => {
    const status = q.claimed ? `${CUSTOM_EMOJI.checkAnim} Completed` : `\`${q.progress}/${q.target}\``;
    return `${CUSTOM_EMOJI.arrow13} **${i + 1}. ${q.label}** — ${status}\n└ Reward: ${CUSTOM_EMOJI.moneyAnim} **+${q.rewardCoins}** currency & ${CUSTOM_EMOJI.twinkleAnim} **+${q.rewardXp}** XP`;
  });

  return new EmbedBuilder()
    .setColor(0x00A8FC)
    .setTitle(`${CUSTOM_EMOJI.noteAnim} ${targetUser.username}'s Daily Quests`)
    .setDescription(lines.join("\n\n"))
    .setFooter({ text: "Quests reset every day" })
    .setTimestamp();
}

function performOpenBox(userId, boxType) {
  const u = getEconomyUser(userId);
  if (boxType === "lootbox") {
    if (u.lootboxes < 1) return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} You don't have any **Lootboxes**.` };
    u.lootboxes -= 1;
    const gemsFound = Math.floor(Math.random() * 3) + 1;
    u.gems += gemsFound;
    const dino = rollRandomDino();
    u.dinos[dino.id] = (u.dinos[dino.id] || 0) + 1;
    saveEconomy();
    return { ok: true, text: `📦 Opened a **Lootbox** and got ${CUSTOM_EMOJI.boostAnim} **+${gemsFound} Gems** (Total: **${u.gems}**, boosts hunt finds!) and ${dino.emoji} **${dino.name}** (*${dino.tierLabel}*)!` };
  }

  if (boxType === "weapon") {
    if (u.weaponCrates < 1) return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} You don't have any **Weapon Crates**.` };
    u.weaponCrates -= 1;
    const weapon = WEAPON_CATALOG[Math.floor(Math.random() * WEAPON_CATALOG.length)];
    if (!u.weapons.includes(weapon.id)) u.weapons.push(weapon.id);
    if (!u.equippedWeaponId) u.equippedWeaponId = weapon.id;
    saveEconomy();
    return { ok: true, text: `🧰 Opened a **Weapon Crate** and unlocked ${weapon.emoji} **${weapon.name}** (+${weapon.atk} ATK, +${weapon.hp} HP, +${weapon.heal} Heal)!` };
  }

  return { ok: false, text: `${CUSTOM_EMOJI.crossAnim} Invalid crate type. Use \`lootbox\` or \`weapon\`.` };
}

function settleExpiredAuctions() {
  const now = Date.now();
  let changed = false;
  for (const auc of auctionsDB) {
    if (!auc.ended && now >= auc.endsAt) {
      auc.ended = true;
      changed = true;
      if (auc.highestBidderId) {
        const buyer = getEconomyUser(auc.highestBidderId);
        buyer.dinos[auc.dinoId] = (buyer.dinos[auc.dinoId] || 0) + 1;
        const seller = getEconomyUser(auc.sellerId);
        seller.balance += auc.highestBid;
      } else {
        const seller = getEconomyUser(auc.sellerId);
        seller.dinos[auc.dinoId] = (seller.dinos[auc.dinoId] || 0) + 1;
      }
    }
  }
  if (changed) {
    saveAuctions();
    saveEconomy();
  }
}

/* =========================================================
   BUILD 2: BATTLES, GAMBLING & MINI-GAMES
========================================================= */
function buildWarriorSquad(userId) {
  const u = getEconomyUser(userId);
  const weapon = getEquippedWeapon(u);
  let ids = [...u.warriors];

  if (ids.length === 0) {
    const owned = Object.entries(u.dinos)
      .filter(([, count]) => count > 0)
      .map(([id]) => findDinoByIdOrName(id))
      .filter(Boolean)
      .sort((a, b) => b.tierData.baseAtk - a.tierData.baseAtk);
    ids = owned.slice(0, MAX_WARRIORS).map(d => d.id);
  }

  return ids.map(id => {
    const d = findDinoByIdOrName(id);
    if (!d) return null;
    return {
      name: d.name,
      emoji: d.emoji,
      tierLabel: d.tierLabel,
      maxHp: d.tierData.baseHp + (weapon?.hp || 0),
      hp: d.tierData.baseHp + (weapon?.hp || 0),
      atk: d.tierData.baseAtk + (weapon?.atk || 0),
      heal: d.tierData.baseHeal + (weapon?.heal || 0)
    };
  }).filter(Boolean);
}

function simulateDinoBattle(teamA, teamB) {
  const logs = [];
  let round = 1;
  while (teamA.some(d => d.hp > 0) && teamB.some(d => d.hp > 0) && round <= 15) {
    const a = teamA.find(d => d.hp > 0);
    const b = teamB.find(d => d.hp > 0);

    const dmgA = Math.max(5, Math.floor(a.atk * (0.85 + Math.random() * 0.3)));
    b.hp = Math.max(0, b.hp - dmgA);
    a.hp = Math.min(a.maxHp, a.hp + Math.floor(a.heal * 0.4));

    if (b.hp > 0) {
      const dmgB = Math.max(5, Math.floor(b.atk * (0.85 + Math.random() * 0.3)));
      a.hp = Math.max(0, a.hp - dmgB);
      b.hp = Math.min(b.maxHp, b.hp + Math.floor(b.heal * 0.4));
      logs.push(`**R${round}:** ${a.emoji} ${a.name} hit for **${dmgA}** | ${b.emoji} ${b.name} hit for **${dmgB}**`);
    } else {
      logs.push(`**R${round}:** ${a.emoji} ${a.name} defeated ${b.emoji} **${b.name}**!`);
    }
    round++;
  }
  return { winner: teamA.some(d => d.hp > 0) ? "A" : "B", logs: logs.slice(-6) };
}

async function runDinoBattle(ctx, challenger, opponent, bet = 0) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const squadA = buildWarriorSquad(challenger.id);
  if (!squadA.length) return send({ content: "❌ You have no dinosaurs! Hunt some first." });

  const econA = getEconomyUser(challenger.id);
  if (bet > 0 && econA.balance < bet) return send({ content: `❌ You don't have **${bet.toLocaleString()}** currency to bet.` });

  if (!opponent || opponent.bot || opponent.id === challenger.id) {
    if (bet > 0) return send({ content: "❌ Mention another user to place a battle bet (`battle @user 10000`)." });
    const wildSquad = [rollRandomDino(), rollRandomDino(), rollRandomDino()].slice(0, squadA.length).map(d => ({
      name: `Wild ${d.name}`, emoji: d.emoji, maxHp: d.tierData.baseHp, hp: d.tierData.baseHp, atk: d.tierData.baseAtk, heal: d.tierData.baseHeal
    }));
    const result = simulateDinoBattle(squadA, wildSquad);
    advanceQuest(challenger.id, "battle", 1);
    const won = result.winner === "A";
    const xpGain = won ? 65 : 20;
    if (!levels[challenger.id]) levels[challenger.id] = { xp: 0, level: 1 };
    levels[challenger.id].xp += xpGain;
    saveLevels();

    let dropText = "";
    if (won && Math.random() < 0.35) {
      if (Math.random() < 0.5) { econA.lootboxes += 1; dropText = "\n📦 **Drop:** +1 Lootbox!"; }
      else { econA.weaponCrates += 1; dropText = "\n🧰 **Drop:** +1 Weapon Crate!"; }
      saveEconomy();
    }
    return send({ embeds: [new EmbedBuilder().setColor(won ? 0x22C55E : 0xEF4444).setTitle(won ? "⚔️ Wild Battle Victory!" : "💀 Wild Battle Defeat!").setDescription(`${result.logs.join("\n")}\n\n⭐ **Reward:** +${xpGain} XP${dropText}`).setTimestamp()] });
  }

  const squadB = buildWarriorSquad(opponent.id);
  if (!squadB.length) return send({ content: `❌ ${opponent.username} has no dinosaurs to battle with!` });
  const econB = getEconomyUser(opponent.id);
  if (bet > 0 && econB.balance < bet) return send({ content: `❌ ${opponent.username} doesn't have **${bet.toLocaleString()}** currency to match your bet.` });

  const acceptRow = new ActionRowBuilder().addComponents(
    new ButtonBuilder().setCustomId("pvp_accept").setLabel("Accept Battle").setEmoji("⚔️").setStyle(ButtonStyle.Success),
    new ButtonBuilder().setCustomId("pvp_decline").setLabel("Decline").setEmoji("❌").setStyle(ButtonStyle.Danger)
  );
  const msg = await send({ content: `${opponent}, **${challenger.username}** challenged you to a Dinosaur Battle${bet > 0 ? ` for **${bet.toLocaleString()}** currency` : " (XP Battle)"}!`, components: [acceptRow], fetchReply: true });
  const collector = msg.createMessageComponentCollector({ filter: i => i.user.id === opponent.id, time: 60000, max: 1 });

  collector.on("collect", async i => {
    if (i.customId === "pvp_decline") return i.update({ content: `❌ ${opponent.username} declined the battle.`, components: [] });
    if (bet > 0 && (econA.balance < bet || econB.balance < bet)) return i.update({ content: "❌ Insufficient balance.", components: [] });

    const res = simulateDinoBattle(squadA, squadB);
    const winnerUser = res.winner === "A" ? challenger : opponent;
    const loserUser = res.winner === "A" ? opponent : challenger;

    if (bet > 0) {
      getEconomyUser(winnerUser.id).balance += bet;
      getEconomyUser(loserUser.id).balance -= bet;
    }
    if (!levels[winnerUser.id]) levels[winnerUser.id] = { xp: 0, level: 1 };
    levels[winnerUser.id].xp += 100;
    saveLevels();

    let crateNote = "";
    if (Math.random() < 0.4) {
      getEconomyUser(winnerUser.id).weaponCrates += 1;
      crateNote = "\n🧰 **Bonus Drop:** +1 Weapon Crate!";
    }
    saveEconomy();
    advanceQuest(challenger.id, "battle", 1);
    advanceQuest(opponent.id, "battle", 1);

    await i.update({ content: "", embeds: [new EmbedBuilder().setColor(0xF59E0B).setTitle(`⚔️ ${challenger.username} vs ${opponent.username}`).setDescription(`${res.logs.join("\n")}\n\n🏆 **Winner:** ${winnerUser} (+100 XP${bet > 0 ? `, **+${bet.toLocaleString()}** currency` : ""})${crateNote}`).setTimestamp()], components: [] });
  });
}

function runCoinflip(userId, bet, sideInput = "heads") {
  const u = getEconomyUser(userId);
  if (!bet || bet < 1) return { content: "❌ Enter a valid bet amount." };
  if (u.balance < bet) return { content: `❌ Insufficient balance (**${u.balance.toLocaleString()}**).` };
  const choice = sideInput.toLowerCase().startsWith("t") ? "tails" : "heads";
  const result = Math.random() < 0.5 ? "heads" : "tails";
  const won = choice === result;
  u.balance += won ? bet : -bet;
  saveEconomy();
  advanceQuest(userId, "gamble", 1);
  return { content: `🪙 Flipped **${result.toUpperCase()}**! You chose **${choice.toUpperCase()}** and ${won ? `won **+${bet.toLocaleString()}**` : `lost **-${bet.toLocaleString()}**`}! Balance: **${u.balance.toLocaleString()}**.` };
}

function runSpin(userId, bet) {
  const u = getEconomyUser(userId);
  if (!bet || bet < 1) return { content: "❌ Enter a valid bet amount." };
  if (u.balance < bet) return { content: `❌ Insufficient balance (**${u.balance.toLocaleString()}**).` };
  const symbols = ["🦖", "🦕", "⚡", "👑", "💎"];
  const reels = [0, 1, 2].map(() => symbols[Math.floor(Math.random() * symbols.length)]);
  u.balance -= bet;
  let mult = 0;
  if (reels[0] === reels[1] && reels[1] === reels[2]) mult = reels[0] === "💎" ? 5 : 3;
  else if (reels[0] === reels[1] || reels[1] === reels[2] || reels[0] === reels[2]) mult = 1.5;
  const payout = Math.floor(bet * mult);
  u.balance += payout;
  saveEconomy();
  advanceQuest(userId, "gamble", 1);
  return { embeds: [new EmbedBuilder().setColor(payout > 0 ? 0x22C55E : 0xEF4444).setTitle("🎰 Dino Slots").setDescription(`**[ ${reels.join(" | ")} ]**\n\n${payout > 0 ? `🎉 Won **+${payout.toLocaleString()}** (${mult}x)!` : `💸 Lost **${bet.toLocaleString()}**!`}\nBalance: **${u.balance.toLocaleString()}**`)] };
}

async function runMines(ctx, user, bet, bombCount = 3) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const u = getEconomyUser(user.id);
  const bombs = Math.min(8, Math.max(1, bombCount || 3));
  if (!bet || bet < 1) return send({ content: "❌ Enter a valid bet amount." });
  if (u.balance < bet) return send({ content: `❌ Insufficient balance (**${u.balance.toLocaleString()}**).` });
  u.balance -= bet;
  saveEconomy();
  advanceQuest(user.id, "gamble", 1);

  const bombSet = new Set();
  while (bombSet.size < bombs) bombSet.add(Math.floor(Math.random() * 16));
  const revealed = new Set();
  let multiplier = 1.0;
  let ended = false;

  const buildRows = (revealAll = false) => {
    const rows = Array.from({ length: 4 }, (_, r) => new ActionRowBuilder().addComponents(Array.from({ length: 4 }, (_, c) => {
      const idx = r * 4 + c;
      const isBomb = bombSet.has(idx);
      const isOpen = revealed.has(idx) || revealAll;
      return new ButtonBuilder().setCustomId(`mine_${idx}`).setLabel(isOpen ? (isBomb ? "💣" : "💎") : "❓").setStyle(isOpen ? (isBomb ? ButtonStyle.Danger : ButtonStyle.Success) : ButtonStyle.Secondary).setDisabled(ended || revealed.has(idx));
    })));
    rows.push(new ActionRowBuilder().addComponents(new ButtonBuilder().setCustomId("mine_cashout").setLabel(`Cash Out (${Math.floor(bet * multiplier).toLocaleString()})`).setEmoji("💰").setStyle(ButtonStyle.Primary).setDisabled(ended || revealed.size === 0)));
    return rows;
  };

  const msg = await send({ content: `💣 **Mines (${bombs} bombs)** | Bet: **${bet.toLocaleString()}** | Multiplier: **${multiplier.toFixed(2)}x**`, components: buildRows(false), fetchReply: true });
  const collector = msg.createMessageComponentCollector({ filter: i => i.user.id === user.id, time: 180000 });

  collector.on("collect", async i => {
    if (i.customId === "mine_cashout") {
      ended = true;
      const winAmt = Math.floor(bet * multiplier);
      u.balance += winAmt;
      saveEconomy();
      collector.stop("cashout");
      return i.update({ content: `💰 **Cashed Out!** Won **+${winAmt.toLocaleString()}**! Balance: **${u.balance.toLocaleString()}**`, components: buildRows(true) });
    }
    const idx = parseInt(i.customId.split("_")[1], 10);
    if (bombSet.has(idx)) {
      ended = true;
      collector.stop("boom");
      return i.update({ content: `💥 **BOOM!** You hit a bomb and lost **${bet.toLocaleString()}**!`, components: buildRows(true) });
    }
    revealed.add(idx);
    multiplier = +(multiplier + 0.25 + bombs * 0.06).toFixed(2);
    await i.update({ content: `💣 **Mines (${bombs} bombs)** | Bet: **${bet.toLocaleString()}** | Multiplier: **${multiplier.toFixed(2)}x**`, components: buildRows(false) });
  });
}

async function runRps(ctx, p1, p2, bet = 0) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const isBot = !p2 || p2.bot || p2.id === p1.id;
  if (bet > 0) {
    if (getEconomyUser(p1.id).balance < bet) return send({ content: "❌ Insufficient balance." });
    if (!isBot && getEconomyUser(p2.id).balance < bet) return send({ content: `❌ ${p2.username} lacks currency for this bet.` });
  }
  advanceQuest(p1.id, "gamble", 1);

  const row = new ActionRowBuilder().addComponents(
    new ButtonBuilder().setCustomId("rps_rock").setLabel("Rock").setEmoji("🪨").setStyle(ButtonStyle.Secondary),
    new ButtonBuilder().setCustomId("rps_paper").setLabel("Paper").setEmoji("📄").setStyle(ButtonStyle.Secondary),
    new ButtonBuilder().setCustomId("rps_scissors").setLabel("Scissors").setEmoji("✂️").setStyle(ButtonStyle.Secondary)
  );
  const choices = {};
  const msg = await send({ content: `✊ **Rock Paper Scissors:** ${p1} vs ${isBot ? "Bot" : p2}${bet > 0 ? ` (Bet: **${bet.toLocaleString()}**)` : ""}\nPick your move!`, components: [row], fetchReply: true });
  const collector = msg.createMessageComponentCollector({ filter: i => i.user.id === p1.id || (!isBot && i.user.id === p2.id), time: 60000 });

  collector.on("collect", async i => {
    choices[i.user.id] = i.customId.split("_")[1];
    if (isBot) choices.bot = ["rock", "paper", "scissors"][Math.floor(Math.random() * 3)];
    const ready = isBot ? Boolean(choices[p1.id]) : Boolean(choices[p1.id] && choices[p2.id]);
    if (!ready) return i.reply({ content: "✅ Move locked in! Waiting for opponent...", ephemeral: true });

    collector.stop("done");
    const c1 = choices[p1.id], c2 = isBot ? choices.bot : choices[p2.id];
    const beats = { rock: "scissors", paper: "rock", scissors: "paper" };
    let outcome = "🤝 It's a tie!";
    if (c1 !== c2) {
      const p1Won = beats[c1] === c2;
      if (bet > 0) {
        getEconomyUser(p1.id).balance += p1Won ? bet : -bet;
        if (!isBot) getEconomyUser(p2.id).balance += p1Won ? -bet : bet;
        saveEconomy();
      }
      outcome = p1Won ? `🎉 **${p1.username}** wins${bet > 0 ? ` **+${bet.toLocaleString()}**` : ""}!` : `🎉 **${isBot ? "Bot" : p2.username}** wins${bet > 0 ? ` **+${bet.toLocaleString()}**` : ""}!`;
    }
    await i.update({ content: `${p1.username}: **${c1.toUpperCase()}** vs ${isBot ? "Bot" : p2.username}: **${c2.toUpperCase()}**\n${outcome}`, components: [] });
  });
}

async function runTypingRace(ctx, user, bet) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const u = getEconomyUser(user.id);
  if (!bet || bet < 1) return send({ content: "❌ Specify a valid bet amount (`typingrace 100`)." });
  if (u.balance < bet) return send({ content: `❌ Insufficient balance (**${u.balance.toLocaleString()}**).` });
  u.balance -= bet;
  saveEconomy();
  advanceQuest(user.id, "gamble", 1);

  const wordPool = ["velociraptor", "extinction", "meteorite", "predator", "jurassic", "fossil", "carnivore", "evolution", "chronicle", "amber"];
  const words = Array.from({ length: 6 }, () => wordPool[Math.floor(Math.random() * wordPool.length)]);
  let idx = 0, multiplier = 1.0;

  await send({ content: `⌨️ **Typing Race Started!** Entry Bet: **${bet.toLocaleString()}**\nEach word adds **+0.25x**—missing or mistyping **ONE** word loses everything!\n\n👉 Word 1/${words.length}: **\`${words[0]}\`**` });
  const collector = ctx.channel.createMessageCollector({ filter: m => m.author.id === user.id, time: 45000 });

  collector.on("collect", async m => {
    const typed = m.content.trim().toLowerCase();
    if (typed !== words[idx]) {
      collector.stop("mistake");
      return m.reply(`💥 **Wrong word!** You typed \`${typed}\` instead of \`${words[idx]}\` and lost your **${bet.toLocaleString()}** bet!`);
    }
    idx++;
    multiplier = +(1 + idx * 0.25).toFixed(2);
    if (idx >= words.length) {
      collector.stop("finished");
      const payout = Math.floor(bet * multiplier);
      u.balance += payout;
      saveEconomy();
      return m.reply(`🏆 **Flawless Typing Race!** Completed all ${words.length} words at **${multiplier}x** and won **+${payout.toLocaleString()}**! Balance: **${u.balance.toLocaleString()}**`);
    }
    collector.resetTimer({ time: 45000 });
    await m.reply(`✅ **${multiplier}x**! Next word (${idx + 1}/${words.length}): **\`${words[idx]}\`**`);
  });

  collector.on("end", (_, reason) => {
    if (reason === "time") ctx.channel.send(`⏱️ ${user}, time ran out! You lost your **${bet.toLocaleString()}** bet.`);
  });
}

async function runUno(ctx, p1, p2, bet = 0) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const isBot = !p2 || p2.bot || p2.id === p1.id;
  if (bet > 0) {
    if (getEconomyUser(p1.id).balance < bet) return send({ content: "❌ Insufficient balance." });
    if (!isBot && getEconomyUser(p2.id).balance < bet) return send({ content: `❌ ${p2.username} lacks currency.` });
  }
  advanceQuest(p1.id, "gamble", 1);

  const colors = ["🔴", "🟡", "🟢", "🔵"];
  const drawCard = () => ({ color: colors[Math.floor(Math.random() * 4)], num: Math.floor(Math.random() * 9) + 1 });
  const hands = { [p1.id]: Array.from({ length: 5 }, drawCard), [isBot ? "bot" : p2.id]: Array.from({ length: 5 }, drawCard) };
  let topCard = drawCard(), turn = p1.id;

  const renderButtons = uid => {
    const row = new ActionRowBuilder();
    (hands[uid] || []).slice(0, 4).forEach((c, i) => {
      const playable = c.color === topCard.color || c.num === topCard.num;
      row.addComponents(new ButtonBuilder().setCustomId(`uno_play_${i}`).setLabel(`${c.color} ${c.num}`).setStyle(playable ? ButtonStyle.Success : ButtonStyle.Secondary).setDisabled(!playable));
    });
    row.addComponents(new ButtonBuilder().setCustomId("uno_draw").setLabel("Draw").setEmoji("🃏").setStyle(ButtonStyle.Primary));
    return [row];
  };

  const msg = await send({ content: `🃏 **UNO Match** | Top Card: **${topCard.color} ${topCard.num}**\n🎯 Turn: <@${turn}> (${hands[turn].length} cards)`, components: renderButtons(turn), fetchReply: true });
  const collector = msg.createMessageComponentCollector({ filter: i => i.user.id === turn, time: 180000 });

  collector.on("collect", async i => {
    if (i.customId === "uno_draw") hands[turn].push(drawCard());
    else topCard = hands[turn].splice(parseInt(i.customId.split("_")[2], 10), 1)[0];

    if (hands[turn].length === 0) {
      collector.stop("win");
      if (bet > 0) {
        getEconomyUser(turn).balance += bet;
        const loserId = turn === p1.id ? (isBot ? null : p2.id) : p1.id;
        if (loserId) getEconomyUser(loserId).balance -= bet;
        saveEconomy();
      }
      return i.update({ content: `🎉 **UNO!** <@${turn}> emptied their hand and won${bet > 0 ? ` **+${bet.toLocaleString()}**` : ""}!`, components: [] });
    }

    turn = turn === p1.id ? (isBot ? "bot" : p2.id) : p1.id;
    if (isBot && turn === "bot") {
      const idx = hands.bot.findIndex(c => c.color === topCard.color || c.num === topCard.num);
      if (idx !== -1) topCard = hands.bot.splice(idx, 1)[0]; else hands.bot.push(drawCard());
      if (hands.bot.length === 0) {
        collector.stop("botwin");
        if (bet > 0) { getEconomyUser(p1.id).balance -= bet; saveEconomy(); }
        return i.update({ content: `🤖 **Bot called UNO and won!**${bet > 0 ? ` (-${bet.toLocaleString()})` : ""}`, components: [] });
      }
      turn = p1.id;
    }

    await i.update({ content: `🃏 **UNO Match** | Top Card: **${topCard.color} ${topCard.num}**\n🎯 Turn: <@${turn}> (${hands[turn].length} cards)`, components: renderButtons(turn) });
  });
}

async function runChess(ctx, p1, p2, bet = 0) {
  const send = payload => (ctx.reply ? ctx.reply(payload) : ctx.channel.send(payload));
  const isBot = !p2 || p2.bot || p2.id === p1.id;
  if (bet > 0) {
    if (getEconomyUser(p1.id).balance < bet) return send({ content: "❌ Insufficient balance." });
    if (!isBot && getEconomyUser(p2.id).balance < bet) return send({ content: `❌ ${p2.username} lacks currency.` });
  }
  advanceQuest(p1.id, "gamble", 1);

  const board = [
    ["♜","♞","♝","♛","♚","♝","♞","♜"],
    ["♟","♟","♟","♟","♟","♟","♟","♟"],
    ["·","·","·","·","·","·","·","·"],
    ["·","·","·","·","·","·","·","·"],
    ["·","·","·","·","·","·","·","·"],
    ["·","·","·","·","·","·","·","·"],
    ["♙","♙","♙","♙","♙","♙","♙","♙"],
    ["♖","♘","♗","♕","♔","♗","♘","♖"]
  ];
  const whitePieces = new Set(["♙","♖","♘","♗","♕","♔"]);
  const blackPieces = new Set(["♟","♜","♞","♝","♛","♚"]);
  let whiteTurn = true;

  const render = () => "```\n" + board.map((r, i) => `${8 - i} ${r.join(" ")}`).join("\n") + "\n  a b c d e f g h\n```";
  const parseSq = sq => /^[a-h][1-8]$/.test(sq) ? { col: sq.charCodeAt(0) - 97, row: 8 - parseInt(sq[1], 10) } : null;

  await send({ content: `♟️ **Chess:** ${p1} (White) vs ${isBot ? "Bot" : p2} (Black)${bet > 0 ? ` | Bet: **${bet.toLocaleString()}**` : ""}\nType moves like \`e2 e4\` or \`resign\`.\n${render()}` });
  const collector = ctx.channel.createMessageCollector({ filter: m => m.author.id === (whiteTurn ? p1.id : (isBot ? "" : p2.id)), time: 10 * 60 * 1000 });

  collector.on("collect", async m => {
    const txt = m.content.trim().toLowerCase();
    if (txt === "resign") {
      collector.stop("resign");
      const winnerId = whiteTurn ? (isBot ? null : p2.id) : p1.id;
      if (bet > 0) {
        getEconomyUser(m.author.id).balance -= bet;
        if (winnerId) getEconomyUser(winnerId).balance += bet;
        saveEconomy();
      }
      return m.reply(`🏳️ ${m.author.username} resigned!${bet > 0 ? ` (**${bet.toLocaleString()}** settled)` : ""}`);
    }
    const parts = txt.split(/\s+/);
    if (parts.length !== 2) return;
    const from = parseSq(parts[0]), to = parseSq(parts[1]);
    if (!from || !to) return;

    const piece = board[from.row][from.col];
    if (!(whiteTurn ? whitePieces : blackPieces).has(piece)) return m.reply("⚠️ Select one of your own pieces.").then(x => setTimeout(() => x.delete().catch(() => {}), 3000));

    const captured = board[to.row][to.col];
    board[to.row][to.col] = piece;
    board[from.row][from.col] = "·";

    if (captured === "♚" || captured === "♔") {
      collector.stop("king");
      if (bet > 0) {
        getEconomyUser(m.author.id).balance += bet;
        const loserId = whiteTurn ? (isBot ? null : p2.id) : p1.id;
        if (loserId) getEconomyUser(loserId).balance -= bet;
        saveEconomy();
      }
      return m.reply(`👑 **Checkmate / King Captured!** ${m.author} wins${bet > 0 ? ` **+${bet.toLocaleString()}**` : ""}!\n${render()}`);
    }

    whiteTurn = !whiteTurn;
    if (isBot && !whiteTurn) {
      const moves = [];
      for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) if (blackPieces.has(board[r][c]) && r + 1 < 8 && !blackPieces.has(board[r + 1][c])) moves.push({ fr: r, fc: c, tr: r + 1, tc: c });
      if (moves.length) { const mv = moves[Math.floor(Math.random() * moves.length)]; board[mv.tr][mv.tc] = board[mv.fr][mv.fc]; board[mv.fr][mv.fc] = "·"; }
      whiteTurn = true;
    }
    await m.reply({ content: `Turn: **${whiteTurn ? p1.username : (isBot ? "Bot" : p2.username)}**\n${render()}` });
  });
}

/* =========================
   DISCORD CLIENT
========================= */
const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildInvites,
    GatewayIntentBits.GuildVoiceStates,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildMessageReactions
  ],
  partials: [
    Partials.GuildMember,
    Partials.User,
    Partials.Message,
    Partials.Channel,
    Partials.Reaction
  ]
});

const inviteCache = new Map();

function updateServerCountPresence() {
  if (!client.user) return;
  const count = client.guilds.cache.size;
  client.user.setPresence({
    activities: [
      {
        name: `managing ${count} ${count === 1 ? "server" : "servers"}`,
        type: ActivityType.Playing
      }
    ],
    status: "online"
  });
}

async function executeQueuedCommand(discordClient, job) {
  if (!job || typeof job !== "object") throw new Error("Invalid queue job payload.");

  const action = String(job.action || job.command || "").toLowerCase();

  if (action === "broadcast") {
    const text = String(job.message || job.text || "").trim();
    if (!text) throw new Error("Broadcast message is empty.");
    if (job.channelId) {
      const ch = await discordClient.channels.fetch(job.channelId).catch(() => null);
      if (!ch || !ch.isTextBased()) throw new Error("Target channel not found or not text-based.");
      await ch.send(text);
      return `Sent broadcast to #${ch.name || ch.id}.`;
    }
    console.log("[PANEL BROADCAST]:", text);
    return "Logged broadcast on bot console.";
  }

  if (action === "sync_guild") {
    const guild = job.guildId ? discordClient.guilds.cache.get(job.guildId) : null;
    if (!guild) throw new Error("Guild not found in bot cache.");
    await syncGuildSnapshot(guild, { pingMs: discordClient.ws.ping });
    return `Synced guild snapshot for ${guild.name} (${guild.id}).`;
  }

  if (action === "refresh_presence") {
    updateServerCountPresence();
    return `Refreshed presence (${discordClient.guilds.cache.size} servers).`;
  }

  throw new Error(`Unsupported queued action: ${action || "unknown"}`);
}

/* =========================
   SLASH COMMAND DEFINITIONS (GLOBAL)
========================= */
const commands = [
  new SlashCommandBuilder()
    .setName("setpin")
    .setDescription("Set or change your server's Owner Security PIN (Server Owner Only)")
    .addStringOption(o =>
      o.setName("pin")
        .setDescription("New security PIN (min 4 characters)")
        .setRequired(true)
    )
    .addStringOption(o =>
      o.setName("old_pin")
        .setDescription("Current PIN (required if changing an existing PIN)")
        .setRequired(false)
    ),

  new SlashCommandBuilder()
    .setName("autorole")
    .setDescription("Manage automatic roles assigned when a member joins (Admin Only)")
    .addSubcommand(sub =>
      sub.setName("add")
        .setDescription("Add a role to automatically give new members on join")
        .addRoleOption(o =>
          o.setName("role")
            .setDescription("Role to assign automatically on join")
            .setRequired(true)
        )
        .addBooleanOption(o =>
          o.setName("include_bots")
            .setDescription("Also assign this role to bots when they join? (default: false)")
            .setRequired(false)
        )
    )
    .addSubcommand(sub =>
      sub.setName("remove")
        .setDescription("Remove a role from auto-join assignment")
        .addRoleOption(o =>
          o.setName("role")
            .setDescription("Role to remove")
            .setRequired(true)
        )
    )
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("View all active auto-join roles in this server")
    )
    .addSubcommand(sub =>
      sub.setName("clear")
        .setDescription("Remove all auto-join roles in this server")
    ),
   
  new SlashCommandBuilder()
    .setName("embed")
    .setDescription("Mimu-like custom embed builder & editor for Level, Welcome, Goodbye & Boost (Admin Only)")
    .addSubcommand(sub =>
      sub.setName("set")
        .setDescription("Create or partially update a custom event embed (only provided fields change)")
        .addStringOption(o =>
          o.setName("event")
            .setDescription("Target event")
            .setRequired(true)
            .addChoices(
              { name: "Level Up", value: "level" },
              { name: "Welcome", value: "welcome" },
              { name: "Goodbye", value: "goodbye" },
              { name: "Boost", value: "boost" }
            )
        )
        .addBooleanOption(o =>
          o.setName("enabled")
            .setDescription("Enable or disable this custom embed (optional — keeps current state if omitted)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("title")
            .setDescription("Embed title (supports variables; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("description")
            .setDescription("Embed description (supports variables; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("color")
            .setDescription("Hex color e.g. #00A8FC or 8600FF")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("thumbnail")
            .setDescription("{server_thumbnail}, {server_icon}, {user_avatar}, {bot_avatar}, URL, or 'none'")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("banner")
            .setDescription("Custom banner link (https://...), {server_banner}, {user_avatar}, or 'none'")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("footer")
            .setDescription("Embed footer text (supports variables; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("content")
            .setDescription("Optional message text above embed (supports variables; pass 'none' to remove)")
            .setRequired(false)
        )
    )
    .addSubcommand(sub =>
      sub.setName("edit")
        .setDescription("Edit specific fields of an existing event embed without starting over")
        .addStringOption(o =>
          o.setName("event")
            .setDescription("Target event to edit")
            .setRequired(true)
            .addChoices(
              { name: "Level Up", value: "level" },
              { name: "Welcome", value: "welcome" },
              { name: "Goodbye", value: "goodbye" },
              { name: "Boost", value: "boost" }
            )
        )
        .addBooleanOption(o =>
          o.setName("enabled")
            .setDescription("Turn this custom embed on or off")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("title")
            .setDescription("New title (keeps existing if omitted; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("description")
            .setDescription("New description (keeps existing if omitted; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("color")
            .setDescription("New hex color e.g. #00A8FC (keeps existing if omitted)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("thumbnail")
            .setDescription("New thumbnail URL or {server_thumbnail}/{user_avatar} (pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("banner")
            .setDescription("New banner URL or {server_banner} (pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("footer")
            .setDescription("New footer text (keeps existing if omitted; pass 'none' to remove)")
            .setRequired(false)
        )
        .addStringOption(o =>
          o.setName("content")
            .setDescription("New message text above embed (keeps existing if omitted; pass 'none' to remove)")
            .setRequired(false)
        )
    )
    .addSubcommand(sub =>
      sub.setName("view")
        .setDescription("Inspect the raw saved configuration & placeholders of an event embed")
        .addStringOption(o =>
          o.setName("event")
            .setDescription("Target event")
            .setRequired(true)
            .addChoices(
              { name: "Level Up", value: "level" },
              { name: "Welcome", value: "welcome" },
              { name: "Goodbye", value: "goodbye" },
              { name: "Boost", value: "boost" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("preview")
        .setDescription("Preview how an event's embed renders with sample data")
        .addStringOption(o =>
          o.setName("event")
            .setDescription("Target event")
            .setRequired(true)
            .addChoices(
              { name: "Level Up", value: "level" },
              { name: "Welcome", value: "welcome" },
              { name: "Goodbye", value: "goodbye" },
              { name: "Boost", value: "boost" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("clear")
        .setDescription("Reset an event embed back to default")
        .addStringOption(o =>
          o.setName("event")
            .setDescription("Target event")
            .setRequired(true)
            .addChoices(
              { name: "Level Up", value: "level" },
              { name: "Welcome", value: "welcome" },
              { name: "Goodbye", value: "goodbye" },
              { name: "Boost", value: "boost" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("variables")
        .setDescription("View all available variables for the embed builder")
    ),
   
  new SlashCommandBuilder()
    .setName("test")
    .setDescription("Simulate Level Up, Welcome, Goodbye, Boost, or All event messages (Admin Only)")
    .addStringOption(o =>
      o.setName("event")
        .setDescription("Which event to simulate (default: All)")
        .setRequired(false)
        .addChoices(
          { name: "All Events (Level, Welcome, Goodbye & Boost)", value: "all" },
          { name: "Level Up (Per-Server + Global)", value: "level" },
          { name: "Welcome Message", value: "welcome" },
          { name: "Goodbye Message", value: "goodbye" },
          { name: "Boost Message", value: "boost" }
        )
    )
    .addUserOption(o =>
      o.setName("user")
        .setDescription("Target user to simulate with (default: you)")
        .setRequired(false)
    ),
   
  new SlashCommandBuilder()
    .setName("unlock")
    .setDescription("Unlock major owner actions for 10 minutes (Server Owner Only)")
    .addStringOption(o =>
      o.setName("pin")
        .setDescription("Your server's Owner Security PIN")
        .setRequired(true)
    ),

  new SlashCommandBuilder()
    .setName("lock")
    .setDescription("Immediately lock your Owner Security session (Server Owner Only)"),

  new SlashCommandBuilder()
    .setName("staff")
    .setDescription("Manage per-server staff roles and hierarchy (Server Owner Only)")
    .addSubcommand(sub =>
      sub.setName("add")
        .setDescription("Assign a staff role to a user in this server")
        .addUserOption(o => o.setName("user").setDescription("Target user").setRequired(true))
        .addStringOption(o =>
          o.setName("role")
            .setDescription("Staff role to assign")
            .setRequired(true)
            .addChoices(
              { name: "CEO / Chief", value: "ceo" },
              { name: "Senior Admin", value: "senior_admin" },
              { name: "Junior Admin", value: "junior_admin" },
              { name: "Manager", value: "manager" },
              { name: "Senior Moderator", value: "senior_moderator" },
              { name: "Junior Moderator", value: "junior_moderator" },
              { name: "Support Staff", value: "support_staff" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("remove")
        .setDescription("Remove a staff role from a user in this server")
        .addUserOption(o => o.setName("user").setDescription("Target user").setRequired(true))
        .addStringOption(o =>
          o.setName("role")
            .setDescription("Staff role to remove")
            .setRequired(true)
            .addChoices(
              { name: "CEO / Chief", value: "ceo" },
              { name: "Senior Admin", value: "senior_admin" },
              { name: "Junior Admin", value: "junior_admin" },
              { name: "Manager", value: "manager" },
              { name: "Senior Moderator", value: "senior_moderator" },
              { name: "Junior Moderator", value: "junior_moderator" },
              { name: "Support Staff", value: "support_staff" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("unlinkrole")
        .setDescription("Unlink a Discord @Role from a staff hierarchy tier")
        .addStringOption(o =>
          o.setName("tier")
            .setDescription("Staff hierarchy tier")
            .setRequired(true)
            .addChoices(
              { name: "CEO / Chief", value: "ceo" },
              { name: "Senior Admin", value: "senior_admin" },
              { name: "Junior Admin", value: "junior_admin" },
              { name: "Manager", value: "manager" },
              { name: "Senior Moderator", value: "senior_moderator" },
              { name: "Junior Moderator", value: "junior_moderator" },
              { name: "Support Staff", value: "support_staff" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("linkrole")
        .setDescription("Link a Discord @Role to a staff hierarchy tier")
        .addStringOption(o =>
          o.setName("tier")
            .setDescription("Staff hierarchy tier")
            .setRequired(true)
            .addChoices(
              { name: "CEO / Chief", value: "ceo" },
              { name: "Senior Admin", value: "senior_admin" },
              { name: "Junior Admin", value: "junior_admin" },
              { name: "Manager", value: "manager" },
              { name: "Senior Moderator", value: "senior_moderator" },
              { name: "Junior Moderator", value: "junior_moderator" },
              { name: "Support Staff", value: "support_staff" }
            )
        )
        .addRoleOption(o =>
          o.setName("role")
            .setDescription("Discord role to link (leave empty to unlink)")
            .setRequired(false)
        )
    )
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("View all assigned staff roles in this server")
    ),

  new SlashCommandBuilder()
    .setName("elevate")
    .setDescription("Escalate the current ticket to the Server Owner or CEO")
    .addStringOption(o =>
      o.setName("target")
        .setDescription("Who to escalate this ticket to")
        .setRequired(true)
        .addChoices(
          { name: "Owner", value: "owner" },
          { name: "CEO / Chief", value: "ceo" }
        )
    )
    .addStringOption(o =>
      o.setName("reason")
        .setDescription("Reason (e.g., payment/cash matter or cannot assist further)")
        .setRequired(false)
    ),

  new SlashCommandBuilder()
    .setName("setchannel")
    .setDescription("Set a channel for a specific bot feature (Admin Only)")
    .addStringOption(o =>
      o.setName("feature")
        .setDescription("Choose which feature channel to configure")
        .setRequired(true)
        .addChoices(
          { name: "Welcome", value: "welcome" },
          { name: "Goodbye", value: "goodbye" },
          { name: "Boost", value: "boost" },
          { name: "Level Up", value: "level" },
          { name: "Invite Log", value: "invite" },
          { name: "Ticket Log", value: "ticket" },
          { name: "Join-to-Create VC", value: "jtc" },
          { name: "Message Log (Edits & Deletes)", value: "msglog" },
          { name: "Moderation Log (AutoMod, Anti-Nuke, Bans/Mutes/Warns)", value: "modlog" },
          { name: "Anti-Nuke Log", value: "antinuke" }
        )
    )
    .addChannelOption(o =>
      o.setName("channel")
        .setDescription("Target channel (leave empty to disable)")
        .setRequired(false)
    ),

  new SlashCommandBuilder()
    .setName("setmessage")
    .setDescription("Customize automated Welcome, Goodbye, or Boost messages (Admin Only)")
    .addStringOption(o =>
      o.setName("type")
        .setDescription("Which automated message to customize")
        .setRequired(true)
        .addChoices(
          { name: "Welcome Message", value: "welcome" },
          { name: "Goodbye Message", value: "goodbye" },
          { name: "Boost Message", value: "boost" }
        )
    )
    .addStringOption(o =>
      o.setName("message")
        .setDescription("Placeholders: {user}, {username}, {server}, {memberCount}")
        .setRequired(true)
    ),

  new SlashCommandBuilder()
    .setName("badword")
    .setDescription("Manage per-server AutoMod bad words & punishment durations (Admin Only)")
    .addSubcommand(sub =>
      sub.setName("add")
        .setDescription("Add a word/phrase to this server's warn, mute, or ban list")
        .addStringOption(o =>
          o.setName("tier")
            .setDescription("Punishment tier")
            .setRequired(true)
            .addChoices(
              { name: "Warn", value: "warn" },
              { name: "Mute", value: "mute" },
              { name: "Ban", value: "ban" }
            )
        )
        .addStringOption(o =>
          o.setName("word")
            .setDescription("Word or phrase to block in this server")
            .setRequired(true)
        )
    )
    .addSubcommand(sub =>
      sub.setName("remove")
        .setDescription("Remove a word/phrase from this server's list")
        .addStringOption(o =>
          o.setName("tier")
            .setDescription("Punishment tier")
            .setRequired(true)
            .addChoices(
              { name: "Warn", value: "warn" },
              { name: "Mute", value: "mute" },
              { name: "Ban", value: "ban" }
            )
        )
        .addStringOption(o =>
          o.setName("word")
            .setDescription("Word or phrase to remove")
            .setRequired(true)
        )
    )
    .addSubcommand(sub =>
      sub.setName("punishment")
        .setDescription("Set punishment duration for AutoMod Ban, AutoMod Mute, or Anti-Spam Mute")
        .addStringOption(o =>
          o.setName("type")
            .setDescription("Which automated punishment duration to set")
            .setRequired(true)
            .addChoices(
              { name: "AutoMod Ban (perm or e.g. 1d, 7d)", value: "ban" },
              { name: "AutoMod Mute (e.g. 30m, 2h, 1d)", value: "mute" },
              { name: "Anti-Spam Mute (e.g. 5m, 10m, 1h)", value: "spam" }
            )
        )
        .addStringOption(o =>
          o.setName("duration")
            .setDescription("Use 'perm' (for ban) or a duration like 10m, 2h, 7d")
            .setRequired(true)
        )
    )
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("View this server's configured bad words & punishment durations")
        .addStringOption(o =>
          o.setName("tier")
            .setDescription("Punishment tier (optional)")
            .setRequired(false)
            .addChoices(
              { name: "Warn", value: "warn" },
              { name: "Mute", value: "mute" },
              { name: "Ban", value: "ban" }
            )
        )
    ),

  new SlashCommandBuilder()
    .setName("leveladd")
    .setDescription("Add levels to a user (Admin Only)")
    .addUserOption(o => o.setName("user").setDescription("The target user").setRequired(true))
    .addIntegerOption(o => o.setName("amount").setDescription("Amount of levels to add").setRequired(true)),

  new SlashCommandBuilder()
    .setName("ban")
    .setDescription("Ban a user temporarily or permanently (Admin Only)")
    .addUserOption(o => o.setName("user").setDescription("The user to ban").setRequired(true))
    .addStringOption(o => o.setName("duration").setDescription("Ban duration (e.g. perm, 1h, 7d)").setRequired(true))
    .addStringOption(o => o.setName("reason").setDescription("Reason for ban").setRequired(false)),

  new SlashCommandBuilder()
    .setName("unban")
    .setDescription("Unban a user by their ID (Admin Only)")
    .addStringOption(o => o.setName("user_id").setDescription("The user's ID").setRequired(true)),

  new SlashCommandBuilder()
    .setName("warnlist")
    .setDescription("View warnings for a user")
    .addUserOption(o => o.setName("user").setDescription("The user to check").setRequired(true)),

  new SlashCommandBuilder()
    .setName("warn")
    .setDescription("Warn a user")
    .addUserOption(o => o.setName("user").setDescription("The user to warn").setRequired(true))
    .addStringOption(o => o.setName("reason").setDescription("Reason for warning").setRequired(false)),

  new SlashCommandBuilder()
    .setName("removewarn")
    .setDescription("Remove a specific warning from a user")
    .addUserOption(o => o.setName("user").setDescription("The target user").setRequired(true))
    .addIntegerOption(o => o.setName("number").setDescription("The warning number to remove").setRequired(true)),

  new SlashCommandBuilder()
    .setName("clearwarn")
    .setDescription("Clear all warnings for a user")
    .addUserOption(o => o.setName("user").setDescription("The target user").setRequired(true)),

  new SlashCommandBuilder()
    .setName("mutehistory")
    .setDescription("View mute history of a user")
    .addUserOption(o => o.setName("user").setDescription("The user to check").setRequired(true)),

  new SlashCommandBuilder()
    .setName("mute")
    .setDescription("Mute/timeout a user")
    .addUserOption(o => o.setName("user").setDescription("The user to mute").setRequired(true))
    .addStringOption(o => o.setName("reason").setDescription("Reason for mute").setRequired(false)),

  new SlashCommandBuilder()
    .setName("unmute")
    .setDescription("Unmute a user")
    .addUserOption(o => o.setName("user").setDescription("The user to unmute").setRequired(true)),

  new SlashCommandBuilder()
    .setName("banhistory")
    .setDescription("View ban history of a user")
    .addUserOption(o => o.setName("user").setDescription("The user to check").setRequired(true)),

  new SlashCommandBuilder()
    .setName("level")
    .setDescription("Check level and XP progress")
    .addUserOption(o => o.setName("user").setDescription("User to check (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("invitedashboard")
    .setDescription("View full invite statistics dashboard")
    .addUserOption(o => o.setName("user").setDescription("User to check (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("invite")
    .setDescription("Check invite statistics")
    .addUserOption(o => o.setName("user").setDescription("User to check (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("gstart")
    .setDescription("Start a giveaway")
    .addStringOption(o => o.setName("duration").setDescription("Duration (e.g. 10m, 2h, 1d)").setRequired(true))
    .addIntegerOption(o => o.setName("winners").setDescription("Number of winners").setRequired(true))
    .addStringOption(o => o.setName("prize").setDescription("Prize to give away").setRequired(true)),

  new SlashCommandBuilder()
    .setName("greroll")
    .setDescription("Reroll a giveaway winner")
    .addStringOption(o => o.setName("message_id").setDescription("Giveaway message ID").setRequired(true)),

  new SlashCommandBuilder()
    .setName("rules")
    .setDescription("View official server rules"),

  new SlashCommandBuilder()
    .setName("tac")
    .setDescription("View community terms and conditions"),

  new SlashCommandBuilder()
    .setName("messages")
    .setDescription("View detailed message activity statistics")
    .addUserOption(o => o.setName("user").setDescription("Target user (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("afk")
    .setDescription("Set an AFK status with automated mention tracking")
    .addStringOption(o => o.setName("reason").setDescription("Reason for going AFK").setRequired(false)),

  new SlashCommandBuilder()
    .setName("howgay")
    .setDescription("Calculate gay percentage meter")
    .addUserOption(o => o.setName("user").setDescription("User to check (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("panel")
    .setDescription("Send the support ticket creation panel"),

  new SlashCommandBuilder()
    .setName("tictactoe")
    .setDescription("Play Tic Tac Toe")
    .addStringOption(o =>
      o.setName("mode")
        .setDescription("Choose game mode")
        .setRequired(true)
        .addChoices(
          { name: "Singleplayer (vs Hard Bot)", value: "s" },
          { name: "Multiplayer (vs Friend)", value: "m" }
        )
    )
    .addUserOption(o => o.setName("opponent").setDescription("Mention player (Multiplayer only)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("wordle")
    .setDescription("Play a game of Wordle"),

  new SlashCommandBuilder()
    .setName("guess")
    .setDescription("Play Guess the Number (1 - 10000)"),

  new SlashCommandBuilder()
    .setName("snake")
    .setDescription("Play retro Snake arcade game"),

  new SlashCommandBuilder()
    .setName("help")
    .setDescription("View all available commands, categories, and syntax instructions")
    .addStringOption(o =>
      o.setName("category")
        .setDescription("Filter commands by category")
        .setRequired(false)
        .addChoices(
          { name: "🌐 General & Server Info", value: "info" },
          { name: "⚙️ Server Setup & AutoMod", value: "setup" },
          { name: "📊 Levels & Invites", value: "stats" },
          { name: "🎮 Mini-Games & Fun", value: "games" },
          { name: "🛡️ Staff & Moderation", value: "mod" }
        )
    ),

new SlashCommandBuilder()
    .setName("prefix")
    .setDescription("Select a command prefix for this server (Server Owner Only)")
    .addSubcommand(sub =>
      sub.setName("select")
        .setDescription("Open the prefix selector dropdown menu")
    ),

  new SlashCommandBuilder()
    .setName("hunt")
    .setDescription(`Hunt wild dinosaurs (Costs ${HUNT_COST} currency; gems increase finds)`),

  new SlashCommandBuilder()
    .setName("zoo")
    .setDescription("View your dinosaur collection and active warriors")
    .addUserOption(o => o.setName("user").setDescription("User to view (optional)").setRequired(false)),

new SlashCommandBuilder()
    .setName("cash")
    .setDescription("Check your VEXA/VEXAS balance")
    .addUserOption(o => o.setName("user").setDescription("User to check (optional)").setRequired(false)),
   
  new SlashCommandBuilder()
    .setName("team")
    .setDescription("Set or view your 3 active warrior dinosaurs")
    .addStringOption(o => o.setName("dino1").setDescription("Warrior #1 dinosaur name").setRequired(false))
    .addStringOption(o => o.setName("dino2").setDescription("Warrior #2 dinosaur name").setRequired(false))
    .addStringOption(o => o.setName("dino3").setDescription("Warrior #3 dinosaur name").setRequired(false)),

  new SlashCommandBuilder()
    .setName("open")
    .setDescription("Open a Lootbox or Weapon Crate")
    .addStringOption(o =>
      o.setName("box")
        .setDescription("Choose box type")
        .setRequired(true)
        .addChoices(
          { name: "Lootbox (Gems & Dinos)", value: "lootbox" },
          { name: "Weapon Crate (Weapons)", value: "weapon" }
        )
    ),

  new SlashCommandBuilder()
    .setName("equip")
    .setDescription("Equip a weapon from your inventory")
    .addStringOption(o => o.setName("weapon").setDescription("Weapon name").setRequired(true)),

  new SlashCommandBuilder()
    .setName("daily")
    .setDescription("Claim your 24-hour currency and XP reward"),

  new SlashCommandBuilder()
    .setName("quest")
    .setDescription("View your daily quests and progress"),

  new SlashCommandBuilder()
    .setName("auction")
    .setDescription("Global dinosaur auction house across all servers")
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("Put a Rare+ dinosaur up for global auction")
        .addStringOption(o => o.setName("dino").setDescription("Dinosaur name (Rare, Epic, Legendary, or Mythic)").setRequired(true))
        .addIntegerOption(o => o.setName("start_bid").setDescription("Minimum starting bid").setRequired(true))
        .addStringOption(o => o.setName("duration").setDescription("Duration (e.g. 10m, 1h, 12h)").setRequired(true))
    )
    .addSubcommand(sub =>
      sub.setName("bid")
        .setDescription("Place a higher bid on an active auction")
        .addStringOption(o => o.setName("auction_id").setDescription("Auction ID").setRequired(true))
        .addIntegerOption(o => o.setName("amount").setDescription("Your bid amount").setRequired(true))
    )
    .addSubcommand(sub =>
      sub.setName("active")
        .setDescription("View active global auctions")
    ),

new SlashCommandBuilder()
    .setName("battle")
    .setDescription("Battle wild dinosaurs for XP or challenge a user with a currency bet")
    .addUserOption(o => o.setName("opponent").setDescription("User to challenge (optional)").setRequired(false))
    .addIntegerOption(o => o.setName("bet").setDescription("Currency bet amount (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("coinflip")
    .setDescription("Flip a coin and bet currency")
    .addIntegerOption(o => o.setName("bet").setDescription("Amount to bet").setRequired(true))
    .addStringOption(o => o.setName("side").setDescription("Heads or Tails").setRequired(false).addChoices({ name: "Heads", value: "heads" }, { name: "Tails", value: "tails" })),

  new SlashCommandBuilder()
    .setName("spin")
    .setDescription("Spin the dinosaur slot machine")
    .addIntegerOption(o => o.setName("bet").setDescription("Amount to bet").setRequired(true)),

  new SlashCommandBuilder()
    .setName("mines")
    .setDescription("Play Minesweeper gamble—cash out before hitting a bomb!")
    .addIntegerOption(o => o.setName("bet").setDescription("Amount to bet").setRequired(true))
    .addIntegerOption(o => o.setName("bombs").setDescription("Number of bombs (1-8, default 3)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("rps")
    .setDescription("Play Rock Paper Scissors (vs Bot or Friend, with optional bet)")
    .addUserOption(o => o.setName("opponent").setDescription("Friend to challenge (optional)").setRequired(false))
    .addIntegerOption(o => o.setName("bet").setDescription("Currency bet (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("chess")
    .setDescription("Play Chess (vs Bot or Friend, with optional bet)")
    .addUserOption(o => o.setName("opponent").setDescription("Friend to challenge (optional)").setRequired(false))
    .addIntegerOption(o => o.setName("bet").setDescription("Currency bet (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("uno")
    .setDescription("Play UNO (vs Bot or Friend, with optional bet)")
    .addUserOption(o => o.setName("opponent").setDescription("Friend to challenge (optional)").setRequired(false))
    .addIntegerOption(o => o.setName("bet").setDescription("Currency bet (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("typingrace")
    .setDescription("Singleplayer Typing Race: each word multiplies payout; 1 mistake loses all!")
    .addIntegerOption(o => o.setName("bet").setDescription("Entry bet amount").setRequired(true)),

new SlashCommandBuilder()
    .setName("module")
    .setDescription("Manage server protection, anti-nuke, and automated message modules (Owner Only)"),

   new SlashCommandBuilder()
    .setName("autoresponder")
    .setDescription("Manage per-server Auto Responder triggers and replies (Admin Only)")
    .addSubcommand(sub =>
      sub.setName("add")
        .setDescription("Add or update an auto-response trigger for this server")
        .addStringOption(o => o.setName("trigger").setDescription("Trigger word or phrase").setRequired(true))
        .addStringOption(o => o.setName("response").setDescription("Reply text ({user}, {username}, {server})").setRequired(true))
        .addStringOption(o =>
          o.setName("match")
            .setDescription("How to match the trigger (default: Contains)")
            .setRequired(false)
            .addChoices(
              { name: "Contains Word/Phrase", value: "contains" },
              { name: "Exact Message Match", value: "exact" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("remove")
        .setDescription("Remove an auto-response trigger")
        .addStringOption(o => o.setName("trigger").setDescription("Trigger word or phrase to remove").setRequired(true))
    )
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("View all Auto Responder triggers in this server")
    ),

  new SlashCommandBuilder()
    .setName("autoreactor")
    .setDescription("Manage per-server Auto Reactor triggers and emojis (Admin Only)")
    .addSubcommand(sub =>
      sub.setName("add")
        .setDescription("Add or update an auto-react trigger for this server")
        .addStringOption(o => o.setName("trigger").setDescription("Trigger word or phrase").setRequired(true))
        .addStringOption(o => o.setName("emoji").setDescription("Emoji to react with (e.g. 🔥 or custom emoji)").setRequired(true))
        .addStringOption(o =>
          o.setName("match")
            .setDescription("How to match the trigger (default: Contains)")
            .setRequired(false)
            .addChoices(
              { name: "Contains Word/Phrase", value: "contains" },
              { name: "Exact Message Match", value: "exact" }
            )
        )
    )
    .addSubcommand(sub =>
      sub.setName("remove")
        .setDescription("Remove an auto-react trigger")
        .addStringOption(o => o.setName("trigger").setDescription("Trigger word or phrase to remove").setRequired(true))
    )
    .addSubcommand(sub =>
      sub.setName("list")
        .setDescription("View all Auto Reactor triggers in this server")
    ),

  new SlashCommandBuilder()
    .setName("purge")
    .setDescription("Bulk delete messages in the current channel (Staff Only)")
    .addIntegerOption(o =>
      o.setName("amount")
        .setDescription("Number of messages to delete (1 - 100)")
        .setMinValue(1)
        .setMaxValue(100)
        .setRequired(true)
    )
    .addUserOption(o =>
      o.setName("user")
        .setDescription("Only delete messages from this specific user (optional)")
        .setRequired(false)
    ),

  new SlashCommandBuilder()
    .setName("dlt")
    .setDescription("Delete messages in the current channel (Staff Only)")
    .addSubcommand(sub =>
      sub.setName("msg")
        .setDescription("Delete a specific number of messages in this channel")
        .addIntegerOption(o =>
          o.setName("amount")
            .setDescription("Number of messages to delete (1 - 100)")
            .setMinValue(1)
            .setMaxValue(100)
            .setRequired(true)
        )
        .addUserOption(o =>
          o.setName("user")
            .setDescription("Only delete messages from this specific user (optional)")
            .setRequired(false)
        )
    ),

  new SlashCommandBuilder()
    .setName("stash")
    .setDescription("View your stash: cash, levels, gems, crates, weapons, and dino counts")
    .addUserOption(o => o.setName("user").setDescription("User to view (optional)").setRequired(false)),

  new SlashCommandBuilder()
    .setName("cgive")
    .setDescription("Give VEXA/VEXAS (Founder grants free; others transfer from own balance)")
    .addUserOption(o => o.setName("user").setDescription("Recipient user").setRequired(true))
    .addIntegerOption(o => o.setName("amount").setDescription("Amount of VEXA/VEXAS").setMinValue(1).setRequired(true)),

   new SlashCommandBuilder()
    .setName("sell")
    .setDescription("Sell your entire zoo or a specific dinosaur for VEXAS")
    .addStringOption(o =>
      o.setName("target")
        .setDescription("Type 'all' to sell entire zoo, or enter a dinosaur name")
        .setRequired(true)
    )
    .addIntegerOption(o =>
      o.setName("amount")
        .setDescription("Quantity to sell when selling a specific dinosaur (optional, default 1)")
        .setMinValue(1)
        .setRequired(false)
    ),
   
  new SlashCommandBuilder()
    .setName("leaderboard")
    .setDescription("View server rankings for Levels, Daily Chat, and Invites")
    .addStringOption(o =>
      o.setName("type")
        .setDescription("Choose leaderboard type")
        .setRequired(false)
        .addChoices(
          { name: "⭐ Levels & XP", value: "levels" },
          { name: "💬 Daily Chat", value: "daily" }
        )
    )
];

/* =========================
   READY EVENT
========================= */
client.once("ready", async () => {
  console.log(`${client.user.tag} is online across ${client.guilds.cache.size} server(s)!`);

   updateServerCountPresence();
   
   for (const guild of client.guilds.cache.values()) {
    await syncGuildSnapshot(guild, { pingMs: client.ws.ping }).catch(() => {});
    if (!guildConfigUnsubs.has(guild.id)) {
      const unsub = watchGuildConfig(guild.id, (data) => {
        const cfg = getGuildConfig(guild.id);
        if (typeof data.prefix === "string" && ALLOWED_PREFIXES.includes(data.prefix)) {
          setSelectedServerPrefix(guild.id, data.prefix);
        }
        if (data.logChannelId !== undefined) {
          cfg.channels.modlog = data.logChannelId || null;
          saveServerConfigs();
        }
        if (data.modules && typeof data.modules === "object") {
          cfg.modules = { ...getDefaultModules(), ...cfg.modules, ...data.modules };
          saveServerConfigs();
        }
      });
      guildConfigUnsubs.set(guild.id, unsub);
    }
  }

  await publishGlobalTelemetry(client, { totalShards: client.shard?.count || 1 }).catch(() => {});
  setInterval(() => {
    publishGlobalTelemetry(client, { totalShards: client.shard?.count || 1 }).catch(() => {});
  }, 30000);

  watchGlobalControls((ctrl) => {
    if (ctrl.broadcast && typeof ctrl.broadcast === "string") {
      console.log("[PANEL BROADCAST]:", ctrl.broadcast);
    }
  });
   
   const serializedCommands = commands.map((c) => {
    const json = typeof c.toJSON === "function" ? c.toJSON() : c;
    return {
      name: json.name,
      description: json.description || "",
      usage: `/${json.name}`,
      category: "Slash",
      type: "slash",
      permissions: json.default_member_permissions ? "Admin/Mod" : "Everyone"
    };
  });
  await syncBotCommands(serializedCommands).catch((err) => {
    console.warn("[FIREBASE SYNC] Failed to sync bot_commands:", err.message);
  });

  if (!commandQueueUnsub) {
    commandQueueUnsub = watchCommandQueue(client, executeQueuedCommand);
  }
   
  // Register Global Slash Commands for All Servers
  const rest = new REST({ version: "10" }).setToken(client.token || process.env.DISCORD_TOKEN);
  try {
    console.log("Registering global application (/) commands...");
    await rest.put(
      Routes.applicationCommands(client.user.id),
      { body: commands.map(c => c.toJSON()) }
    );
    console.log("Global application (/) commands successfully registered!");
  } catch (err) {
    console.error("Failed to register global slash commands:", err);
  }

  // Cache invites across all servers
  client.guilds.cache.forEach(async (guild) => {
    getGuildConfig(guild.id);
    const guildInvites = await guild.invites.fetch().catch(() => {});
    if (!guildInvites) return;

    const cache = new Map();
    guildInvites.forEach((inv) => {
      cache.set(inv.code, inv.uses);
    });

    inviteCache.set(guild.id, cache);
  });

  /* =========================
     BACKGROUND GIVEAWAY CHECKER
  ========================= */
  setInterval(async () => {
    const now = Date.now();

    for (const gw of activeGiveaways) {
      if (!gw.ended && now >= gw.endsAt) {
        gw.ended = true;
        saveGiveaways();

        try {
          const channel = await client.channels.fetch(gw.channelId).catch(() => null);
          if (!channel) continue;

          const msg = await channel.messages.fetch(gw.messageId).catch(() => null);
          if (!msg) continue;

          const endedEmbed = buildGiveawayEmbed(gw, true);
          await msg.edit({ embeds: [endedEmbed], components: [] }).catch(() => {});

          if (gw.winners && gw.winners.length > 0) {
            await channel.send(
              `${GW_PRIZE_EMOJI} Congratulations ${gw.winners.map(id => `<@${id}>`).join(", ")}! You won **${gw.prize}**!`
            ).catch(() => {});
          } else {
            await channel.send(`${GW_REACT_EMOJI} Giveaway ended with no valid entries.`).catch(() => {});
          }
        } catch (err) {
          console.error("Error ending giveaway:", err);
        }
      }
    }
  }, 10000);
});

/* =========================
   GIVEAWAY REACTION ENTRY TRACKER
========================= */
client.on("messageReactionAdd", async (reaction, user) => {
  if (!user || user.bot) return;
  if (!reaction.message?.guildId) return;

  if (reaction.partial) {
    try { await reaction.fetch(); } catch { return; }
  }
  if (reaction.message?.partial) {
    try { await reaction.message.fetch(); } catch { return; }
  }

  const emojiId = reaction.emoji?.id ? String(reaction.emoji.id) : null;
  const emojiName = reaction.emoji?.name ? String(reaction.emoji.name) : null;
  if (emojiId !== String(GW_REACT_ID) && emojiName !== "Glveaway_react") return;

  const gw = activeGiveaways.find(g => g.messageId === reaction.message.id && !g.ended);
  if (!gw) return;

  if (!Array.isArray(gw.entries)) gw.entries = [];
  if (!gw.entries.includes(user.id)) {
    gw.entries.push(user.id);
    saveGiveaways();
    await reaction.message.edit({ embeds: [buildGiveawayEmbed(gw, false)] }).catch(() => {});
  }
});

client.on("messageReactionRemove", async (reaction, user) => {
  if (!user || user.bot) return;
  if (!reaction.message?.guildId) return;

  if (reaction.partial) {
    try { await reaction.fetch(); } catch { return; }
  }
  if (reaction.message?.partial) {
    try { await reaction.message.fetch(); } catch { return; }
  }

  const emojiId = reaction.emoji?.id ? String(reaction.emoji.id) : null;
  const emojiName = reaction.emoji?.name ? String(reaction.emoji.name) : null;
  if (emojiId !== String(GW_REACT_ID) && emojiName !== "Glveaway_react") return;

  const gw = activeGiveaways.find(g => g.messageId === reaction.message.id && !g.ended);
  if (!gw || !Array.isArray(gw.entries)) return;

  const before = gw.entries.length;
  gw.entries = gw.entries.filter(id => id !== user.id);
  if (gw.entries.length !== before) {
    saveGiveaways();
    await reaction.message.edit({ embeds: [buildGiveawayEmbed(gw, false)] }).catch(() => {});
  }
});

// Cache invites & init config when added to a new server
client.on("guildCreate", async (guild) => {
  updateServerCountPresence();
  getGuildConfig(guild.id);
   
  await syncGuildSnapshot(guild, { pingMs: client.ws.ping }).catch(() => {});
  await publishGlobalTelemetry(client, { totalShards: client.shard?.count || 1 }).catch(() => {});

  const guildInvites = await guild.invites.fetch().catch(() => {});
  if (!guildInvites) return;

  const cache = new Map();
  guildInvites.forEach((inv) => cache.set(inv.code, inv.uses));
  inviteCache.set(guild.id, cache);
});

client.on("guildDelete", async (guild) => {
  updateServerCountPresence();
  if (guild?.id && guildConfigUnsubs.has(guild.id)) {
    guildConfigUnsubs.get(guild.id)();
    guildConfigUnsubs.delete(guild.id);
  }
  await publishGlobalTelemetry(client, { totalShards: client.shard?.count || 1 }).catch(() => {});
});

/* =========================
   PASSIVE XP, CLAIM LOCK & TIERED AUTOMOD
========================= */
client.on("messageCreate", async (message) => {
  if (!message.guild || message.author.bot) return;

  const member = message.member || await message.guild.members.fetch(message.author.id).catch(() => null);
  const bypass = isStaff(member);
  const cfg = getGuildConfig(message.guild.id);

  /* --- TICKET CLAIM LOCK: ONLY CLAIMANT OR SERVER OWNER CAN INTERVENE --- */
  if (isTicketChannel(message.channel)) {
    const info = parseTicketTopic(message.channel.topic);
    const ownerCheck = isServerOwner(message.author, message.guild);

    if (info.claimedById && message.author.id !== info.claimedById && message.author.id !== info.openerId && !ownerCheck) {
      if (member && canManageTickets(member)) {
        await message.delete().catch(() => {});
        const warnNotice = await message.channel.send({
          content: `${CUSTOM_EMOJI.pinLock} ${message.author}, this ticket is claimed by <@${info.claimedById}>. Only the claiming staff member or the **Server Owner** can intervene here.`
        }).catch(() => {});
        if (warnNotice) setTimeout(() => warnNotice.delete().catch(() => {}), 5000);
        return;
      }
    }
  }

  /* --- 1. TRACK MESSAGE STATS --- */
  trackUserMessage(message.author.id);

/* --- BUILD 1 PREFIX COMMANDS (ECONOMY, DINOS & BASIC MOD) --- */
  const activePrefix = getSelectedServerPrefix(message.guild.id);
  const prefixRegex = new RegExp(`^(${activePrefix})(?:\\s+|$)`, "i");
  const prefixMatch = message.content.match(prefixRegex);

  if (prefixMatch) {
    const restText = message.content.slice(prefixMatch[0].length).trim();
    const parts = restText.split(/\s+/).filter(Boolean);
    const cmd = (parts[0] || "").toLowerCase();
    const args = parts.slice(1);
     
const ecoPrefixCmds = new Set(["hunt", "h", "zoo", "z", "daily", "d", "quest", "q", "open", "battle", "b", "coinflip", "cf", "spin", "slots", "s", "mines", "m", "rps", "chess", "uno", "typingrace", "tr", "equip", "team", "warriors", "sell", "stash", "give", "cash", "bal", "balance"]);
    if (ecoPrefixCmds.has(cmd)) {
      const cd = checkEcoCooldown(message.author.id, cmd);
      if (cd) return message.reply({ content: cd });
    }

    if (cmd === "cash" || cmd === "bal" || cmd === "balance") {
      const target = message.mentions.users.first() || message.author;
      const u = getEconomyUser(target.id);
      const balEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.moneyAnim} ${target.username}'s Balance`)
        .setDescription(`${CUSTOM_EMOJI.arrow13} **Cash:** **${formatVexa(u.balance)}**`);
      return message.reply({ embeds: [balEmbed] });
    }
     
    if (cmd === "zoo" || cmd === "z") {
      const target = message.mentions.users.first() || message.author;
      return message.reply({ embeds: [buildCategoryZooEmbed(target)] });
    }

    if (cmd === "stash") {
      const target = message.mentions.users.first() || message.author;
      return message.reply({ embeds: [buildStashEmbed(target, message.guild.id)] });
    }
     
    if (cmd === "sell") {
      const firstArg = args[0] || "";
      if (firstArg.toLowerCase() === "all" || firstArg.toLowerCase() === "zoo") {
        const res = sellZooOrDino(message.author.id, "all");
        return message.reply({ content: res.text });
      }
      const qtyCandidate = args[args.length - 1];
      const hasTrailingQty = /^\d+$/.test(qtyCandidate || "") && args.length >= 2;
      const dinoName = hasTrailingQty ? args.slice(0, -1).join(" ") : args.join(" ");
      const qty = hasTrailingQty ? qtyCandidate : "1";
      const res = sellZooOrDino(message.author.id, dinoName, qty);
      return message.reply({ content: res.text });
    }

    if (cmd === "give") {
      const recipient = message.mentions.users.first();
      const amtArg = args.find(a => /^\d+$/.test(a));
      const amt = amtArg ? parseInt(amtArg, 10) : 0;
      const res = executeGiveCurrency(message.author, recipient, amt);
      if (!res.ok) return message.reply({ content: res.text });

      const isFounder = BOT_FOUNDER_IDS.has(message.author.id);
      const giveEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.moneyAnim} ${isFounder ? "Founder VEXA Grant" : "VEXA Transfer"}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **From:** ${message.author}\n` +
          `${CUSTOM_EMOJI.arrow13} **To:** ${recipient}\n` +
          `${CUSTOM_EMOJI.arrow13} **Amount:** **${formatVexa(amt)}**\n` +
          `${CUSTOM_EMOJI.checkAnim} **${isFounder ? "Recipient Balance" : "Your Remaining Balance"}:** **${formatVexa(isFounder ? getEconomyUser(recipient.id).balance : getEconomyUser(message.author.id).balance)}**`
        )
        .setTimestamp();
      return message.reply({ embeds: [giveEmbed] });
    }
     
    if (cmd === "hunt" || cmd === "h") {
      const res = performHunt(message.author.id);
      return message.reply(res.ok ? { embeds: res.embeds } : { content: res.text });
    }

    if (cmd === "daily" || cmd === "d") {
      const res = performDaily(message.author.id);
      return message.reply({ content: res.text });
    }

    if (cmd === "quest" || cmd === "q") {
      return message.reply({ embeds: [buildQuestEmbed(message.author)] });
    }

    if (cmd === "open") {
      const res = performOpenBox(message.author.id, (args[0] || "").toLowerCase());
      return message.reply({ content: res.text });
    }

    if (cmd === "battle" || cmd === "b") {
      const opp = message.mentions.users.first() || null;
      const betArg = args.find(a => /^\d+$/.test(a));
      return runDinoBattle(message, message.author, opp, betArg ? parseInt(betArg, 10) : 0);
    }
    if (cmd === "coinflip" || cmd === "cf") return message.reply(runCoinflip(message.author.id, parseInt(args[0], 10), args[1] || "heads"));
    if (cmd === "spin" || cmd === "slots" || cmd === "s") return message.reply(runSpin(message.author.id, parseInt(args[0], 10)));
    if (cmd === "mines" || cmd === "m") return runMines(message, message.author, parseInt(args[0], 10), parseInt(args[1], 10) || 3);
    if (cmd === "rps") return runRps(message, message.author, message.mentions.users.first() || null, parseInt(args.find(a => /^\d+$/.test(a)) || "0", 10));
    if (cmd === "chess") return runChess(message, message.author, message.mentions.users.first() || null, parseInt(args.find(a => /^\d+$/.test(a)) || "0", 10));
    if (cmd === "uno") return runUno(message, message.author, message.mentions.users.first() || null, parseInt(args.find(a => /^\d+$/.test(a)) || "0", 10));
    if (cmd === "typingrace" || cmd === "tr") return runTypingRace(message, message.author, parseInt(args[0], 10));
     
    if (cmd === "equip") {
      const wName = args.join(" ").toLowerCase();
      const u = getEconomyUser(message.author.id);
      const found = WEAPON_CATALOG.find(w => w.name.toLowerCase() === wName || w.id === wName);
      if (!found || !u.weapons.includes(found.id)) {
        return message.reply({ content: "❌ You don't own that weapon." });
      }
      u.equippedWeaponId = found.id;
      saveEconomy();
      return message.reply({ content: `⚔️ Equipped ${found.emoji} **${found.name}**!` });
    }

    if (cmd === "team" || cmd === "warriors") {
      const u = getEconomyUser(message.author.id);
      if (!args.length) {
        return message.reply({ embeds: [buildZooEmbed(message.author)] });
      }
      const chosen = args.join(" ").split(",").map(s => s.trim()).filter(Boolean).slice(0, MAX_WARRIORS);
      const newTeam = [];
      for (const namePart of chosen) {
        const d = findDinoByIdOrName(namePart);
        if (!d || (u.dinos[d.id] || 0) < 1) {
          return message.reply({ content: `❌ You don't own dinosaur **${namePart}**.` });
        }
        if (!newTeam.includes(d.id)) newTeam.push(d.id);
      }
      u.warriors = newTeam;
      saveEconomy();
      return message.reply({ content: `🛡️ Updated active warriors (${newTeam.length}/${MAX_WARRIORS})!` });
    }

    if (cmd === "auction" || cmd === "auc") {
      settleExpiredAuctions();
      const sub = (args[0] || "active").toLowerCase();
      if (sub === "active" || sub === "list_view") {
        const active = auctionsDB.filter(a => !a.ended);
        if (!active.length) return message.reply({ content: "🏛️ No active global auctions right now." });
        const lines = active.slice(0, 10).map(a =>
          `• **ID:** \`${a.id}\` | ${a.dinoEmoji} **${a.dinoName}** (*${a.tierLabel}*) | Bid: **${a.highestBid.toLocaleString()}** ${a.highestBidderId ? `by <@${a.highestBidderId}>` : "(No bids)"} | Ends <t:${Math.floor(a.endsAt / 1000)}:R>`
        );
        return message.reply({ embeds: [new EmbedBuilder().setColor(0x8600FF).setTitle("🏛️ Global Dinosaur Auctions").setDescription(lines.join("\n\n"))] });
      }
      if (sub === "bid") {
        const aucId = args[1];
        const bidAmt = parseInt(args[2], 10);
        const auc = auctionsDB.find(a => a.id === aucId && !a.ended);
        if (!auc) return message.reply({ content: "❌ Active auction not found." });
        if (isNaN(bidAmt) || bidAmt <= auc.highestBid) return message.reply({ content: `❌ Bid must be higher than **${auc.highestBid.toLocaleString()}**.` });
        const bidder = getEconomyUser(message.author.id);
        if (bidder.balance < bidAmt) return message.reply({ content: "❌ Insufficient balance." });
        auc.highestBid = bidAmt;
        auc.highestBidderId = message.author.id;
        saveAuctions();
        return message.reply({ content: `🔨 Bid of **${bidAmt.toLocaleString()}** placed on ${auc.dinoEmoji} **${auc.dinoName}** (\`${auc.id}\`)!` });
      }
    }

    if (cmd === "warn") {
      if (!canWarn(member)) return message.reply({ content: "❌ No permission to warn." });
      const target = message.mentions.users.first();
      if (!target) return message.reply({ content: `❌ Usage: \`${activePrefix} warn @user <reason>\`` });
      const reason = args.slice(1).join(" ") || "No reason provided";
      if (!warnings[target.id]) warnings[target.id] = [];
      warnings[target.id].push({ reason, date: Date.now() });
      saveWarnings();
      return message.reply({ content: `⚠️ ${target.tag} warned.\nReason: ${reason}` });
    }

    if (cmd === "mute") {
      if (!canMute(member)) return message.reply({ content: "❌ No permission to mute." });
      const target = message.mentions.users.first();
      if (!target) return message.reply({ content: `❌ Usage: \`${activePrefix} mute @user <reason>\`` });
      const targetMember = await message.guild.members.fetch(target.id).catch(() => null);
      if (!targetMember) return message.reply({ content: "❌ Member not found." });
      if (!canActOnTarget(member, targetMember)) return message.reply({ content: "❌ Cannot mute someone of equal or higher rank." });
      const reason = args.slice(1).join(" ") || "No reason provided";
      await targetMember.timeout(28 * 24 * 60 * 60 * 1000, reason).catch(() => null);
      if (!mutes[target.id]) mutes[target.id] = { history: [] };
      mutes[target.id].history.push({ action: "Mute", moderator: message.author.tag, reason, date: Date.now() });
      saveMutes();
      return message.reply({ content: `🔇 ${target.tag} muted.\nReason: ${reason}` });
    }

    if (cmd === "ban") {
      if (!canBan(member)) return message.reply({ content: "❌ No permission to ban." });
      const target = message.mentions.users.first();
      if (!target) return message.reply({ content: `❌ Usage: \`${activePrefix} ban @user <reason>\`` });
      const targetMember = await message.guild.members.fetch(target.id).catch(() => null);
      if (targetMember && !canActOnTarget(member, targetMember)) return message.reply({ content: "❌ Cannot ban someone of equal or higher rank." });
      const reason = args.slice(1).join(" ") || "No reason provided";
      await message.guild.members.ban(target.id, { reason }).catch(() => null);
      if (!bans[target.id]) bans[target.id] = { history: [] };
      bans[target.id].history.push({ action: "Ban", moderator: message.author.tag, reason, duration: "Permanent", date: Date.now() });
      saveBans();
      return message.reply({ content: `🔨 ${target.tag} banned.\nReason: ${reason}` });
    }

     if (cmd === "purge" || (cmd === "dlt" && (args[0] || "").toLowerCase() === "msg")) {
      if (!canManageChat(member)) return message.reply({ content: "❌ No permission to delete messages." });
      const rawNum = cmd === "dlt" ? args[1] : args[0];
      const amount = parseInt(rawNum, 10);
      if (isNaN(amount) || amount < 1 || amount > 100) {
        return message.reply({ content: `❌ Specify an amount between **1 and 100** (e.g. \`${activePrefix} purge 20\` or \`${activePrefix} dlt msg 20\`).` });
      }
      await message.delete().catch(() => {});
      const targetUser = message.mentions.users.first() || null;
      const fetched = await message.channel.messages.fetch({ limit: 100 }).catch(() => null);
      if (!fetched) return;

      let toDelete = Array.from(fetched.values());
      if (targetUser) toDelete = toDelete.filter(m => m.author.id === targetUser.id);
      toDelete = toDelete.slice(0, amount);

      const deleted = await message.channel.bulkDelete(toDelete, true).catch(() => null);
      const count = deleted ? deleted.size : 0;
      const notice = await message.channel.send(`🧹 Deleted **${count}** message(s)${targetUser ? ` from **${targetUser.tag}**` : ""}.`).catch(() => null);
      if (notice) setTimeout(() => notice.delete().catch(() => {}), 4000);
      return;
    }
  }
   
  /* --- 2. AFK SYSTEM: CLEAR AFK UPON TALKING --- */
  if (afkData[message.author.id]?.isAfk) {
    const data = afkData[message.author.id];
    delete afkData[message.author.id];
    saveAfkData();

    const welcomeMsg = await message.reply(`👋 Welcome back ${message.author}, I have removed your AFK status.`).catch(() => {});
    setTimeout(() => welcomeMsg?.delete().catch(() => {}), 6000);

    if (data.mentions && data.mentions.length > 0) {
      const mentionList = data.mentions.slice(0, 10).map((m, i) => {
        return `**${i + 1}.** **${m.author}** mentioned you:\n> ${m.content}\n[Jump to Message](${m.url})`;
      }).join("\n\n");

      const mentionEmbed = new EmbedBuilder()
        .setColor(0x2B2D31)
        .setTitle(`Mention History for ${message.author.username}`)
        .setDescription(mentionList)
        .setFooter({ text: `Total Mentions: ${data.mentions.length} | Today` })
        .setTimestamp();

      await message.author.send({ embeds: [mentionEmbed] }).catch(() => {});
    }
  }

  /* --- 3. AFK SYSTEM: DETECT PINGS TO AFK USERS --- */
  if (message.mentions.users.size > 0) {
    message.mentions.users.forEach(async (target) => {
      if (target.id !== message.author.id && afkData[target.id]?.isAfk) {
        const afkEntry = afkData[target.id];

        message.reply(`💤 **${target.displayName || target.username}** is currently AFK: ${afkEntry.reason}`).catch(() => {});

        if (!afkEntry.mentions) afkEntry.mentions = [];
        afkEntry.mentions.push({
          author: message.author.tag,
          content: message.cleanContent.slice(0, 300),
          url: message.url,
          timestamp: Date.now()
        });
        saveAfkData();
      }
    });
  }

  /* --- ANTI-CHATS MODULE --- */
  if (!bypass && isModuleEnabled(message.guild.id, "anti_chats")) {
    if (typeof message.channel.topic === "string" && message.channel.topic.includes("[CHAT_LOCKED]")) {
      await message.delete().catch(() => {});
      return;
    }
  }

 /* --- ANTI-SPAM MODULE --- */
  if (!bypass && isModuleEnabled(message.guild.id, "anti_spam")) {
    const spamKey = `${message.guild.id}:${message.author.id}`;
    const now = Date.now();
    const recent = (spamTracker.get(spamKey) || []).filter(ts => now - ts < 6000);
    recent.push(now);
    spamTracker.set(spamKey, recent);

    if (recent.length >= 6) {
      spamTracker.set(spamKey, []);
      await message.delete().catch(() => {});

      const spamDurStr = cfg.automod?.durations?.spam || "10m";
      const spamDurMs = Math.min(28 * 24 * 3600000, Math.max(10000, ms(spamDurStr) || 10 * 60 * 1000));

      if (isModuleEnabled(message.guild.id, "auto_mute")) {
        await member?.timeout(spamDurMs, `[Module] Anti-Spam burst (${spamDurStr})`).catch(() => {});
      }

      const TWO_MINUTES_MS = 2 * 60 * 1000;
      const reasonText = `Rapid spam burst (6+ messages in 6 seconds) • Duration: **${spamDurStr}**`;

      const chatEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.warningAnim} 🔇 Anti-Spam Mute (${spamDurStr})`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **User:** ${message.author}\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reasonText}\n\n` +
          `⏳ *This notice will automatically disappear in **2 minutes**.*`
        )
        .setTimestamp();

      const chatNotice = await message.channel.send({
        content: `${message.author}`,
        embeds: [chatEmbed]
      }).catch(() => null);

      if (chatNotice) {
        setTimeout(() => chatNotice.delete().catch(() => {}), TWO_MINUTES_MS);
      }

      const logEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.chatModeration} 🔇 Moderation Log — Anti-Spam Mute (${spamDurStr})`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **User:** ${message.author} (\`${message.author.id}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Channel:** ${message.channel} (\`${message.channel.id}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Duration:** \`${spamDurStr}\`\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reasonText}`
        )
        .setTimestamp();
      await sendModLog(message.guild, logEmbed);
      return;
    }
  }

  /* --- 4. PER-SERVER AUTOMOD FILTERS (TIER 1, 2, 3 & INVITES) --- */
  if (!bypass) {
    const TWO_MINUTES_MS = 2 * 60 * 1000;
    const serverWords = cfg.automod?.badWords || { warn: [], mute: [], ban: [] };
    const durations = cfg.automod?.durations || { ban: "perm", mute: "2h", spam: "10m" };

    async function notifyAbuseAndLog({ actionLabel, defaultEmoji, reasonText, color }) {
      const channelEmbed = new EmbedBuilder()
        .setColor(color || 0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.warningAnim} ${defaultEmoji} ${actionLabel}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **User:** ${message.author}\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reasonText}\n\n` +
          `⏳ *This notice will automatically disappear in **2 minutes**.*`
        )
        .setTimestamp();

      const channelNotice = await message.channel.send({
        content: `${message.author}`,
        embeds: [channelEmbed]
      }).catch(() => null);

      if (channelNotice) {
        setTimeout(() => channelNotice.delete().catch(() => {}), TWO_MINUTES_MS);
      }

      const logEmbed = new EmbedBuilder()
        .setColor(color || 0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.chatModeration} ${defaultEmoji} Moderation Log — ${actionLabel}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **User:** ${message.author} (\`${message.author.id}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Channel:** ${message.channel} (\`${message.channel.id}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reasonText}\n` +
          `${CUSTOM_EMOJI.chat} **Deleted Message:**\n\`\`\`\n${String(message.content || "*No text*").slice(0, 800)}\n\`\`\``
        )
        .setTimestamp();

      await sendModLog(message.guild, logEmbed);
    }

    if (isModuleEnabled(message.guild.id, "anti_links") && DISCORD_INVITE_REGEX.test(message.content)) {
      await message.delete().catch(() => {});
      const reason = "Unauthorized Discord invite or promotional link";
      if (isModuleEnabled(message.guild.id, "auto_warning")) {
        issueAutoWarning(message.author.id, reason);
      }
      await notifyAbuseAndLog({
        actionLabel: "Anti-Link Action",
        defaultEmoji: "🔗",
        reasonText: reason,
        color: 0x00A8FC
      });
      return;
    }

    const banTerm = findMatchedTerm(message.content, serverWords.ban);
    if (banTerm && isModuleEnabled(message.guild.id, "auto_ban")) {
      await message.delete().catch(() => {});
      const banDurStr = durations.ban || "perm";
      const isPerm = banDurStr.toLowerCase() === "perm" || banDurStr.toLowerCase() === "permanent";
      const banDurMs = isPerm ? null : ms(banDurStr);
      const reason = `[AutoMod Tier 3] Prohibited term: "${banTerm}" (${isPerm ? "Permanent" : banDurStr})`;

      await message.guild.members.ban(message.author.id, { reason }).catch(() => {});
      if (!bans[message.author.id]) bans[message.author.id] = { history: [] };
      bans[message.author.id].history.push({
        action: isPerm ? "AutoMod Permanent Ban" : "AutoMod Temp Ban",
        moderator: "AutoMod",
        reason,
        duration: isPerm ? "Permanent" : banDurStr,
        date: Date.now()
      });
      saveBans();

      if (!isPerm && banDurMs) {
        const targetId = message.author.id;
        const guildRef = message.guild;
        setTimeout(async () => {
          await guildRef.members.unban(targetId, "[AutoMod] Temporary ban expired").catch(() => {});
        }, banDurMs);
      }

      await notifyAbuseAndLog({
        actionLabel: isPerm ? "Auto Ban (Permanent)" : `Auto Ban (${banDurStr})`,
        defaultEmoji: "🔨",
        reasonText: reason,
        color: 0x00A8FC
      });
      return;
    }

    const muteTerm = findMatchedTerm(message.content, serverWords.mute);
    if (muteTerm && isModuleEnabled(message.guild.id, "auto_mute")) {
      await message.delete().catch(() => {});
      const muteDurStr = durations.mute || "2h";
      const muteDurMs = Math.min(28 * 24 * 3600000, Math.max(10000, ms(muteDurStr) || 2 * 3600000));
      const reason = `[AutoMod Tier 2] Prohibited term: "${muteTerm}" (${muteDurStr})`;

      await member?.timeout(muteDurMs, reason).catch(() => {});
      if (!mutes[message.author.id]) mutes[message.author.id] = { history: [] };
      mutes[message.author.id].history.push({
        action: `AutoMod Mute (${muteDurStr})`,
        moderator: "AutoMod",
        reason,
        date: Date.now()
      });
      saveMutes();

      await notifyAbuseAndLog({
        actionLabel: `Auto Mute (${muteDurStr})`,
        defaultEmoji: "🔇",
        reasonText: reason,
        color: 0x00A8FC
      });
      return;
    }

    const warnTerm = findMatchedTerm(message.content, serverWords.warn);
    if (warnTerm && isModuleEnabled(message.guild.id, "auto_warning")) {
      await message.delete().catch(() => {});
      const reason = `[AutoMod Tier 1] Prohibited term: "${warnTerm}"`;
      issueAutoWarning(message.author.id, reason);
      await notifyAbuseAndLog({
        actionLabel: "Auto Warning",
        defaultEmoji: "⚠️",
        reasonText: reason,
        color: 0x00A8FC
      });
      return;
    }
  }
   
/* --- 4B. PER-SERVER AUTO REACTOR & AUTO RESPONDER --- */
  if (isModuleEnabled(message.guild.id, "auto_reactor") && Array.isArray(cfg.autoReactors)) {
    for (const item of cfg.autoReactors) {
      if (matchesCustomTrigger(message.content, item.trigger, item.match)) {
        const emojiList = Array.isArray(item.emojis) && item.emojis.length
          ? item.emojis
          : parseEmojiListForReact(item.emoji);

        for (const reactEmoji of emojiList) {
          await message.react(reactEmoji).catch(() => {});
        }
      }
    }
  }

  if (isModuleEnabled(message.guild.id, "auto_responder") && Array.isArray(cfg.autoResponders)) {
    for (const item of cfg.autoResponders) {
      if (matchesCustomTrigger(message.content, item.trigger, item.match)) {
        const replyText = formatTemplate(item.response, { member, guild: message.guild });
        if (replyText) {
          await message.reply({ content: replyText, allowedMentions: { repliedUser: false } }).catch(() => {});
        }
        break; // Send 1 auto-response per message to prevent reply spam
      }
    }
  }
   
/* --- 5. PASSIVE CHAT XP & AESTHETIC LEVEL-UP CARD (PER-SERVER + GLOBAL) --- */
  const userId = message.author.id;
  const serverLvl = getGuildUserLevel(message.guild.id, userId);
  const globalLvl = getGlobalUserLevel(userId);

  // 1. Per-Server XP & Level-Up
  serverLvl.xp += 10;
  const neededServerXP = serverLvl.level * 100;
  let leveledUpServer = false;

  if (serverLvl.xp >= neededServerXP) {
    serverLvl.xp -= neededServerXP;
    serverLvl.level++;
    leveledUpServer = true;
  }
  saveLevels();

  // 2. Global XP, Level-Up & Gift Reward (Starting at 10,000 VEXAS)
  globalLvl.xp += 10;
  const neededGlobalXP = globalLvl.level * 100;
  let leveledUpGlobal = false;
  let globalRewardAmount = 0;

  if (globalLvl.xp >= neededGlobalXP) {
    globalLvl.xp -= neededGlobalXP;
    globalLvl.level++;
    leveledUpGlobal = true;
    globalRewardAmount = 10000 + Math.max(0, globalLvl.level - 2) * 5000;
    const econ = getEconomyUser(userId);
    econ.balance += globalRewardAmount;
    saveEconomy();
  }
  saveGlobalLevels();

  // Per-server level-up -> dedicated level channel (or current channel if unset)
  if (leveledUpServer && isModuleEnabled(message.guild.id, "level_auto_msg")) {
    const serverLevelChannel = (cfg.channels.level && client.channels.cache.get(cfg.channels.level)) || message.channel;
    if (serverLevelChannel) {
      const lvlCtx = {
        member: message.member,
        user: message.author,
        guild: message.guild,
        client,
        level: serverLvl.level,
        xp: serverLvl.xp,
        neededXp: neededServerXP,
        globalLevel: globalLvl.level,
        globalXp: globalLvl.xp,
        reward: formatVexa(globalRewardAmount)
      };

      const payload = buildCustomEventMessagePayload(message.guild, "level", lvlCtx, () => {
        const levelUpEmbed = new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle("🎉 LEVEL UP!")
          .setDescription(
            "🌸 **A NEW DECREE** 🌸\n\n" +
            "**CONGRATULATIONS** 🧑‍🌾\n" +
            `**${message.member?.displayName || message.author.username}!** YOU REACHED **LEVEL ${serverLvl.level}** IN **${message.guild.name}** 💧\n` +
            `${CUSTOM_EMOJI.rank} **Global Level:** **${globalLvl.level}** (*${globalLvl.xp}/${neededGlobalXP} XP*)\n\n` +
            "🕊️ **KEEP STRIVING 〜**\n" +
            "**GREATNESS AWAITS**\n" +
            "**AT THE NEXT STEP OF 〜**\n" +
            "**YOUR PATH 〜 <3.** 🕊️"
          )
          .setThumbnail(message.author.displayAvatarURL({ dynamic: true, size: 256 }));

        return { content: `${message.author}`, embeds: [levelUpEmbed] };
      });

      await serverLevelChannel.send(payload).catch(() => {});
    }
  }

  // Global level-up -> exact chat where the user's last message came from
  if (leveledUpGlobal && isModuleEnabled(message.guild.id, "level_auto_msg")) {
    const globalEmbed = new EmbedBuilder()
      .setColor(0x00A8FC)
      .setTitle(`${CUSTOM_EMOJI.congratsAnim} Global Level Up`)
      .setDescription(
        `${CUSTOM_EMOJI.arrow13} ${message.author} reached **Global Level ${globalLvl.level}**\n` +
        `${CUSTOM_EMOJI.moneyAnim} **Gift Reward:** **${formatVexa(globalRewardAmount)}**`
      );

    await message.channel.send({ embeds: [globalEmbed] }).catch(() => {});
  }
});

/* =========================
   SLASH COMMANDS & INTERACTIONS
========================= */
client.on("interactionCreate", async (interaction) => {

  /* =========================
     CHAT INPUT COMMANDS
  ========================= */
  if (interaction.isChatInputCommand()) {
    await recordCommandUsage(interaction.guildId, interaction.commandName);
    const { commandName } = interaction;
    const member = interaction.member;

    function noPerm() {
      return interaction.reply({
        content: "❌ You don't have permission to do this.",
        ephemeral: true
      });
    }

     /* --- /AUTOROLE (PER-SERVER AUTO JOIN ROLE) --- */
    if (commandName === "autorole") {
      if (!isGuildAdmin(member)) return noPerm();
      const sub = interaction.options.getSubcommand();
      const cfg = getGuildConfig(interaction.guildId);

      if (sub !== "list" && !(await requireOwnerAuth(interaction))) return;

      if (sub === "add") {
        const role = interaction.options.getRole("role");
        const includeBots = interaction.options.getBoolean("include_bots") ?? false;

        if (role.managed || role.id === interaction.guild.id) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.crossAnim} You cannot use \`@everyone\` or an integration/bot-managed role as an autorole.`,
            flags: MessageFlags.Ephemeral
          });
        }

        const botMember = interaction.guild.members.me;
        if (botMember && role.position >= botMember.roles.highest.position) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.warningAnim} My highest role must be **above** ${role} in **Server Settings → Roles** so I can assign it.`,
            flags: MessageFlags.Ephemeral
          });
        }

        const existingIdx = cfg.autoRoles.findIndex(r => r.roleId === role.id);
        if (existingIdx !== -1) {
          cfg.autoRoles[existingIdx] = { roleId: role.id, includeBots };
        } else {
          cfg.autoRoles.push({ roleId: role.id, includeBots });
        }
        saveServerConfigs();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.settings} Moderation Log — AutoRole Added`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Role:** ${role} (\`${role.id}\`)\n` +
              `${CUSTOM_EMOJI.arrow13} **Include Bots:** \`${includeBots ? "Yes" : "No"}\``
            )
            .setTimestamp()
        );

        return interaction.reply({
          content: `${CUSTOM_EMOJI.checkAnim} **AutoRole Added!** New ${includeBots ? "members & bots" : "members"} will automatically receive ${role} upon joining.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "remove") {
        const role = interaction.options.getRole("role");
        const before = cfg.autoRoles.length;
        cfg.autoRoles = cfg.autoRoles.filter(r => r.roleId !== role.id);

        if (cfg.autoRoles.length === before) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.crossAnim} ${role} is not in this server's AutoRole list.`,
            flags: MessageFlags.Ephemeral
          });
        }

        saveServerConfigs();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.settings} Moderation Log — AutoRole Removed`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Role:** ${role} (\`${role.id}\`)`
            )
            .setTimestamp()
        );

        return interaction.reply({
          content: `🗑️ Removed ${role} from **${interaction.guild.name}**'s AutoRole list.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "clear") {
        cfg.autoRoles = [];
        saveServerConfigs();
        return interaction.reply({
          content: `${CUSTOM_EMOJI.pinUnlock} Cleared all AutoRoles in **${interaction.guild.name}**.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "list") {
        if (!cfg.autoRoles.length) {
          return interaction.reply({
            content: "📭 No AutoRoles configured in this server yet. Add one with `/autorole add role:@Role`.",
            flags: MessageFlags.Ephemeral
          });
        }

        const lines = cfg.autoRoles.map((entry, i) =>
          `**${i + 1}.** <@&${entry.roleId}> • Applies to: **${entry.includeBots ? "Members & Bots" : "Members Only"}**`
        ).join("\n");

        const embed = new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.settings} ${interaction.guild.name} • AutoRoles`)
          .setDescription(lines)
          .setTimestamp();

        return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
      }
    }

/* --- /TEST COMMAND (SIMULATE LEVEL, WELCOME, GOODBYE, BOOST, OR ALL) --- */
    if (commandName === "test") {
      if (!isGuildAdmin(member)) return noPerm();

      const targetEvent = interaction.options.getString("event") || "all";
      const targetUser = interaction.options.getUser("user") || interaction.user;
      const targetMember = await interaction.guild.members.fetch(targetUser.id).catch(() => interaction.member);
      const cfg = getGuildConfig(interaction.guildId);

      await interaction.deferReply({ flags: MessageFlags.Ephemeral });

      const sentResults = [];

      // 1. LEVEL UP (Per-Server + Global)
      if (targetEvent === "all" || targetEvent === "level") {
        const serverLvl = getGuildUserLevel(interaction.guildId, targetUser.id);
        const globalLvl = getGlobalUserLevel(targetUser.id);
        const neededServerXP = serverLvl.level * 100;
        const neededGlobalXP = globalLvl.level * 100;
        const sampleReward = 10000 + Math.max(0, globalLvl.level - 2) * 5000;

        const serverLevelChannel = (cfg.channels.level && client.channels.cache.get(cfg.channels.level)) || interaction.channel;
        const lvlCtx = {
          member: targetMember,
          user: targetUser,
          guild: interaction.guild,
          client: interaction.client,
          level: serverLvl.level,
          xp: serverLvl.xp,
          neededXp: neededServerXP,
          globalLevel: globalLvl.level,
          globalXp: globalLvl.xp,
          reward: formatVexa(sampleReward)
        };

        const serverPayload = buildCustomEventMessagePayload(interaction.guild, "level", lvlCtx, () => {
          const levelUpEmbed = new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle("🎉 LEVEL UP!")
            .setDescription(
              "🌸 **A NEW DECREE** 🌸\n\n" +
              "**CONGRATULATIONS** 🧑‍🌾\n" +
              `**${targetMember?.displayName || targetUser.username}!** YOU REACHED **LEVEL ${serverLvl.level}** IN **${interaction.guild.name}** 💧\n` +
              `${CUSTOM_EMOJI.rank} **Global Level:** **${globalLvl.level}** (*${globalLvl.xp}/${neededGlobalXP} XP*)\n\n` +
              "🕊️ **KEEP STRIVING 〜**\n" +
              "**GREATNESS AWAITS**\n" +
              "**AT THE NEXT STEP OF 〜**\n" +
              "**YOUR PATH 〜 <3.** 🕊️"
            )
            .setThumbnail(targetUser.displayAvatarURL({ dynamic: true, size: 256 }));

          return { content: `${targetUser}`, embeds: [levelUpEmbed] };
        });

        await serverLevelChannel.send(serverPayload).catch(() => {});

        const globalEmbed = new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.congratsAnim} Global Level Up`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} ${targetUser} reached **Global Level ${globalLvl.level}**\n` +
            `${CUSTOM_EMOJI.moneyAnim} **Gift Reward:** **${formatVexa(sampleReward)}**`
          );

        await interaction.channel.send({ embeds: [globalEmbed] }).catch(() => {});
        sentResults.push(`${CUSTOM_EMOJI.rank} **Level Up** → ${serverLevelChannel} & ${interaction.channel}`);
      }

      // 2. WELCOME
      if (targetEvent === "all" || targetEvent === "welcome") {
        const welcomeChannel = (cfg.channels.welcome && client.channels.cache.get(cfg.channels.welcome)) || interaction.channel;
        const welcomePayload = buildCustomEventMessagePayload(
          interaction.guild,
          "welcome",
          { member: targetMember, user: targetUser, guild: interaction.guild, client: interaction.client },
          () => {
            const formattedWelcome = formatTemplate(cfg.messages.welcome, { member: targetMember, guild: interaction.guild });
            const embed = new EmbedBuilder()
              .setColor(0x8600FF)
              .setAuthor({ name: targetUser.username, iconURL: targetUser.displayAvatarURL() })
              .setTitle(`🎉 Welcome to ${interaction.guild.name}!`)
              .setDescription(`${formattedWelcome}\n\n✨ We hope you enjoy your stay!`)
              .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
              .setImage(BANNER)
              .setFooter({ text: `You are our #${interaction.guild.memberCount} member!` })
              .setTimestamp();

            return { content: `${targetUser}`, embeds: [embed] };
          }
        );

        await welcomeChannel.send(welcomePayload).catch(() => {});
        sentResults.push(`${CUSTOM_EMOJI.checkAnim} **Welcome** → ${welcomeChannel}`);
      }

      // 3. GOODBYE
      if (targetEvent === "all" || targetEvent === "goodbye") {
        const goodbyeChannel = (cfg.channels.goodbye && client.channels.cache.get(cfg.channels.goodbye)) || interaction.channel;
        const goodbyePayload = buildCustomEventMessagePayload(
          interaction.guild,
          "goodbye",
          { member: targetMember, user: targetUser, guild: interaction.guild, client: interaction.client },
          () => {
            const formattedGoodbye = formatTemplate(cfg.messages.goodbye, { member: targetMember, guild: interaction.guild });
            const embed = new EmbedBuilder()
              .setColor(0xED4245)
              .setAuthor({
                name: targetUser.username,
                iconURL: targetUser.displayAvatarURL({ dynamic: true })
              })
              .setTitle(`👋 Goodbye from ${interaction.guild.name}`)
              .setDescription(`${formattedGoodbye}\n\n💔 We're sad to see you go\n🌍 You're always welcome back!`)
              .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
              .setImage(BANNER)
              .setFooter({ text: `We now have ${interaction.guild.memberCount} members...` })
              .setTimestamp();

            return { embeds: [embed] };
          }
        );

        await goodbyeChannel.send(goodbyePayload).catch(() => {});
        sentResults.push(`${CUSTOM_EMOJI.crossAnim} **Goodbye** → ${goodbyeChannel}`);
      }

      // 4. BOOST
      if (targetEvent === "all" || targetEvent === "boost") {
        const boostChannel = (cfg.channels.boost && client.channels.cache.get(cfg.channels.boost)) || interaction.channel;
        const boostPayload = buildCustomEventMessagePayload(
          interaction.guild,
          "boost",
          { member: targetMember, user: targetUser, guild: interaction.guild, client: interaction.client },
          () => {
            const formattedBoost = formatTemplate(cfg.messages.boost, { member: targetMember, guild: interaction.guild });
            const embed = new EmbedBuilder()
              .setColor(0xFF73FA)
              .setTitle("🚀 New Server Boost!")
              .setDescription(
                `${formattedBoost}\n\n` +
                `Your support helps us improve **${interaction.guild.name}**, unlock new perks, and keep the community growing stronger every day.\n\n` +
                `✨ We truly appreciate your support and generosity!`
              )
              .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
              .setImage(BANNER)
              .setFooter({ text: `${interaction.guild.name} Booster System` })
              .setTimestamp();

            return { content: `🎉 ${targetUser} just boosted the server!`, embeds: [embed] };
          }
        );

        await boostChannel.send(boostPayload).catch(() => {});
        sentResults.push(`${CUSTOM_EMOJI.boostAnim} **Boost** → ${boostChannel}`);
      }

      const summaryEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.settings} Test Event Dispatched`)
        .setDescription(sentResults.join("\n"))
        .setFooter({ text: "Uses custom /embedbuilder settings if enabled, otherwise default" })
        .setTimestamp();

      return interaction.editReply({ embeds: [summaryEmbed] });
    }
     
if (commandName === "embed") {
      if (!isGuildAdmin(member)) return noPerm();
      const sub = interaction.options.getSubcommand();

      if (sub === "variables") {
        const varEmbed = new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.magicBookAnim} Embed Builder Variables`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **User:** \`{user}\`, \`{username}\`, \`{displayname}\`, \`{tag}\`, \`{user_id}\`, \`{user_avatar}\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Server:** \`{server}\`, \`{server_id}\`, \`{membercount}\`, \`{boosts}\`, \`{boost_tier}\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Media:** \`{server_thumbnail}\`, \`{server_icon}\`, \`{server_banner}\`, \`{bot_avatar}\`, or any \`https://...\` link\n` +
            `${CUSTOM_EMOJI.arrow13} **Leveling:** \`{level}\`, \`{xp}\`, \`{needed_xp}\`, \`{global_level}\`, \`{global_xp}\`, \`{reward}\`\n\n` +
            `💡 *Tip: Use \`/embed edit\` or \`/embed set\` with only the fields you want to change—existing fields stay intact. Pass \`none\` to remove a field.*`
          )
          .setTimestamp();
        return interaction.reply({ embeds: [varEmbed], flags: MessageFlags.Ephemeral });
      }

      if (sub !== "preview" && sub !== "view" && !(await requireOwnerAuth(interaction))) return;

      const eventKey = interaction.options.getString("event");
      const cfg = getGuildConfig(interaction.guildId);
      const embedsMap = ensureGuildEmbeds(cfg);
      const current = embedsMap[eventKey] || getDefaultEmbedConfig();

      if (sub === "view") {
        const rawEmbed = new EmbedBuilder()
          .setColor(parseHexColor(current.color, 0x00A8FC))
          .setTitle(`${CUSTOM_EMOJI.noteAnim} ${eventKey.toUpperCase()} Embed Configuration`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **Status:** **${current.enabled ? "ENABLED" : "DISABLED"}**\n` +
            `${CUSTOM_EMOJI.arrow13} **Color:** \`${current.color || "#00A8FC"}\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Content:** ${current.content ? `\`${current.content.slice(0, 200)}\`` : "*None*"}\n` +
            `${CUSTOM_EMOJI.arrow13} **Title:** ${current.title ? `\`${current.title.slice(0, 200)}\`` : "*None*"}\n` +
            `${CUSTOM_EMOJI.arrow13} **Description:** ${current.description ? `\`\`\`\n${current.description.slice(0, 800)}\n\`\`\`` : "*None*\n"}` +
            `${CUSTOM_EMOJI.arrow13} **Thumbnail:** ${current.thumbnail ? `\`${current.thumbnail}\`` : "*Default*"}\n` +
            `${CUSTOM_EMOJI.arrow13} **Banner:** ${current.banner ? `\`${current.banner}\`` : "*Default*"}\n` +
            `${CUSTOM_EMOJI.arrow13} **Footer:** ${current.footer ? `\`${current.footer.slice(0, 200)}\`` : "*None*"}`
          )
          .setFooter({ text: `Edit any field anytime with /embed edit event:${eventKey}` })
          .setTimestamp();

        return interaction.reply({ embeds: [rawEmbed], flags: MessageFlags.Ephemeral });
      }

      if (sub === "set" || sub === "edit") {
        const enabledOpt = interaction.options.getBoolean("enabled");
        const titleOpt = interaction.options.getString("title");
        const descOpt = interaction.options.getString("description");
        const colorOpt = interaction.options.getString("color");
        const thumbOpt = interaction.options.getString("thumbnail");
        const bannerOpt = interaction.options.getString("banner");
        const footerOpt = interaction.options.getString("footer");
        const contentOpt = interaction.options.getString("content");

        const isClearToken = (v) => typeof v === "string" && ["none", "clear", "null"].includes(v.trim().toLowerCase());

        if (thumbOpt !== null && !isClearToken(thumbOpt) && !thumbOpt.trim().startsWith("{") && !isValidHttpUrl(thumbOpt)) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.crossAnim} Thumbnail must be a valid \`http://\`/\`https://\` URL, a placeholder like \`{server_thumbnail}\` or \`{user_avatar}\`, or \`none\`.`,
            flags: MessageFlags.Ephemeral
          });
        }

        if (bannerOpt !== null && !isClearToken(bannerOpt) && !bannerOpt.trim().startsWith("{") && !isValidHttpUrl(bannerOpt)) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.crossAnim} Banner must be a valid \`http://\`/\`https://\` URL, a placeholder like \`{server_banner}\` or \`{user_avatar}\`, or \`none\`.`,
            flags: MessageFlags.Ephemeral
          });
        }

        const resolveField = (incoming, existingVal) => {
          if (incoming === null) return existingVal;
          if (isClearToken(incoming)) return null;
          return incoming;
        };

        const resolveMediaField = (incoming, existingVal) => {
          if (incoming === null) return existingVal;
          if (isClearToken(incoming)) return null;
          return incoming.trim();
        };

        const updatedFields = [];
        if (enabledOpt !== null) updatedFields.push(`status (\`${enabledOpt ? "ENABLED" : "DISABLED"}\`)`);
        if (titleOpt !== null) updatedFields.push("title");
        if (descOpt !== null) updatedFields.push("description");
        if (colorOpt !== null) updatedFields.push("color");
        if (thumbOpt !== null) updatedFields.push("thumbnail");
        if (bannerOpt !== null) updatedFields.push("banner");
        if (footerOpt !== null) updatedFields.push("footer");
        if (contentOpt !== null) updatedFields.push("content");

        if (updatedFields.length === 0) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.warningAnim} No fields were provided to update. Pass at least one option (e.g. \`title\`, \`description\`, \`color\`, \`banner\`, or \`enabled\`).`,
            flags: MessageFlags.Ephemeral
          });
        }

        const nextEnabled = enabledOpt !== null ? enabledOpt : current.enabled;

        embedsMap[eventKey] = {
          ...current,
          enabled: nextEnabled,
          title: resolveField(titleOpt, current.title),
          description: resolveField(descOpt, current.description),
          color: colorOpt !== null ? colorOpt.trim() : current.color,
          thumbnail: resolveMediaField(thumbOpt, current.thumbnail),
          banner: resolveMediaField(bannerOpt, current.banner),
          footer: resolveField(footerOpt, current.footer),
          content: resolveField(contentOpt, current.content),
          timestamp: true
        };

        saveServerConfigs();

        return interaction.reply({
          content: `${CUSTOM_EMOJI.checkAnim} Updated **${eventKey.toUpperCase()}** embed (**${nextEnabled ? "ENABLED" : "DISABLED"}**) — changed: ${updatedFields.join(", ")}. Use \`/embed preview event:${eventKey}\` or \`/embed view event:${eventKey}\` to inspect it.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "clear") {
        embedsMap[eventKey] = getDefaultEmbedConfig();
        saveServerConfigs();
        return interaction.reply({
          content: `${CUSTOM_EMOJI.pinUnlock} Reset **${eventKey.toUpperCase()}** embed to default.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "preview") {
        const sampleCtx = {
          member: interaction.member,
          user: interaction.user,
          guild: interaction.guild,
          client: interaction.client,
          level: 5,
          xp: 120,
          neededXp: 500,
          globalLevel: 3,
          globalXp: 80,
          reward: "15,000 VEXAS"
        };

        const payload = buildCustomEventMessagePayload(interaction.guild, eventKey, sampleCtx, () => ({
          content: `${CUSTOM_EMOJI.noteAnim} **${eventKey.toUpperCase()}** is currently using its **default** configuration (custom embed not enabled).`
        }));

        return interaction.reply({ ...payload, flags: MessageFlags.Ephemeral });
      }
    }
     
/* --- /MODULE POPUP / PANEL COMMAND --- */
if (commandName === "module") {
  if (!isServerOwner(interaction.user, interaction.guild)) {
    return interaction.reply({ content: "❌ Only the **Server Owner** can configure server modules.", flags: MessageFlags.Ephemeral });
  }
  if (!hasGuildOwnerPin(interaction.guildId)) {
    return interaction.reply({ content: "🔐 Set an Owner PIN first with `/setpin pin:<your_pin>` before managing modules.", flags: MessageFlags.Ephemeral });
  }

  const key = `${interaction.guildId}:${interaction.user.id}`;
  const prev = pendingModuleSelections.get(key) || { mode: "multi", selected: [], action: "activate" };
  const state = { ...prev, panelChannelId: null, panelMessageId: null };
  pendingModuleSelections.set(key, state);

  const sent = await interaction.reply({
    ...buildModulePanelPayload(interaction.guildId, state),
    withResponse: true
  }).catch(() => null);

  if (sent?.resource?.message) {
    state.panelChannelId = sent.resource.message.channelId;
    state.panelMessageId = sent.resource.message.id;
    pendingModuleSelections.set(key, state);
  }
  return;
}

/* --- /AUTORESPONDER (PER-SERVER) --- */
    if (commandName === "autoresponder") {
      if (!isGuildAdmin(member)) return noPerm();
      const sub = interaction.options.getSubcommand();
      const cfg = getGuildConfig(interaction.guildId);

      if (sub === "add") {
        const trigger = interaction.options.getString("trigger").trim();
        const response = interaction.options.getString("response").trim();
        const match = interaction.options.getString("match") || "contains";

        const existingIdx = cfg.autoResponders.findIndex(r => r.trigger.toLowerCase() === trigger.toLowerCase());
        if (existingIdx !== -1) {
          cfg.autoResponders[existingIdx] = { trigger, response, match };
        } else {
          cfg.autoResponders.push({ trigger, response, match });
        }
        saveServerConfigs();

        return interaction.reply({
          content: `✅ **Auto Responder Saved!**\n• **Trigger:** \`${trigger}\` (*${match}*)\n• **Response:** ${response}`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "remove") {
        const trigger = interaction.options.getString("trigger").trim().toLowerCase();
        const before = cfg.autoResponders.length;
        cfg.autoResponders = cfg.autoResponders.filter(r => r.trigger.toLowerCase() !== trigger);
        if (cfg.autoResponders.length === before) {
          return interaction.reply({ content: `❌ Trigger \`${trigger}\` was not found.`, flags: MessageFlags.Ephemeral });
        }
        saveServerConfigs();
        return interaction.reply({ content: `🗑️ Removed Auto Responder trigger \`${trigger}\`.`, flags: MessageFlags.Ephemeral });
      }

      if (sub === "list") {
        if (!cfg.autoResponders.length) {
          return interaction.reply({ content: "📭 No Auto Responder triggers configured in this server yet.", flags: MessageFlags.Ephemeral });
        }
        const lines = cfg.autoResponders.map((r, i) =>
          `**${i + 1}.** \`${r.trigger}\` (*${r.match}*) → ${r.response}`
        ).join("\n");
        const embed = new EmbedBuilder()
          .setColor(0x7C3AED)
          .setTitle(`💬 ${interaction.guild.name} • Auto Responders`)
          .setDescription(lines.slice(0, 4000))
          .setTimestamp();
        return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
      }
    }

    /* --- /AUTOREACTOR (PER-SERVER) --- */
  if (commandName === "autoreactor") {
      if (!isGuildAdmin(member)) return noPerm();
      const sub = interaction.options.getSubcommand();
      const cfg = getGuildConfig(interaction.guildId);

      if (sub === "add") {
        const trigger = interaction.options.getString("trigger").trim();
        const emoji = interaction.options.getString("emoji").trim();
        const match = interaction.options.getString("match") || "contains";
        const emojis = parseEmojiListForReact(emoji);

        if (!emojis.length) {
          return interaction.reply({
            content: "❌ Provide at least one valid emoji (e.g. `🔥 🎉` or custom emojis).",
            flags: MessageFlags.Ephemeral
          });
        }

        const existingIdx = cfg.autoReactors.findIndex(r => r.trigger.toLowerCase() === trigger.toLowerCase());
        const entry = { trigger, emoji, emojis, match };
        if (existingIdx !== -1) {
          cfg.autoReactors[existingIdx] = entry;
        } else {
          cfg.autoReactors.push(entry);
        }
        saveServerConfigs();

        return interaction.reply({
          content: `✅ **Auto Reactor Saved!**\n• **Trigger:** \`${trigger}\` (*${match}*)\n• **Emojis (${emojis.length}):** ${emoji}`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (sub === "remove") {
        const trigger = interaction.options.getString("trigger").trim().toLowerCase();
        const before = cfg.autoReactors.length;
        cfg.autoReactors = cfg.autoReactors.filter(r => r.trigger.toLowerCase() !== trigger);
        if (cfg.autoReactors.length === before) {
          return interaction.reply({ content: `❌ Trigger \`${trigger}\` was not found.`, flags: MessageFlags.Ephemeral });
        }
        saveServerConfigs();
        return interaction.reply({ content: `🗑️ Removed Auto Reactor trigger \`${trigger}\`.`, flags: MessageFlags.Ephemeral });
      }

      if (sub === "list") {
        if (!cfg.autoReactors.length) {
          return interaction.reply({ content: "📭 No Auto Reactor triggers configured in this server yet.", flags: MessageFlags.Ephemeral });
        }
        const lines = cfg.autoReactors.map((r, i) => {
          const count = Array.isArray(r.emojis) && r.emojis.length
            ? r.emojis.length
            : parseEmojiListForReact(r.emoji).length;
          return `**${i + 1}.** \`${r.trigger}\` (*${r.match}*, ${count} emoji${count === 1 ? "" : "s"}) → ${r.emoji}`;
        }).join("\n");
        const embed = new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`⚡ ${interaction.guild.name} • Auto Reactors`)
          .setDescription(lines.slice(0, 4000))
          .setTimestamp();
        return interaction.reply({ embeds: [embed], flags: MessageFlags.Ephemeral });
      }
    }

    /* --- /PURGE & /DLT MSG --- */
    if (commandName === "purge" || commandName === "dlt") {
      if (!canManageChat(member)) return noPerm();
      if (commandName === "dlt" && interaction.options.getSubcommand() !== "msg") return;

      const amount = interaction.options.getInteger("amount");
      const targetUser = interaction.options.getUser("user");

      await interaction.deferReply({ flags: MessageFlags.Ephemeral });

      const fetched = await interaction.channel.messages.fetch({ limit: 100 }).catch(() => null);
      if (!fetched) {
        return interaction.editReply({ content: "❌ Failed to fetch messages in this channel." });
      }

      let toDelete = Array.from(fetched.values());
      if (targetUser) {
        toDelete = toDelete.filter(m => m.author.id === targetUser.id);
      }
      toDelete = toDelete.slice(0, amount);

      const deleted = await interaction.channel.bulkDelete(toDelete, true).catch(() => null);
      if (!deleted) {
        return interaction.editReply({ content: "❌ Could not delete messages. Make sure I have **Manage Messages** permission and messages are under 14 days old." });
      }

      return interaction.editReply({
        content: `🧹 Deleted **${deleted.size}** message(s)${targetUser ? ` from **${targetUser.tag}**` : ""} in ${interaction.channel}.`
      });
    }
     
/* --- Economy Games --- */
if (commandName === "battle") return runDinoBattle(interaction, interaction.user, interaction.options.getUser("opponent"), interaction.options.getInteger("bet") || 0);
if (commandName === "coinflip") return interaction.reply(runCoinflip(interaction.user.id, interaction.options.getInteger("bet"), interaction.options.getString("side") || "heads"));
if (commandName === "spin") return interaction.reply(runSpin(interaction.user.id, interaction.options.getInteger("bet")));
if (commandName === "mines") return runMines(interaction, interaction.user, interaction.options.getInteger("bet"), interaction.options.getInteger("bombs") || 3);
if (commandName === "rps") return runRps(interaction, interaction.user, interaction.options.getUser("opponent"), interaction.options.getInteger("bet") || 0);
if (commandName === "chess") return runChess(interaction, interaction.user, interaction.options.getUser("opponent"), interaction.options.getInteger("bet") || 0);
if (commandName === "uno") return runUno(interaction, interaction.user, interaction.options.getUser("opponent"), interaction.options.getInteger("bet") || 0);
if (commandName === "typingrace") return runTypingRace(interaction, interaction.user, interaction.options.getInteger("bet"));

/* --- PREFIX SELECTOR --- */
if (commandName === "prefix") {
  if (interaction.user.id !== interaction.guild?.ownerId) {
    return interaction.reply({ content: "❌ Only the **Server Owner** can select the server prefix.", ephemeral: true });
  }
  const cur = getSelectedServerPrefix(interaction.guildId);
  const embed = new EmbedBuilder()
    .setColor(0x8600FF)
    .setTitle("🔤 Select Server Command Prefix")
    .setDescription(`Current Prefix: **\`${cur}\`**\n\nChoose a prefix below for economy, dinosaur hunting/battles/auctions, mini-games, and basic moderation (\`ban\`, \`mute\`, \`warn\`).`);
  const select = new StringSelectMenuBuilder()
    .setCustomId("prefix_select_menu")
    .setPlaceholder("Choose a prefix")
    .addOptions(ALLOWED_PREFIXES.map(p => ({ label: p, value: p, description: `Use "${p} <command>"` })));
  return interaction.reply({ embeds: [embed], components: [new ActionRowBuilder().addComponents(select)], ephemeral: true });
}
  
    /* --- HUNT / ZOO / TEAM / OPEN / EQUIP / DAILY / QUEST / AUCTION --- */ 
    if (commandName === "hunt") {
      const res = performHunt(interaction.user.id);
      return interaction.reply(res.ok ? { embeds: res.embeds } : { content: res.text, ephemeral: true });
    }

    if (commandName === "zoo") {
      const cd = checkEcoCooldown(interaction.user.id, "zoo");
      if (cd) return interaction.reply({ content: cd, ephemeral: true });
      const target = interaction.options.getUser("user") || interaction.user;
      return interaction.reply({ embeds: [buildCategoryZooEmbed(target)] });
    }

    if (commandName === "stash") {
      const cd = checkEcoCooldown(interaction.user.id, "stash");
      if (cd) return interaction.reply({ content: cd, ephemeral: true });
      const targetUser = interaction.options.getUser("user") || interaction.user;
      return interaction.reply({ embeds: [buildStashEmbed(targetUser, interaction.guildId)] });
    }

    if (commandName === "cash") {
      const cd = checkEcoCooldown(interaction.user.id, "cash");
      if (cd) return interaction.reply({ content: cd, ephemeral: true });

      const target = interaction.options.getUser("user") || interaction.user;
      const u = getEconomyUser(target.id);
      const balEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.moneyAnim} ${target.username}'s Balance`)
        .setDescription(`${CUSTOM_EMOJI.arrow13} **Cash:** **${formatVexa(u.balance)}**`);
      return interaction.reply({ embeds: [balEmbed] });
    }

    if (commandName === "cgive") {
      const cd = checkEcoCooldown(interaction.user.id, "give");
      if (cd) return interaction.reply({ content: cd, ephemeral: true });

      const recipient = interaction.options.getUser("user");
      const amount = interaction.options.getInteger("amount");
      const res = executeGiveCurrency(interaction.user, recipient, amount);
      if (!res.ok) return interaction.reply({ content: res.text, ephemeral: true });

      const isFounder = BOT_FOUNDER_IDS.has(interaction.user.id);
      const giveEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.moneyAnim} ${isFounder ? "Founder VEXA Grant" : "VEXA Transfer"}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **From:** ${interaction.user}\n` +
          `${CUSTOM_EMOJI.arrow13} **To:** ${recipient}\n` +
          `${CUSTOM_EMOJI.arrow13} **Amount:** **${formatVexa(amount)}**\n` +
          `${CUSTOM_EMOJI.checkAnim} **${isFounder ? "Recipient Balance" : "Your Remaining Balance"}:** **${formatVexa(isFounder ? getEconomyUser(recipient.id).balance : getEconomyUser(interaction.user.id).balance)}**`
        );
      return interaction.reply({ embeds: [giveEmbed] });
    }

    if (commandName === "sell") {
      const cd = checkEcoCooldown(interaction.user.id, "sell");
      if (cd) return interaction.reply({ content: cd, ephemeral: true });

      const rawTarget = interaction.options.getString("target").trim();
      const amountOpt = interaction.options.getInteger("amount");

      if (rawTarget.toLowerCase() === "all" || rawTarget.toLowerCase() === "zoo") {
        const res = sellZooOrDino(interaction.user.id, "all");
        return interaction.reply({ content: res.text, ephemeral: !res.ok });
      }

      const qty = amountOpt ? String(amountOpt) : "1";
      const res = sellZooOrDino(interaction.user.id, rawTarget, qty);
      return interaction.reply({ content: res.text, ephemeral: !res.ok });
    }
     
    if (commandName === "team") {
      const u = getEconomyUser(interaction.user.id);
      const rawInputs = [
        interaction.options.getString("dino1"),
        interaction.options.getString("dino2"),
        interaction.options.getString("dino3")
      ].filter(Boolean);
      if (!rawInputs.length) return interaction.reply({ embeds: [buildZooEmbed(interaction.user)] });
      const newWarriors = [];
      for (const nameStr of rawInputs.slice(0, MAX_WARRIORS)) {
        const d = findDinoByIdOrName(nameStr);
        if (!d || (u.dinos[d.id] || 0) < 1) return interaction.reply({ content: `❌ You don't own **${nameStr}**.`, ephemeral: true });
        if (!newWarriors.includes(d.id)) newWarriors.push(d.id);
      }
      u.warriors = newWarriors;
      saveEconomy();
      return interaction.reply({ content: `🛡️ Set **${newWarriors.length}** active warrior(s) for battles!` });
    }

    if (commandName === "open") {
      const res = performOpenBox(interaction.user.id, interaction.options.getString("box"));
      return interaction.reply({ content: res.text, ephemeral: !res.ok });
    }

    if (commandName === "equip") {
      const wName = interaction.options.getString("weapon").trim().toLowerCase();
      const u = getEconomyUser(interaction.user.id);
      const found = WEAPON_CATALOG.find(w => w.name.toLowerCase() === wName || w.id === wName);
      if (!found || !u.weapons.includes(found.id)) return interaction.reply({ content: "❌ You don't own that weapon.", ephemeral: true });
      u.equippedWeaponId = found.id;
      saveEconomy();
      return interaction.reply({ content: `⚔️ Equipped ${found.emoji} **${found.name}**!` });
    }

    if (commandName === "daily") {
      const res = performDaily(interaction.user.id);
      return interaction.reply({ content: res.text, ephemeral: !res.ok });
    }

    if (commandName === "quest") {
      return interaction.reply({ embeds: [buildQuestEmbed(interaction.user)] });
    }

    if (commandName === "auction") {
      settleExpiredAuctions();
      const sub = interaction.options.getSubcommand();
      if (sub === "list") {
        const dino = findDinoByIdOrName(interaction.options.getString("dino"));
        const startBid = interaction.options.getInteger("start_bid");
        const durMs = ms(interaction.options.getString("duration"));
        if (!durMs || durMs < 10000 || durMs > 7 * 24 * 3600000) return interaction.reply({ content: "❌ Invalid duration (e.g. `10m`, `1h`, `12h`).", ephemeral: true });
        if (startBid < 10) return interaction.reply({ content: "❌ Starting bid must be at least 10.", ephemeral: true });
        if (!dino || !["rare", "epic", "legendary", "mythic"].includes(dino.tierKey)) return interaction.reply({ content: "❌ Only **Rare, Epic, Legendary, or Mythic** dinosaurs can be auctioned.", ephemeral: true });
        const seller = getEconomyUser(interaction.user.id);
        if ((seller.dinos[dino.id] || 0) < 1) return interaction.reply({ content: `❌ You don't own **${dino.name}**.`, ephemeral: true });
        seller.dinos[dino.id] -= 1;
        seller.warriors = seller.warriors.filter(id => id !== dino.id);
        saveEconomy();
        const aucId = `auc_${crypto.randomBytes(3).toString("hex")}`;
        const endsAt = Date.now() + durMs;
        auctionsDB.push({ id: aucId, sellerId: interaction.user.id, dinoId: dino.id, dinoName: dino.name, dinoEmoji: dino.emoji, tierLabel: dino.tierLabel, highestBid: startBid, highestBidderId: null, endsAt, ended: false });
        saveAuctions();
        return interaction.reply({ content: `🏛️ Listed ${dino.emoji} **${dino.name}** (*${dino.tierLabel}*)! ID: \`${aucId}\` | Min Bid: **${startBid.toLocaleString()}** | Ends <t:${Math.floor(endsAt / 1000)}:R>` });
      }
      if (sub === "bid") {
        const aucId = interaction.options.getString("auction_id").trim();
        const bidAmt = interaction.options.getInteger("amount");
        const auc = auctionsDB.find(a => a.id === aucId && !a.ended);
        if (!auc) return interaction.reply({ content: "❌ Active auction not found.", ephemeral: true });
        if (bidAmt <= auc.highestBid) return interaction.reply({ content: `❌ Bid must be greater than **${auc.highestBid.toLocaleString()}**.`, ephemeral: true });
        const bidder = getEconomyUser(interaction.user.id);
        if (bidder.balance < bidAmt) return interaction.reply({ content: "❌ Insufficient currency balance.", ephemeral: true });
        auc.highestBid = bidAmt;
        auc.highestBidderId = interaction.user.id;
        saveAuctions();
        return interaction.reply({ content: `🔨 ${interaction.user} bid **${bidAmt.toLocaleString()}** on ${auc.dinoEmoji} **${auc.dinoName}** (\`${auc.id}\`)!` });
      }
      if (sub === "active") {
        const active = auctionsDB.filter(a => !a.ended);
        if (!active.length) return interaction.reply({ content: "🏛️ No active global auctions right now.", ephemeral: true });
        const lines = active.slice(0, 10).map(a => `• **ID:** \`${a.id}\` | ${a.dinoEmoji} **${a.dinoName}** (*${a.tierLabel}*) | Bid: **${a.highestBid.toLocaleString()}** ${a.highestBidderId ? `by <@${a.highestBidderId}>` : "(No bids)"} | Ends <t:${Math.floor(a.endsAt / 1000)}:R>`);
        return interaction.reply({ embeds: [new EmbedBuilder().setColor(0x8600FF).setTitle("🏛️ Global Dinosaur Auctions").setDescription(lines.join("\n\n"))] });
      }
    }
     
    /* --- SET OR CHANGE SERVER OWNER PIN --- */
    if (commandName === "setpin") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Only the **Server Owner** can set or change this server's PIN.", flags: MessageFlags.Ephemeral });
      }

      const newPin = interaction.options.getString("pin").trim();
      const oldPin = interaction.options.getString("old_pin");

      if (newPin.length < 4) {
        return interaction.reply({ content: "❌ Your PIN must be at least **4 characters** long.", flags: MessageFlags.Ephemeral });
      }

      if (hasGuildOwnerPin(interaction.guildId)) {
        if (!oldPin || !verifyGuildOwnerPin(interaction.guildId, oldPin)) {
          return interaction.reply({ content: "❌ A PIN is already set for this server. Provide the correct `old_pin` to change it.", flags: MessageFlags.Ephemeral });
        }
      }

      setGuildOwnerPin(interaction.guildId, newPin);
      unlockedOwnerSessions.set(`${interaction.guildId}:${interaction.user.id}`, Date.now() + OWNER_SESSION_DURATION_MS);

      return interaction.reply({
        content: "✅ **Personal Owner PIN Saved!** Your session is unlocked for **10 minutes**. Keep this PIN private—changing it in the future requires your current PIN.",
        flags: MessageFlags.Ephemeral
      });
    }

    /* --- UNLOCK OWNER SECURITY SESSION --- */
    if (commandName === "unlock") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Only the **Server Owner** can use this command.", flags: MessageFlags.Ephemeral });
      }

      if (!hasGuildOwnerPin(interaction.guildId)) {
        return interaction.reply({ content: "⚠️ No PIN is set yet. Run `/setpin pin:<your_pin>` first.", flags: MessageFlags.Ephemeral });
      }

      const pinInput = interaction.options.getString("pin");
      if (!verifyGuildOwnerPin(interaction.guildId, pinInput)) {
        console.warn(`[SECURITY ALERT] Failed Owner PIN attempt in ${interaction.guild.name} (${interaction.guild.id}) by ${interaction.user.tag}.`);
        return interaction.reply({ content: "❌ Invalid Owner PIN.", flags: MessageFlags.Ephemeral });
      }

      unlockedOwnerSessions.set(`${interaction.guildId}:${interaction.user.id}`, Date.now() + OWNER_SESSION_DURATION_MS);
      return interaction.reply({
        content: "✅ **Owner Session Unlocked** for **10 minutes**.",
        flags: MessageFlags.Ephemeral
      });
    }

    /* --- LOCK OWNER SECURITY SESSION --- */
    if (commandName === "lock") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Only the **Server Owner** can use this command.", flags: MessageFlags.Ephemeral });
      }

      unlockedOwnerSessions.delete(`${interaction.guildId}:${interaction.user.id}`);
      return interaction.reply({
        content: "🔒 **Owner Session Locked.** Major actions now require `/unlock`.",
        flags: MessageFlags.Ephemeral
      });
    }

    /* --- STAFF ROLE MANAGEMENT (SERVER OWNER ONLY) --- */
    if (commandName === "staff") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({
          content: "❌ Only the **Server Owner** can assign or configure staff roles.",
          ephemeral: true
        });
      }

      const sub = interaction.options.getSubcommand();
      if (sub !== "list" && !(await requireOwnerAuth(interaction))) return;

      const cfg = getGuildConfig(interaction.guildId);
      const staffCfg = ensureStaffConfig(cfg);

      if (sub === "add") {
        const targetUser = interaction.options.getUser("user");
        const roleKey = interaction.options.getString("role");
        const meta = STAFF_ROLES_META[roleKey];

        if (!Array.isArray(staffCfg.users[targetUser.id])) {
          staffCfg.users[targetUser.id] = [];
        }
        if (!staffCfg.users[targetUser.id].includes(roleKey)) {
          staffCfg.users[targetUser.id].push(roleKey);
        }
        saveServerConfigs();

        return interaction.reply({
          content: `✅ Assigned **${meta.label}** to ${targetUser} in **${interaction.guild.name}**.`,
          ephemeral: true
        });
      }

      if (sub === "remove") {
        const targetUser = interaction.options.getUser("user");
        const roleKey = interaction.options.getString("role");
        const meta = STAFF_ROLES_META[roleKey];

        if (Array.isArray(staffCfg.users[targetUser.id])) {
          staffCfg.users[targetUser.id] = staffCfg.users[targetUser.id].filter(r => r !== roleKey);
          if (staffCfg.users[targetUser.id].length === 0) {
            delete staffCfg.users[targetUser.id];
          }
          saveServerConfigs();
        }

        return interaction.reply({
          content: `🗑️ Removed **${meta.label}** from ${targetUser} in **${interaction.guild.name}**.`,
          ephemeral: true
        });
      }

if (sub === "linkrole") {
        const tier = interaction.options.getString("tier");
        const discordRole = interaction.options.getRole("role");
        const meta = STAFF_ROLES_META[tier];

        staffCfg.roleLinks[tier] = discordRole ? discordRole.id : null;
        saveServerConfigs();

        return interaction.reply({
          content: discordRole
            ? `${CUSTOM_EMOJI.checkAnim} Linked Discord role ${discordRole} to **${meta.label}**.`
            : `${CUSTOM_EMOJI.pinUnlock} Unlinked Discord role for **${meta.label}**.`,
          ephemeral: true
        });
      }

      if (sub === "unlinkrole") {
        const tier = interaction.options.getString("tier");
        const meta = STAFF_ROLES_META[tier];

        staffCfg.roleLinks[tier] = null;
        saveServerConfigs();

        return interaction.reply({
          content: `${CUSTOM_EMOJI.pinUnlock} Unlinked Discord role for **${meta.label}**.`,
          ephemeral: true
        });
      }
       
      if (sub === "list") {
        const entries = Object.entries(staffCfg.users);
        const userLines = entries.length
          ? entries.map(([uid, rKeys]) => {
              const labels = rKeys.map(k => STAFF_ROLES_META[k]?.label || k).join(", ");
              return `${CUSTOM_EMOJI.arrow13} <@${uid}> — **${labels}**`;
            }).join("\n")
          : "*No individual staff assignments set yet.*";

        const linkLines = Object.entries(STAFF_ROLES_META).map(([k, meta]) => {
          const rid = staffCfg.roleLinks[k];
          return `${CUSTOM_EMOJI.arrow13} **${meta.label}:** ${rid ? `<@&${rid}>` : "*Not linked*"}`;
        }).join("\n");

        const embed = new EmbedBuilder()
          .setColor(0x8600FF)
          .setTitle(`${CUSTOM_EMOJI.chatModeration} ${interaction.guild.name} • Staff Hierarchy`)
          .addFields(
            { name: "Assigned Staff Members", value: userLines, inline: false },
            { name: "Linked Discord Roles", value: linkLines, inline: false }
          )
          .setTimestamp();

        return interaction.reply({ embeds: [embed], ephemeral: true });
      }
    }
     
    /* --- ELEVATE TICKET TO OWNER OR CEO --- */
   /* --- ELEVATE TICKET TO OWNER OR CEO (PRIVATE) --- */
    if (commandName === "elevate") {
      if (!isTicketChannel(interaction.channel)) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.crossAnim} This command can only be used inside a ticket channel.`,
          flags: MessageFlags.Ephemeral
        });
      }

      const info = parseTicketTopic(interaction.channel.topic);
      const ownerCheck = isServerOwner(interaction.user, interaction.guild);
      const isClaimer = info.claimedById === interaction.user.id;

      if (!ownerCheck && !isClaimer) {
        return interaction.reply({
          content: info.claimedById
            ? `${CUSTOM_EMOJI.pinLock} Only the staff member who claimed this ticket (<@${info.claimedById}>) or the **Server Owner** can elevate it.`
            : `${CUSTOM_EMOJI.warningAnim} Claim this ticket first before elevating it.`,
          flags: MessageFlags.Ephemeral
        });
      }

      const target = interaction.options.getString("target");
      const reason = interaction.options.getString("reason") || "Payment / cash matter or further assistance required";
      const targetLabel = target === "owner" ? "Server Owner" : "CEO / Chief";
      const newStatus = target === "owner" ? "Escalated to Owner" : "Escalated to CEO";

      await interaction.channel.setTopic(
        buildTicketTopic({
          openerId: info.openerId,
          claimedById: info.claimedById,
          status: newStatus
        })
      ).catch(() => {});

      const privateEmbed = new EmbedBuilder()
        .setColor(0xF59E0B)
        .setTitle(`${CUSTOM_EMOJI.pinLock} Private Ticket Escalation — ${targetLabel}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **Ticket:** ${interaction.channel} (\`${interaction.channel.name}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Escalated By:** ${interaction.user}\n` +
          `${CUSTOM_EMOJI.arrow13} **Target Tier:** **${targetLabel}**\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
        )
        .setTimestamp();

      await interaction.user.send({ embeds: [privateEmbed] }).catch(() => {});

      return interaction.reply({
        content: `${CUSTOM_EMOJI.checkAnim} Ticket escalated privately to **${targetLabel}** (sent to your DMs).`,
        flags: MessageFlags.Ephemeral
      });
    }
     
    /* --- SETCHANNEL (ADMIN ONLY) --- */
    if (commandName === "setchannel") {
      if (!isGuildAdmin(member)) return noPerm();
      if (!(await requireOwnerAuth(interaction))) return;

      const feature = interaction.options.getString("feature");
      const channel = interaction.options.getChannel("channel");
      const cfg = getGuildConfig(interaction.guildId);

      cfg.channels[feature] = channel ? channel.id : null;
      saveServerConfigs();

      return interaction.reply({
        content: channel
          ? `✅ **${feature.toUpperCase()}** channel set to ${channel}.`
          : `🗑️ Cleared **${feature.toUpperCase()}** channel setting.`,
        ephemeral: true
      });
    }

    /* --- SETMESSAGE (ADMIN ONLY) --- */
    if (commandName === "setmessage") {
      if (!isGuildAdmin(member)) return noPerm();
      if (!(await requireOwnerAuth(interaction))) return;

      const type = interaction.options.getString("type");
      const text = interaction.options.getString("message").trim();
      const cfg = getGuildConfig(interaction.guildId);

      cfg.messages[type] = text;
      saveServerConfigs();

      const preview = formatTemplate(text, { member: interaction.member, guild: interaction.guild, level: 5 });
      return interaction.reply({
        content: `✅ Updated **${type}** message template!\n\n**Preview:**\n${preview}`,
        ephemeral: true
      });
    }

    /* --- PER-SERVER BADWORD & AUTOMOD PUNISHMENT MANAGER (ADMIN ONLY) --- */
    if (commandName === "badword") {
      if (!isGuildAdmin(member)) return noPerm();

      const sub = interaction.options.getSubcommand();
      if (sub !== "list" && !(await requireOwnerAuth(interaction))) return;

      const cfg = getGuildConfig(interaction.guildId);
      const serverWords = cfg.automod.badWords;
      const durations = cfg.automod.durations;

      if (sub === "add") {
        const tier = interaction.options.getString("tier");
        const word = interaction.options.getString("word").trim().toLowerCase();
        if (!word) return interaction.reply({ content: "❌ Provide a valid word or phrase.", ephemeral: true });

        if (!Array.isArray(serverWords[tier])) serverWords[tier] = [];
        if (serverWords[tier].some(w => w.toLowerCase() === word)) {
          return interaction.reply({ content: `⚠️ \`${word}\` is already in this server's **${tier.toUpperCase()}** list.`, ephemeral: true });
        }

        serverWords[tier].push(word);
        saveServerConfigs();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — BadWord Added`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Tier:** \`${tier.toUpperCase()}\`\n` +
              `${CUSTOM_EMOJI.arrow13} **Word:** ||\`${word}\`||`
            )
            .setTimestamp()
        );

        return interaction.reply({
          content: `${CUSTOM_EMOJI.checkAnim} Added \`${word}\` to **${interaction.guild.name}**'s **${tier.toUpperCase()}** AutoMod list.`,
          ephemeral: true
        });
      }

      if (sub === "remove") {
        const tier = interaction.options.getString("tier");
        const word = interaction.options.getString("word").trim().toLowerCase();
        if (!Array.isArray(serverWords[tier])) serverWords[tier] = [];

        const before = serverWords[tier].length;
        serverWords[tier] = serverWords[tier].filter(w => w.toLowerCase() !== word);
        if (serverWords[tier].length === before) {
          return interaction.reply({ content: `❌ \`${word}\` was not found in this server's **${tier.toUpperCase()}** list.`, ephemeral: true });
        }

        saveServerConfigs();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — BadWord Removed`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Tier:** \`${tier.toUpperCase()}\`\n` +
              `${CUSTOM_EMOJI.arrow13} **Word:** ||\`${word}\`||`
            )
            .setTimestamp()
        );

        return interaction.reply({
          content: `🗑️ Removed \`${word}\` from **${interaction.guild.name}**'s **${tier.toUpperCase()}** AutoMod list.`,
          ephemeral: true
        });
      }

      if (sub === "punishment") {
        const pType = interaction.options.getString("type");
        const rawDur = interaction.options.getString("duration").trim().toLowerCase();
        const isPerm = rawDur === "perm" || rawDur === "permanent";

        if (pType !== "ban" && isPerm) {
          return interaction.reply({
            content: `${CUSTOM_EMOJI.crossAnim} Only **AutoMod Ban** can be set to \`perm\`. For Mute or Anti-Spam Mute, enter a duration like \`10m\`, \`2h\`, or \`1d\`.`,
            ephemeral: true
          });
        }

        if (!isPerm) {
          const parsedMs = ms(rawDur);
          if (!parsedMs || parsedMs < 10000) {
            return interaction.reply({
              content: `${CUSTOM_EMOJI.crossAnim} Invalid duration. Use formats like \`10m\`, \`2h\`, \`7d\`${pType === "ban" ? ", or `perm`" : ""}.`,
              ephemeral: true
            });
          }
          if ((pType === "mute" || pType === "spam") && parsedMs > 28 * 24 * 3600000) {
            return interaction.reply({
              content: `${CUSTOM_EMOJI.crossAnim} Discord timeouts cannot exceed **28d**.`,
              ephemeral: true
            });
          }
        }

        durations[pType] = isPerm ? "perm" : rawDur;
        saveServerConfigs();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.settings} Moderation Log — AutoMod Duration Updated`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Rule:** \`${pType.toUpperCase()}\`\n` +
              `${CUSTOM_EMOJI.arrow13} **Duration:** \`${durations[pType]}\``
            )
            .setTimestamp()
        );

        return interaction.reply({
          content: `${CUSTOM_EMOJI.checkAnim} Set **${pType.toUpperCase()}** punishment duration for **${interaction.guild.name}** to **\`${durations[pType]}\`**.`,
          ephemeral: true
        });
      }

      if (sub === "list") {
        const tierFilter = interaction.options.getString("tier");
        const tiersToShow = tierFilter ? [tierFilter] : ["warn", "mute", "ban"];

        const lines = tiersToShow.map(t => {
          const list = serverWords[t] || [];
          return `**${t.toUpperCase()} (${list.length}):** ${list.length ? list.map(w => `\`${w}\``).join(", ") : "*None*"}`;
        });

        const embed = new EmbedBuilder()
          .setColor(0x8600FF)
          .setTitle(`🛡️ ${interaction.guild.name} • AutoMod Bad Words & Durations`)
          .setDescription(
            `**Punishment Durations:**\n` +
            `${CUSTOM_EMOJI.arrow13} **AutoMod Ban:** \`${durations.ban}\` | **AutoMod Mute:** \`${durations.mute}\` | **Anti-Spam Mute:** \`${durations.spam}\`\n\n` +
            lines.join("\n\n")
          )
          .setTimestamp();

        return interaction.reply({ embeds: [embed], ephemeral: true });
      }
    }

    /* --- LEVELADD (ADMIN ONLY, PER SERVER) --- */
    if (commandName === "leveladd") {
      if (!isGuildAdmin(member)) return noPerm();
      if (!(await requireOwnerAuth(interaction))) return;

      const target = interaction.options.getUser("user");
      const amount = interaction.options.getInteger("amount");
      const lvlData = getGuildUserLevel(interaction.guildId, target.id);

      lvlData.level = Math.max(1, lvlData.level + amount);
      saveLevels();

      return interaction.reply(
        `✅ ${target.tag} has been given **${amount} levels** in **${interaction.guild.name}**! Now level **${lvlData.level}**`
      );
    }

    /* --- BAN (ADMIN ONLY) --- */
    if (commandName === "ban") {
      if (!canBan(member)) return noPerm();
      if (!(await requireOwnerAuth(interaction))) return;

      const targetUser = interaction.options.getUser("user");
      const duration = interaction.options.getString("duration");
      const reason = interaction.options.getString("reason") || "No reason provided";
      const targetMember = await interaction.guild.members.fetch(targetUser.id).catch(() => null);

      if (targetMember && !canActOnTarget(member, targetMember)) {
        return interaction.reply({ content: "❌ You cannot ban someone of equal or higher staff rank.", ephemeral: true });
      }

      if (!bans[targetUser.id]) {
        bans[targetUser.id] = { history: [] };
      }

      if (duration.toLowerCase() === "perm" || duration.toLowerCase() === "permanent") {
        bans[targetUser.id].history.push({
          action: "Permanent Ban",
          moderator: interaction.user.tag,
          reason,
          duration: "Permanent",
          date: Date.now()
        });

        saveBans();
        await interaction.guild.members.ban(targetUser.id, { reason });

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Permanent Ban`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Target:** ${targetUser} (\`${targetUser.id}\`)\n` +
              `${CUSTOM_EMOJI.arrow13} **Duration:** \`Permanent\`\n` +
              `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
            )
            .setTimestamp()
        );
         
        return interaction.reply(
          `🔨 ${targetUser.tag} permanently banned.\nReason: ${reason}`
        );
      }

      const durationMs = ms(duration);
      if (!durationMs) return interaction.reply({ content: "❌ Use: 1h, 1d, 7d, 30d, etc.", ephemeral: true });

      bans[targetUser.id].history.push({
        action: "Temp Ban",
        moderator: interaction.user.tag,
        reason,
        duration,
        expires: Date.now() + durationMs,
        date: Date.now()
      });

      saveBans();
      await interaction.guild.members.ban(targetUser.id, { reason: `${reason} | Temp Ban` });

      await sendModLog(
        interaction.guild,
        new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Temp Ban`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
            `${CUSTOM_EMOJI.arrow13} **Target:** ${targetUser} (\`${targetUser.id}\`)\n` +
            `${CUSTOM_EMOJI.arrow13} **Duration:** \`${duration}\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
          )
          .setTimestamp()
      );
       
      interaction.reply(
        `🔨 ${targetUser.tag} banned for ${duration}`
      );

      setTimeout(async () => {
        try {
          await interaction.guild.members.unban(targetUser.id);
          if (!bans[targetUser.id]) return;

          bans[targetUser.id].history.push({
            action: "Auto Unban (Expired)",
            moderator: "System",
            date: Date.now()
          });

          saveBans();
          interaction.channel?.send(
            `🔓 ${targetUser.tag}'s temporary ban expired.`
          ).catch(() => {});
        } catch {}
      }, durationMs);
      return;
    }

    /* --- UNBAN (ADMIN ONLY) --- */
    if (commandName === "unban") {
      if (!canBan(member)) return noPerm();
      if (!(await requireOwnerAuth(interaction))) return;

      const userId = interaction.options.getString("user_id");

      try {
        await interaction.guild.members.unban(userId);

        if (!bans[userId]) {
          bans[userId] = { history: [] };
        }

        bans[userId].history.push({
          action: "Manual Unban",
          moderator: interaction.user.tag,
          date: Date.now()
        });

        saveBans();

        await sendModLog(
          interaction.guild,
          new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Unban`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
              `${CUSTOM_EMOJI.arrow13} **Target ID:** \`${userId}\``
            )
            .setTimestamp()
        );
         
        return interaction.reply(`🔓 User ${userId} has been unbanned.`);
      } catch {
        return interaction.reply({ content: "❌ Failed to unban user. Make sure the ID is valid.", ephemeral: true });
      }
    }

    /* --- WARNLIST --- */
    if (commandName === "warnlist") {
      if (!canWarn(member)) return noPerm();

      const target = interaction.options.getUser("user");
      const warns = warnings[target.id] || [];

      if (warns.length === 0) {
        return interaction.reply(`✅ ${target.tag} has no warnings.`);
      }

      const list = warns
        .map((w, i) => {
          const date = new Date(w.date).toLocaleDateString();
          return `**${i + 1}.** ${w.reason}\n📅 ${date}`;
        })
        .join("\n\n");

      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("⚠️ Warning History")
        .setDescription(`👤 ${target.tag}\n\n${list}`)
        .setFooter({ text: `Total: ${warns.length}` })
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- WARN --- */
    if (commandName === "warn") {
      if (!canWarn(member)) return noPerm();

      const target = interaction.options.getUser("user");
      const reason = interaction.options.getString("reason") || "No reason provided";
      const targetMember = await interaction.guild.members.fetch(target.id).catch(() => null);

      if (targetMember && !canActOnTarget(member, targetMember)) {
        return interaction.reply({ content: "❌ You cannot warn someone of equal or higher staff rank.", ephemeral: true });
      }

      if (!warnings[target.id]) warnings[target.id] = [];

      warnings[target.id].push({
        reason,
        date: Date.now()
      });

      saveWarnings();
       
      await sendModLog(
        interaction.guild,
        new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Warn`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
            `${CUSTOM_EMOJI.arrow13} **Target:** ${target} (\`${target.id}\`)\n` +
            `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
          )
          .setTimestamp()
      );
       
      return interaction.reply(
        `⚠️ ${target.tag} warned.\nReason: ${reason}`
      );
    }

    /* --- REMOVEWARN --- */
    if (commandName === "removewarn") {
      if (!canWarn(member)) return noPerm();

      const target = interaction.options.getUser("user");
      const num = interaction.options.getInteger("number");
      const warns = warnings[target.id] || [];

      if (num < 1 || num > warns.length) {
        return interaction.reply({ content: "❌ Invalid warning number.", ephemeral: true });
      }

      warns.splice(num - 1, 1);
      warnings[target.id] = warns;
      saveWarnings();

      return interaction.reply(
        `✅ Removed warning #${num} from ${target.tag}`
      );
    }

    /* --- CLEARWARN --- */
    if (commandName === "clearwarn") {
      if (!canWarn(member)) return noPerm();

      const target = interaction.options.getUser("user");
      warnings[target.id] = [];
      saveWarnings();

      return interaction.reply(
        `✅ Cleared all warnings for ${target.tag}`
      );
    }

    /* --- MUTEHISTORY --- */
    if (commandName === "mutehistory") {
      if (!canMute(member)) return noPerm();

      const target = interaction.options.getUser("user");
      const data = mutes[target.id];

      if (!data || !data.history.length) {
        return interaction.reply(`✅ ${target.tag} has no mute history.`);
      }

      const text = data.history
        .map((m, i) => {
          const date = new Date(m.date).toLocaleDateString();
          return `**${i + 1}. ${m.action}**\n👮 ${m.moderator}\n📌 ${m.reason || "N/A"}\n📅 ${date}`;
        })
        .join("\n\n");

      const embed = new EmbedBuilder()
        .setColor(0xFEE75C)
        .setTitle("🔇 Mute History")
        .setDescription(`👤 ${target.tag}\n\n${text}`)
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- MUTE --- */
    if (commandName === "mute") {
      if (!canMute(member)) return noPerm();

      const targetUser = interaction.options.getUser("user");
      const reason = interaction.options.getString("reason") || "No reason provided";
      const targetMember = await interaction.guild.members.fetch(targetUser.id).catch(() => null);

      if (!targetMember) return interaction.reply({ content: "❌ Target member not found.", ephemeral: true });

      if (!canActOnTarget(member, targetMember)) {
        return interaction.reply({ content: "❌ You cannot mute someone of equal or higher staff rank.", ephemeral: true });
      }

      await targetMember.timeout(28 * 24 * 60 * 60 * 1000, reason).catch(() => null);

      if (!mutes[targetUser.id]) {
        mutes[targetUser.id] = { history: [] };
      }

      mutes[targetUser.id].history.push({
        action: "Mute",
        moderator: interaction.user.tag,
        reason,
        date: Date.now()
      });

      saveMutes();
       
      await sendModLog(
        interaction.guild,
        new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Mute`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
            `${CUSTOM_EMOJI.arrow13} **Target:** ${targetUser} (\`${targetUser.id}\`)\n` +
            `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
          )
          .setTimestamp()
      );
       
      return interaction.reply(
        `🔇 ${targetUser.tag} has been muted.\nReason: ${reason}`
      );
    }

    /* --- UNMUTE --- */
    if (commandName === "unmute") {
      if (!canMute(member)) return noPerm();

      const targetUser = interaction.options.getUser("user");
      const targetMember = await interaction.guild.members.fetch(targetUser.id).catch(() => null);

      if (!targetMember) return interaction.reply({ content: "❌ Target member not found.", ephemeral: true });

      await targetMember.timeout(null).catch(() => null);

      if (!mutes[targetUser.id]) {
        mutes[targetUser.id] = { history: [] };
      }

      mutes[targetUser.id].history.push({
        action: "Unmute",
        moderator: interaction.user.tag,
        date: Date.now()
      });

      saveMutes();
       
      await sendModLog(
        interaction.guild,
        new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.chatModeration} Moderation Log — Unmute`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} **Moderator:** ${interaction.user}\n` +
            `${CUSTOM_EMOJI.arrow13} **Target:** ${targetUser} (\`${targetUser.id}\`)`
          )
          .setTimestamp()
      );
       
      return interaction.reply(`🔊 ${targetUser.tag} has been unmuted.`);
    }

    /* --- BANHISTORY --- */
    if (commandName === "banhistory") {
      if (!canBan(member)) return noPerm();

      const target = interaction.options.getUser("user");
      const data = bans[target.id];

      if (!data || !data.history.length) {
        return interaction.reply(`✅ ${target.tag} has no ban history.`);
      }

      const text = data.history
        .map((b, i) => {
          const date = new Date(b.date).toLocaleDateString();
          return `**${i + 1}. ${b.action}**\n👮 ${b.moderator}\n📌 ${b.reason || "N/A"}\n⏳ ${b.duration || "N/A"}\n📅 ${date}`;
        })
        .join("\n\n");

      const embed = new EmbedBuilder()
        .setColor(0xED4245)
        .setTitle("⚖️ Ban History")
        .setDescription(`👤 ${target.tag}\n\n${text}`)
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

   /* --- HELP MENU COMMAND --- */
    if (commandName === "help") {
      const activePrefix = typeof getSelectedServerPrefix === "function"
        ? getSelectedServerPrefix(interaction.guildId)
        : (getGuildConfig(interaction.guildId)?.prefix || "In");

      const HELP_CATEGORIES = {
        info: {
          title: `${CUSTOM_EMOJI.announcement} General & Info`,
          desc:
            `${CUSTOM_EMOJI.arrow13} **Commands:** \`/rules\`, \`/tac\`, \`/help\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Tickets:** \`/panel\`, \`/elevate\`, ticket claim lock & HTML transcripts`
        },
        setup: {
          title: `${CUSTOM_EMOJI.settings} Server Setup & Protection`,
          desc:
            `${CUSTOM_EMOJI.arrow13} **Prefix:** \`/prefix select\` (Current: \`${activePrefix}\`)\n` +
            `${CUSTOM_EMOJI.arrow13} **Modules & Security:** \`/module\`, \`/setpin\`, \`/unlock\`, \`/lock\`, \`/staff\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Channels & Triggers:** \`/setchannel\`, \`/setmessage\`, \`/badword\`, \`/autoresponder\`, \`/autoreactor\``
        },
        stats: {
          title: `${CUSTOM_EMOJI.rank} Stats, Messages & Invites`,
          desc:
            `${CUSTOM_EMOJI.arrow13} **Activity:** \`/level\`, \`/leaderboard\`, \`/messages\`, \`/afk\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Invites:** \`/invite\`, \`/invitedashboard\``
        },
        games: {
          title: `${CUSTOM_EMOJI.game} Dino Economy, Battles & Games`,
          desc:
            `${CUSTOM_EMOJI.arrow13} **Dinos & Auction:** \`${activePrefix} hunt\`, \`${activePrefix} zoo\`, \`${activePrefix} team\`, \`${activePrefix} open\`, \`${activePrefix} equip\`, \`${activePrefix} daily\`, \`${activePrefix} quest\`, \`${activePrefix} auction\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Games:** \`${activePrefix} battle\`, \`${activePrefix} coinflip\`, \`${activePrefix} spin\`, \`${activePrefix} mines\`, \`${activePrefix} rps\`, \`${activePrefix} chess\`, \`${activePrefix} uno\`, \`${activePrefix} typingrace\`, \`/tictactoe\`, \`/wordle\`, \`/guess\`, \`/snake\``
        },
        mod: {
          title: `${CUSTOM_EMOJI.chatModeration} Moderation & Utilities`,
          desc:
            `${CUSTOM_EMOJI.arrow13} **Punishments:** \`/warn\`, \`/warnlist\`, \`/removewarn\`, \`/clearwarn\`, \`/mute\`, \`/unmute\`, \`/mutehistory\`, \`/ban\`, \`/unban\`, \`/banhistory\`\n` +
            `${CUSTOM_EMOJI.arrow13} **Cleanup & Events:** \`/purge\`, \`/dlt msg\`, \`/gstart\`, \`/greroll\`, \`/leveladd\``
        }
      };

      const overviewEmbed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.cyanAnim} Hello, I'm ${interaction.client.user.username}`)
        .setThumbnail(THUMBNAIL)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **Prefix for this server:** \`${activePrefix}\`\n` +
          `${CUSTOM_EMOJI.arrow13} **Set prefix with:** \`/prefix select\`\n` +
          `${CUSTOM_EMOJI.arrow13} **Manage modules with:** \`/module\`\n\n` +
          `${CUSTOM_EMOJI.announcement} ${CUSTOM_EMOJI.arrow13} **General & Info** (\`/rules\`, \`/tac\`, \`/help\`)\n` +
          `${CUSTOM_EMOJI.chatModeration} ${CUSTOM_EMOJI.arrow13} **Moderation & AutoMod** (\`/badword\`, \`/warn\`, \`/mute\`, \`/ban\`)\n` +
          `${CUSTOM_EMOJI.settings} ${CUSTOM_EMOJI.arrow13} **Setup & Security** (\`/module\`, \`/setpin\`, \`/staff\`, \`/setchannel\`)\n` +
          `${CUSTOM_EMOJI.option} ${CUSTOM_EMOJI.arrow13} **Tickets & Escalation** (\`/panel\`, \`/elevate\`, transcripts)\n` +
          `${CUSTOM_EMOJI.notification} ${CUSTOM_EMOJI.arrow13} **Triggers & Messages** (\`/autoresponder\`, \`/autoreactor\`, \`/setmessage\`)\n` +
          `${CUSTOM_EMOJI.game} ${CUSTOM_EMOJI.arrow13} **Games & Gambling** (\`battle\`, \`coinflip\`, \`spin\`, \`mines\`, \`rps\`, \`chess\`, \`uno\`, \`typingrace\`)\n` +
          `${CUSTOM_EMOJI.moneyAnim} ${CUSTOM_EMOJI.arrow13} **Dino Economy & Auction** (\`hunt\`, \`zoo\`, \`team\`, \`open\`, \`equip\`, \`daily\`, \`quest\`, \`auction\`)\n` +
          `${CUSTOM_EMOJI.rank} ${CUSTOM_EMOJI.arrow13} **Stats & Leaderboards** (\`/level\`, \`/leaderboard\`, \`/messages\`, \`/afk\`, \`/invite\`)\n` +
          `${CUSTOM_EMOJI.giveaway} ${CUSTOM_EMOJI.arrow13} **Giveaways & Purge** (\`/gstart\`, \`/greroll\`, \`/purge\`, \`/dlt msg\`)`
        )
        .setFooter({ text: "Powered by Innovexa Studio" })
        .setTimestamp();

      const categoryMenu = new StringSelectMenuBuilder()
        .setCustomId("help_category_select")
        .setPlaceholder("↳ Select a category to see")
        .addOptions([
          { label: "Overview", value: "overview", description: "Main command overview" },
          { label: "General & Info", value: "info", description: "Rules, T&C, help & tickets" },
          { label: "Setup & Security", value: "setup", description: "/module, /prefix, /setpin, /staff & triggers" },
          { label: "Stats & Invites", value: "stats", description: "Levels, leaderboards, messages & invites" },
          { label: "Dino Economy & Games", value: "games", description: "Dinos, auctions, battles & mini-games" },
          { label: "Moderation & Purge", value: "mod", description: "Warns, mutes, bans, purge & giveaways" }
        ]);

      const categoryRow = new ActionRowBuilder().addComponents(categoryMenu);

      const helpMsg = await interaction.reply({
        embeds: [overviewEmbed],
        components: [categoryRow],
        withResponse: true
      }).then(r => r.resource?.message || interaction.fetchReply());

      const collector = helpMsg.createMessageComponentCollector({
        filter: i => i.user.id === interaction.user.id,
        time: 5 * 60 * 1000
      });

      collector.on("collect", async i => {
        if (i.customId === "help_category_select") {
          const val = i.values[0];
          if (val === "overview") {
            await i.update({ embeds: [overviewEmbed], components: [categoryRow] }).catch(() => {});
          } else {
            const picked = HELP_CATEGORIES[val];
            if (!picked) return;
            const catEmbed = new EmbedBuilder()
              .setColor(0x00A8FC)
              .setTitle(picked.title)
              .setDescription(picked.desc)
              .setFooter({ text: `Prefix: "${activePrefix}" • Powered by Innovexa Studio` })
              .setTimestamp();
            await i.update({ embeds: [catEmbed], components: [categoryRow] }).catch(() => {});
          }
        }
      });

      collector.on("end", async () => {
        await helpMsg.edit({
          components: [new ActionRowBuilder().addComponents(categoryMenu.setDisabled(true))]
        }).catch(() => {});
      });
      return;
    }

   /* --- LEVEL (BOTH PER-SERVER & GLOBAL) --- */
    if (commandName === "level") {
      const targetUser = interaction.options.getUser("user") || interaction.user;
      const serverLvl = getGuildUserLevel(interaction.guildId, targetUser.id);
      const globalLvl = getGlobalUserLevel(targetUser.id);

      const neededServerXP = serverLvl.level * 100;
      const neededGlobalXP = globalLvl.level * 100;

      const sPct = Math.min(10, Math.max(0, Math.floor((serverLvl.xp / neededServerXP) * 10)));
      const gPct = Math.min(10, Math.max(0, Math.floor((globalLvl.xp / neededGlobalXP) * 10)));

      const serverBar = `${"█".repeat(sPct)}${"░".repeat(10 - sPct)}`;
      const globalBar = `${"█".repeat(gPct)}${"░".repeat(10 - gPct)}`;

      const embed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.rank} ${targetUser.username} • Server & Global Level`)
        .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **Server (${interaction.guild.name}):** Level **${serverLvl.level}** • \`${serverLvl.xp}/${neededServerXP} XP\`\n` +
          `${serverBar}\n\n` +
          `${CUSTOM_EMOJI.arrow13} **Global (All Servers):** Level **${globalLvl.level}** • \`${globalLvl.xp}/${neededGlobalXP} XP\`\n` +
          `${globalBar}`
        )
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- INVITE DASHBOARD --- */
    if (commandName === "invitedashboard") {
      const targetUser = interaction.options.getUser("user") || interaction.user;
      const data = getInvite(targetUser.id);
      const totalHistory = data.history.length;

      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("📊 Invite Dashboard")
        .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
        .setDescription(
          `👤 **User:** ${targetUser.tag}\n\n` +
          `✅ **Total Invites:** ${data.total}\n` +
          `✨ **Current Invites:** ${data.current}\n` +
          `⚠️ **Left Invites:** ${data.left}\n` +
          `❌ **Fake Invites:** ${data.fake}\n\n` +
          `📜 **Total Joins Tracked:** ${totalHistory}`
        )
        .addFields(
          {
            name: "📘 Breakdown",
            value:
              `✨ Real Invites: ${data.current}\n` +
              `⚠️ Fake Invites: ${data.fake}\n` +
              `❌ Left Users: ${data.left}`
          },
          {
            name: "📈 Efficiency",
            value:
              data.total > 0
                ? `${Math.floor((data.current / data.total) * 100)}% Real Invites`
                : "0% Real Invites"
          }
        )
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- INVITE CHECK --- */
    if (commandName === "invite") {
      const targetUser = interaction.options.getUser("user") || interaction.user;
      const data = getInvite(targetUser.id);

      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("📨 Invite Overview")
        .setThumbnail(targetUser.displayAvatarURL({ dynamic: true }))
        .setDescription(
          `👤 **User:** ${targetUser.tag}\n\n` +
          `✅ **Total Invites:** ${data.total}\n` +
          `✨ **Current Invites:** ${data.current}\n` +
          `❌ **Left Invites:** ${data.left}\n` +
          `⚠️ **Fake Invites:** ${data.fake}`
        )
        .setFooter({ text: "Use /invitedashboard for full stats view" })
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- PERSISTENT GIVEAWAY START --- */
    if (commandName === "gstart") {
      if (!isStaff(member)) return noPerm();

      const timeInput = interaction.options.getString("duration");
      const winnerCount = interaction.options.getInteger("winners");
      const prize = interaction.options.getString("prize");

      const durationMs = ms(timeInput);
      if (!durationMs || durationMs < 5000) {
        return interaction.reply({
          content: "<a:ewno:1578810847109718206> Invalid duration! Use formats like `1m`, `30m`, `2h`, `1d`.",
          flags: MessageFlags.Ephemeral
        });
      }

      const endsAt = Date.now() + durationMs;
      const gwRecord = {
        messageId: null,
        channelId: interaction.channelId,
        guildId: interaction.guildId,
        hostId: interaction.user.id,
        prize,
        winnerCount,
        endsAt,
        ended: false,
        entries: [],
        winners: []
      };

      const giveawayMsg = await interaction.reply({
        embeds: [buildGiveawayEmbed(gwRecord, false)],
        withResponse: true
      }).catch(() => null);

      const sentMsg = giveawayMsg?.resource?.message || await interaction.fetchReply().catch(() => null);
      if (sentMsg) {
        gwRecord.messageId = sentMsg.id;
        await sentMsg.react(GW_REACT_ID).catch(() => {});
      }

      activeGiveaways.push(gwRecord);
      saveGiveaways();
      return;
    }

    /* --- PERSISTENT GIVEAWAY REROLL --- */
    if (commandName === "greroll") {
      if (!isStaff(member)) return noPerm();

      const targetId = interaction.options.getString("message_id");
      const gw = activeGiveaways.find((g) => g.messageId === targetId);

      if (!gw) {
        return interaction.reply({ content: "❌ Could not find an active or saved giveaway with that message ID!", ephemeral: true });
      }

      if (!gw.ended) {
        return interaction.reply({ content: "❌ That giveaway is still active and hasn't ended yet!", ephemeral: true });
      }

      if (!gw.entries || gw.entries.length === 0) {
        return interaction.reply({ content: "❌ Cannot reroll: There were no valid entries in that giveaway.", ephemeral: true });
      }

      const newWinner = gw.entries[Math.floor(Math.random() * gw.entries.length)];

      return interaction.reply({
        content: `🎉 **New Winner Rerolled!** Congratulations <@${newWinner}>! You won **${gw.prize}**!`
      });
    }

    /* --- BOT RULES (ALL SERVERS) --- */
    if (commandName === "rules") {
      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("📘 Innovexa Studio Bot — Official Bot Rules")
        .setDescription(
          "Please follow these rules whenever using this bot in any server:\n\n" +
          "## 1. Fair Play & No Exploits\n" +
          "➤ Do not exploit bugs, glitches, auction loopholes, battle/gamble mechanics, or command cooldowns.\n\n" +
          "## 2. No Automation, Macros, or Spam\n" +
          "➤ Self-bots, spam scripts, auto-typers/macros in `typingrace`, or flooding commands across channels is prohibited.\n\n" +
          "## 3. Respectful & Safe Usage\n" +
          "➤ Do not use bot commands, tickets, or custom messages to harass others, evade bans, or violate Discord Terms of Service.\n\n" +
          "## 4. Security & Account Responsibility\n" +
          "➤ Keep your security PINs and server configurations private. **Innovexa Studio** is not responsible for actions taken by compromised accounts.\n\n" +
          "## 5. Enforcement\n" +
          "➤ Rule violations or abuse may result in warnings, feature restrictions, or a global bot blacklist."
        )
        .setThumbnail(interaction.client.user.displayAvatarURL({ dynamic: true }) || THUMBNAIL)
        .setImage(BANNER)
        .setFooter({ text: "Innovexa Studio • Bot Rules" })
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- TAC --- */
   if (commandName === "tac") {
      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("📋 Innovexa Studio Bot — Terms & Conditions")
        .setDescription(
          "By adding or using this bot in your server, you agree to the following Terms & Conditions:\n\n" +
          "## 1. Service Availability\n" +
          "➤ This bot is provided on an \"as-is\" and \"as-available\" basis by **Innovexa Studio**. Features, economy balances, and uptime may change or experience maintenance without prior notice.\n\n" +
          "## 2. Virtual Economy & Items\n" +
          "➤ Currency, gems, lootboxes, weapon crates, weapons, dinosaurs, and global auctions are virtual game items with no real-world monetary value unless explicitly stated otherwise.\n\n" +
          "## 3. Data & Server Configuration\n" +
          "➤ The bot stores server settings (`server_configs.json`), moderation/stat logs, economy data (`economy.json`), and auction listings (`auctions.json`) to provide its features.\n\n" +
          "## 4. Server Owner Responsibility\n" +
          "➤ Server owners are responsible for bot permissions, role hierarchy, staff assignments, and setting a strong owner PIN (`/setpin`)."
        )
        .setThumbnail(interaction.client.user.displayAvatarURL({ dynamic: true }) || THUMBNAIL)
        .setImage(BANNER)
        .setFooter({ text: "Innovexa Studio • Terms & Conditions" })
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- HOWGAY --- */
    if (commandName === "howgay") {
      const user = interaction.options.getUser("user") || interaction.user;
      const gayPercent = Math.floor(Math.random() * 101);

      const filled = "▰".repeat(Math.floor(gayPercent / 10));
      const empty = "▱".repeat(10 - Math.floor(gayPercent / 10));

      const embed = new EmbedBuilder()
        .setColor(0xFF69B4)
        .setTitle("🏳️‍🌈 Gay-O-Meter")
        .setDescription(
          `**Target:** ${user}\n\n` +
          `**Gay Level:** ${gayPercent}%\n` +
          `${filled}${empty}\n\n` +
          `*This is just for fun! Results are completely random.*`
        )
        .setThumbnail(user.displayAvatarURL({ dynamic: true }))
        .setFooter({ text: `Requested by ${interaction.user.username}` })
        .setTimestamp();

      return interaction.reply({ embeds: [embed] });
    }

    /* --- TICKET PANEL --- */
    if (commandName === "panel") {
      if (!isGuildAdmin(member)) return noPerm();

      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle(`🎟️ ${interaction.guild.name} Ticket System`)
        .setDescription(
          "Select a ticket type from the dropdown menu below.\n\n" +
          `${CUSTOM_EMOJI.arrow13} ❓ **General Support**\n` +
          `${CUSTOM_EMOJI.arrow13} ⚠️ **Member Reports**\n` +
          `${CUSTOM_EMOJI.arrow13} ⚖️ **Punishment Appeals**`
        )
        .setImage(BANNER)
        .setThumbnail(interaction.guild.iconURL() || THUMBNAIL)
        .setFooter({ text: `${interaction.guild.name} Support Center` });

      const menu = new StringSelectMenuBuilder()
        .setCustomId("ticket_menu")
        .setPlaceholder("Select a ticket type")
        .addOptions([
          {
            label: "General Support",
            description: "Need help from staff",
            emoji: "❓",
            value: "support"
          },
          {
            label: "Member Report",
            description: "Report a rule violator",
            emoji: "⚠️",
            value: "report"
          },
          {
            label: "Punishment Appeal",
            description: "Appeal your punishment",
            emoji: "⚖️",
            value: "appeal"
          }
        ]);

      const row = new ActionRowBuilder().addComponents(menu);
      return interaction.reply({ embeds: [embed], components: [row] });
    }

    /* --- ELEVATE TICKET TO OWNER OR CEO (PRIVATE) --- */
    if (commandName === "elevate") {
      if (!isTicketChannel(interaction.channel)) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.crossAnim} This command can only be used inside a ticket channel.`,
          flags: MessageFlags.Ephemeral
        });
      }

      const info = parseTicketTopic(interaction.channel.topic);
      const ownerCheck = isServerOwner(interaction.user, interaction.guild);
      const isClaimer = info.claimedById === interaction.user.id;

      if (!ownerCheck && !isClaimer) {
        return interaction.reply({
          content: info.claimedById
            ? `${CUSTOM_EMOJI.pinLock} Only the staff member who claimed this ticket (<@${info.claimedById}>) or the **Server Owner** can elevate it.`
            : `${CUSTOM_EMOJI.warningAnim} Claim this ticket first before elevating it.`,
          flags: MessageFlags.Ephemeral
        });
      }

      const target = interaction.options.getString("target");
      const reason = interaction.options.getString("reason") || "Payment / cash matter or further assistance required";
      const targetLabel = target === "owner" ? "Server Owner" : "CEO / Chief";
      const newStatus = target === "owner" ? "Escalated to Owner" : "Escalated to CEO";

      await interaction.channel.setTopic(
        buildTicketTopic({
          openerId: info.openerId,
          claimedById: info.claimedById,
          status: newStatus
        })
      ).catch(() => {});

      const privateEmbed = new EmbedBuilder()
        .setColor(0xF59E0B)
        .setTitle(`${CUSTOM_EMOJI.pinLock} Private Ticket Escalation — ${targetLabel}`)
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **Ticket:** ${interaction.channel} (\`${interaction.channel.name}\`)\n` +
          `${CUSTOM_EMOJI.arrow13} **Escalated By:** ${interaction.user}\n` +
          `${CUSTOM_EMOJI.arrow13} **Target Tier:** **${targetLabel}**\n` +
          `${CUSTOM_EMOJI.arrow13} **Reason:** ${reason}`
        )
        .setTimestamp();

      await interaction.user.send({ embeds: [privateEmbed] }).catch(() => {});

      return interaction.reply({
        content: `${CUSTOM_EMOJI.checkAnim} Ticket escalated privately to **${targetLabel}** (sent to your DMs).`,
        flags: MessageFlags.Ephemeral
      });
    }
     
    /* --- TIC TAC TOE --- */
    if (commandName === "tictactoe") {
      const type = interaction.options.getString("mode");
      let player1 = interaction.user;
      let player2 = null;
      let isBotGame = type === "s";

      if (isBotGame) {
        player2 = { id: "bot", username: `${client.user.username}`, tag: `${client.user.username}` };
      } else {
        player2 = interaction.options.getUser("opponent");
        if (!player2 || player2.bot || player2.id === player1.id) {
          return interaction.reply({ content: "❌ Please mention a valid player to challenge!", ephemeral: true });
        }
      }

      let board = Array(9).fill(null);
      let turn = player1.id;

      function makeRows() {
        const rows = [];
        for (let i = 0; i < 3; i++) {
          const row = new ActionRowBuilder();
          for (let j = 0; j < 3; j++) {
            const index = i * 3 + j;
            const style = board[index] === "❌" ? ButtonStyle.Danger : board[index] === "⭕" ? ButtonStyle.Success : ButtonStyle.Secondary;
            row.addComponents(
              new ButtonBuilder()
                .setCustomId(`ttt_${index}`)
                .setLabel(board[index] || "➖")
                .setStyle(style)
                .setDisabled(board[index] !== null)
            );
          }
          rows.push(row);
        }
        return rows;
      }

      function checkWin() {
        const lines = [
          [0, 1, 2], [3, 4, 5], [6, 7, 8],
          [0, 3, 6], [1, 4, 7], [2, 5, 8],
          [0, 4, 8], [2, 4, 6]
        ];
        for (const line of lines) {
          if (board[line[0]] && board[line[0]] === board[line[1]] && board[line[0]] === board[line[2]]) {
            return board[line[0]];
          }
        }
        return board.includes(null) ? null : "tie";
      }

      function evaluateBoard(b) {
        const lines = [
          [0, 1, 2], [3, 4, 5], [6, 7, 8],
          [0, 3, 6], [1, 4, 7], [2, 5, 8],
          [0, 4, 8], [2, 4, 6]
        ];
        for (const line of lines) {
          if (b[line[0]] && b[line[0]] === b[line[1]] && b[line[0]] === b[line[2]]) {
            return b[line[0]] === "⭕" ? 10 : -10;
          }
        }
        return 0;
      }

      function minimax(tempBoard, depth, isMax) {
        let score = evaluateBoard(tempBoard);
        if (score === 10) return score - depth;
        if (score === -10) return score + depth;
        if (!tempBoard.includes(null)) return 0;

        if (isMax) {
          let best = -1000;
          for (let i = 0; i < 9; i++) {
            if (tempBoard[i] === null) {
              tempBoard[i] = "⭕";
              best = Math.max(best, minimax(tempBoard, depth + 1, false));
              tempBoard[i] = null;
            }
          }
          return best;
        } else {
          let best = 1000;
          for (let i = 0; i < 9; i++) {
            if (tempBoard[i] === null) {
              tempBoard[i] = "❌";
              best = Math.min(best, minimax(tempBoard, depth + 1, true));
              tempBoard[i] = null;
            }
          }
          return best;
        }
      }

      function findBestMove() {
        let bestVal = -1000;
        let bestMove = -1;
        for (let i = 0; i < 9; i++) {
          if (board[i] === null) {
            board[i] = "⭕";
            let moveVal = minimax(board, 0, false);
            board[i] = null;
            if (moveVal > bestVal) {
              bestMove = i;
              bestVal = moveVal;
            }
          }
        }
        return bestMove;
      }

      const gameMessage = await interaction.reply({
        content: `❌ **${player1} (X)** vs ⭕ **${isBotGame ? player2.username : player2} (O)**\n\n🎯 Current Turn: <@${turn}>\n⏳ *You have 15 minutes to make a move!*`,
        components: makeRows(),
        fetchReply: true
      });

      const collector = gameMessage.createMessageComponentCollector({
        filter: (i) => i.user.id === player1.id || i.user.id === (isBotGame ? "" : player2.id),
        time: 15 * 60 * 1000
      });

      collector.on("collect", async (i) => {
        if (i.user.id !== turn) {
          return i.reply({ content: "❌ It is not your turn!", ephemeral: true });
        }

        const index = parseInt(i.customId.split("_")[1]);
        board[index] = turn === player1.id ? "❌" : "⭕";

        let status = checkWin();

        if (status) {
          collector.stop(status);
          await i.deferUpdate().catch(() => {});
          return;
        }

        turn = turn === player1.id ? player2.id : player1.id;

        if (isBotGame && turn === "bot") {
          const botMove = findBestMove();
          if (botMove !== -1) {
            board[botMove] = "⭕";
            status = checkWin();
            if (status) {
              collector.stop(status);
              await i.deferUpdate().catch(() => {});
              return;
            }
            turn = player1.id;
          }
        }

        collector.resetTimer({ time: 15 * 60 * 1000 });

        await i.update({
          content: `❌ **${player1.username}** vs ⭕ **${isBotGame ? player2.username : player2.username}**\n\n🎯 Current Turn: <@${turn}>\n⏳ *15 minutes remaining for this turn!*`,
          components: makeRows()
        }).catch(() => {});
      });

      collector.on("end", async (collected, reason) => {
        const disabledRows = makeRows().map(row => {
          row.components.forEach(btn => btn.setDisabled(true));
          return row;
        });

        if (reason === "❌") {
          await gameMessage.edit({ content: `🎉 **Game Over!** ${player1} (X) won the match!`, components: disabledRows }).catch(() => {});
        } else if (reason === "⭕") {
          await gameMessage.edit({ content: `🎉 **Game Over!** ${isBotGame ? player2.username : player2} (O) won the match!`, components: disabledRows }).catch(() => {});
        } else if (reason === "tie") {
          await gameMessage.edit({ content: `🤝 **Game Over!** It's a tie match!`, components: disabledRows }).catch(() => {});
        } else {
          await gameMessage.edit({ content: `⚠️ **Game Over!** Game timed out because a player took longer than 15 minutes to move.`, components: disabledRows }).catch(() => {});
        }
      });
      return;
    }

    /* --- WORDLE --- */
    if (commandName === "wordle") {
      const words = ["apple", "beach", "craft", "drive", "elder", "flame", "grape", "house", "image", "juice", "knife", "lemon", "melon", "night", "ocean", "paper", "queen", "river", "stone", "tiger", "unity", "vocal", "whale", "youth", "zebra"];
      const targetWord = words[Math.floor(Math.random() * words.length)];
      let attempts = 0;
      let maxAttempts = 6;
      let gameBoard = [];

      const startEmbed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("📝 Wordle Game Initialized!")
        .setDescription(`I've picked a secret **5-letter word**. You have **6 tries** to guess it right!\n\n⏳ You have **15 minutes** to submit each guess. Type your 5-letter words below!`)
        .setFooter({ text: `Requested by ${interaction.user.username}` })
        .setTimestamp();

      await interaction.reply({ embeds: [startEmbed] });

      const collector = interaction.channel.createMessageCollector({
        filter: (m) => m.author.id === interaction.user.id,
        time: 15 * 60 * 1000
      });

      collector.on("collect", async (m) => {
        const guess = m.content.toLowerCase().trim();

        if (guess.length !== 5) {
          return m.reply("⚠️ Your guess must be exactly **5 letters** long!").then(msg => setTimeout(() => msg.delete().catch(() => {}), 3000));
        }

        attempts++;
        let remainingLetters = targetWord;

        let trackingMatches = Array(5).fill("⬛");
        for (let i = 0; i < 5; i++) {
          if (guess[i] === targetWord[i]) {
            trackingMatches[i] = "🟩";
            remainingLetters = remainingLetters.replace(guess[i], "");
          }
        }

        for (let i = 0; i < 5; i++) {
          if (trackingMatches[i] !== "🟩" && remainingLetters.includes(guess[i])) {
            trackingMatches[i] = "🟨";
            remainingLetters = remainingLetters.replace(guess[i], "");
          }
        }

        gameBoard.push(trackingMatches.join("") + `  |  **${guess.toUpperCase()}**`);
        collector.resetTimer({ time: 15 * 60 * 1000 });

        const statusEmbed = new EmbedBuilder()
          .setColor(0x8600FF)
          .setTitle("📝 Wordle Tracker")
          .setDescription(gameBoard.join("\n") + "\n\n⏳ *Timer reset! 15 minutes left for your next guess.*")
          .setFooter({ text: `Attempt ${attempts}/${maxAttempts}` })
          .setTimestamp();

        await m.reply({ embeds: [statusEmbed] }).catch(() => {});

        if (guess === targetWord) {
          collector.stop("win");
        } else if (attempts >= maxAttempts) {
          collector.stop("lose");
        }
      });

      collector.on("end", async (collected, reason) => {
        if (reason === "win") {
          interaction.channel.send(`🎉 Congratulations ${interaction.user}! You guessed the correct word **${targetWord.toUpperCase()}** in ${attempts} tries!`);
        } else if (reason === "lose") {
          interaction.channel.send(`❌ Game Over ${interaction.user}! You've run out of tries. The secret word was **${targetWord.toUpperCase()}**.`);
        } else {
          interaction.channel.send(`⚠️ ${interaction.user}, your Wordle session timed out because you took longer than 15 minutes to guess.`);
        }
      });
      return;
    }

    /* --- GUESS THE NUMBER --- */
    if (commandName === "guess") {
      const targetNumber = Math.floor(Math.random() * 10000) + 1;
      let attempts = 0;

      const startEmbed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("🔢 Guess the Number!")
        .setDescription("I have chosen a secret number between **1 and 10000**.\n\nType your guesses directly into this channel. You have **15 minutes** to submit each guess!")
        .setFooter({ text: `Player: ${interaction.user.username}` })
        .setTimestamp();

      await interaction.reply({ embeds: [startEmbed] });

      const collector = interaction.channel.createMessageCollector({
        filter: (m) => m.author.id === interaction.user.id,
        time: 15 * 60 * 1000
      });

      collector.on("collect", async (m) => {
        const guess = parseInt(m.content.trim());
        if (isNaN(guess)) return;

        attempts++;
        collector.resetTimer({ time: 15 * 60 * 1000 });

        if (guess === targetNumber) {
          collector.stop("win");
        } else if (guess > targetNumber) {
          await m.reply(`🔻 **${guess}** is **too high**! Try a lower number. *(Attempt: ${attempts})*`).catch(() => {});
        } else {
          await m.reply(`🔺 **${guess}** is **too low**! Try a higher number. *(Attempt: ${attempts})*`).catch(() => {});
        }
      });

      collector.on("end", async (collected, reason) => {
        if (reason === "win") {
          interaction.channel.send(`🎉 **Congratulations ${interaction.user}!** You guessed the correct number **${targetNumber}** in **${attempts}** attempts!`);
        } else {
          interaction.channel.send(`⚠️ ${interaction.user}, your Guess the Number session timed out because you took longer than 15 minutes. The secret number was **${targetNumber}**.`);
        }
      });
      return;
    }

    /* --- SNAKE --- */
    if (commandName === "snake") {
      const width = 5;
      const height = 5;
      let score = 0;

      let snake = [{ x: 2, y: 2 }];
      let apple = { x: 0, y: 0 };

      function generateApple() {
        while (true) {
          const randX = Math.floor(Math.random() * width);
          const randY = Math.floor(Math.random() * height);
          if (!snake.some(segment => segment.x === randX && segment.y === randY)) {
            apple = { x: randX, y: randY };
            break;
          }
        }
      }
      generateApple();

      function drawBoard() {
        let boardString = "";
        for (let y = 0; y < height; y++) {
          for (let x = 0; x < width; x++) {
            if (snake[0].x === x && snake[0].y === y) {
              boardString += "🟩";
            } else if (snake.some(segment => segment.x === x && segment.y === y)) {
              boardString += "🟢";
            } else if (apple.x === x && apple.y === y) {
              boardString += "🍎";
            } else {
              boardString += "⬛";
            }
          }
          boardString += "\n";
        }
        return boardString;
      }

      const gameEmbed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle("🐍 Retro Snake Game")
        .setDescription(drawBoard())
        .addFields({ name: "🏆 Score", value: `**${score}**`, inline: true })
        .setFooter({ text: "Click the buttons below to control your snake!" })
        .setTimestamp();

      const controlRow = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId("snake_up").setEmoji("⬆️").setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId("snake_down").setEmoji("⬇️").setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId("snake_left").setEmoji("⬅️").setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId("snake_right").setEmoji("➡️").setStyle(ButtonStyle.Primary),
        new ButtonBuilder().setCustomId("snake_stop").setEmoji("🛑").setStyle(ButtonStyle.Danger)
      );

      const gameMessage = await interaction.reply({
        embeds: [gameEmbed],
        components: [controlRow],
        fetchReply: true
      });

      const collector = gameMessage.createMessageComponentCollector({
        filter: (i) => i.user.id === interaction.user.id,
        time: 15 * 60 * 1000
      });

      collector.on("collect", async (i) => {
        let moveX = 0;
        let moveY = 0;

        if (i.customId === "snake_stop") {
          collector.stop("stopped");
          await i.deferUpdate().catch(() => {});
          return;
        }

        if (i.customId === "snake_up") moveY = -1;
        if (i.customId === "snake_down") moveY = 1;
        if (i.customId === "snake_left") moveX = -1;
        if (i.customId === "snake_right") moveX = 1;

        const newHead = { x: snake[0].x + moveX, y: snake[0].y + moveY };

        if (newHead.x < 0 || newHead.x >= width || newHead.y < 0 || newHead.y >= height) {
          collector.stop("dead");
          await i.deferUpdate().catch(() => {});
          return;
        }

        if (snake.some(segment => segment.x === newHead.x && segment.y === newHead.y)) {
          collector.stop("dead");
          await i.deferUpdate().catch(() => {});
          return;
        }

        snake.unshift(newHead);

        if (newHead.x === apple.x && newHead.y === apple.y) {
          score += 10;
          if (snake.length >= width * height) {
            collector.stop("win");
            await i.deferUpdate().catch(() => {});
            return;
          }
          generateApple();
        } else {
          snake.pop();
        }

        collector.resetTimer({ time: 15 * 60 * 1000 });

        const updatedEmbed = EmbedBuilder.from(gameEmbed)
          .setDescription(drawBoard())
          .setFields({ name: "🏆 Score", value: `**${score}**`, inline: true });

        await i.update({
          embeds: [updatedEmbed],
          components: [controlRow]
        }).catch(() => {});
      });

      collector.on("end", async (collected, reason) => {
        const disabledRow = new ActionRowBuilder().addComponents(
          controlRow.components.map(button => ButtonBuilder.from(button).setDisabled(true))
        );

        const finalEmbed = new EmbedBuilder()
          .setColor(reason === "win" ? 0x57F287 : 0xED4245)
          .setTitle(reason === "win" ? "👑 Flawless Victory!" : "💀 Game Over!")
          .addFields({ name: "📘 Final Score", value: `**${score}** points`, inline: true })
          .setTimestamp();

        if (reason === "dead") {
          finalEmbed.setDescription(`You crashed into a wall or bit your own tail!\n\n**Final Grid:**\n${drawBoard()}`);
        } else if (reason === "stopped") {
          finalEmbed.setDescription(`The game was manually ended by the user.\n\n**Final Grid:**\n${drawBoard()}`);
        } else if (reason === "win") {
          finalEmbed.setDescription("Incredible! You have completely filled up the snake arena grid!");
        } else {
          finalEmbed.setDescription("The match timed out due to 15 minutes of inactivity.");
        }

        await gameMessage.edit({
          embeds: [finalEmbed],
          components: [disabledRow]
        }).catch(() => {});
      });
      return;
    }

    /* --- MESSAGES STATS --- */
    /* --- MESSAGES STATS --- */
    if (commandName === "messages") {
      const targetUser = interaction.options.getUser("user") || interaction.user;
      const targetMember = await interaction.guild.members.fetch(targetUser.id).catch(() => null);
      const stats = messageStats[targetUser.id] || { allTime: 0, monthly: 0, weekly: 0, today: 0 };
      const resets = getResetTimers();

      const embed = new EmbedBuilder()
        .setColor(0x00A8FC)
        .setTitle(`${CUSTOM_EMOJI.chat} ${targetMember?.displayName || targetUser.username}'s Messages`)
        .setThumbnail(targetUser.displayAvatarURL({ dynamic: true, size: 256 }))
        .setDescription(
          `${CUSTOM_EMOJI.arrow13} **Message Statistics**\n\n` +
          `${CUSTOM_EMOJI.chat} **All Time** • \`${(stats.allTime || 0).toLocaleString()}\` messages\n` +
          `${CUSTOM_EMOJI.rank} **This Month** • \`${(stats.monthly || 0).toLocaleString()}\` messages\n` +
          `${CUSTOM_EMOJI.notification} **This Week** • \`${(stats.weekly || 0).toLocaleString()}\` messages\n` +
          `${CUSTOM_EMOJI.twinkleAnim} **Today** • \`${(stats.today || 0).toLocaleString()}\` messages\n\n` +
          `${CUSTOM_EMOJI.settings} **Next Reset**\n` +
          `Daily: \`${resets.daily}\` • Weekly: \`${resets.weekly}\` • Monthly: \`${resets.monthly}\`\n\n` +
          `*Message statistics • <t:${Math.floor(Date.now() / 1000)}:R>*`
        );

      return interaction.reply({ embeds: [embed] });
    }

    /* --- AFK STATUS --- */
    if (commandName === "afk") {
      const reason = interaction.options.getString("reason") || "I am afk :)";

      afkData[interaction.user.id] = {
        isAfk: true,
        reason,
        since: Date.now(),
        mentions: []
      };
      saveAfkData();

      return interaction.reply({
        content: `You are now AFK for: **${reason}**`
      });
    }

   if (commandName === "leaderboard") {
      function generateLeaderboardEmbed(mode, scope) {
        const ranks = ["#1", "#2", "#3", "#4", "#5", "#6", "#7", "#8", "#9", "#10"];
        let listText = "";
        let userStandingText = "";

        if (mode === "daily") {
          const isGlobalMsg = scope === "global";
          const entries = Object.entries(messageStats)
            .filter(([, d]) => {
              if (!d || (d.today || 0) <= 0) return false;
              if (!isGlobalMsg && d.guildId && d.guildId !== interaction.guildId) return false;
              return true;
            })
            .sort(([, a], [, b]) => (b.today || 0) - (a.today || 0));

          const top10 = entries.slice(0, 10);
          listText = top10.length > 0
            ? top10.map(([id, d], i) => `${CUSTOM_EMOJI.chat} **${ranks[i]}** <@${id}> • **${(d.today || 0).toLocaleString()} Messages**`).join("\n\n")
            : `*No ${isGlobalMsg ? "global" : "server"} chat messages recorded today.*`;

          const rankIdx = entries.findIndex(([id]) => id === interaction.user.id);
          const userCount = messageStats[interaction.user.id]?.today || 0;
          const userRank = rankIdx !== -1 ? rankIdx + 1 : entries.length + 1;
          userStandingText = `${CUSTOM_EMOJI.rank} **Your ${isGlobalMsg ? "Global" : "Server"} Standing: #${userRank} of ${Math.max(entries.length, 1)}** ${interaction.user} • **${userCount.toLocaleString()} Messages**`;

          return new EmbedBuilder()
            .setColor(0x00A8FC)
            .setTitle(`${CUSTOM_EMOJI.chat} ${isGlobalMsg ? "Global" : interaction.guild.name} • Daily Chat Leaderboard`)
            .setDescription(
              `${CUSTOM_EMOJI.arrow13} *Scope: **${isGlobalMsg ? "Global" : "Per-Server"}** • Updates in real time.*\n\n` +
              listText + "\n\n" +
              userStandingText
            )
            .setFooter({ text: `Page 1/1 • ${isGlobalMsg ? "Global Messages" : "Per-Server Messages"}` })
            .setTimestamp();
        }

        const isGlobalLvl = scope === "global";
        const sourceObj = isGlobalLvl
          ? globalLevels
          : (levels[interaction.guildId] && typeof levels[interaction.guildId] === "object" ? levels[interaction.guildId] : {});

        const sorted = Object.entries(sourceObj)
          .sort(([, a], [, b]) => ((b.level || 1) - (a.level || 1)) || ((b.xp || 0) - (a.xp || 0)));

        const top10 = sorted.slice(0, 10);
        listText = top10.length > 0
          ? top10.map(([id, d], i) => `${CUSTOM_EMOJI.congratsAnim} **${ranks[i]}** <@${id}> • **Level ${d.level || 1}** • **${(d.xp || 0).toLocaleString()} XP**`).join("\n\n")
          : `*No ${isGlobalLvl ? "global" : "server"} leveling data registered yet.*`;

        const rankIdx = sorted.findIndex(([id]) => id === interaction.user.id);
        const curUserLvl = isGlobalLvl
          ? getGlobalUserLevel(interaction.user.id)
          : getGuildUserLevel(interaction.guildId, interaction.user.id);
        const userRank = rankIdx !== -1 ? rankIdx + 1 : sorted.length + 1;
        userStandingText = `${CUSTOM_EMOJI.rank} **Your ${isGlobalLvl ? "Global" : "Server"} Standing: #${userRank} of ${Math.max(sorted.length, 1)}** ${interaction.user} • **Level ${curUserLvl.level} • ${(curUserLvl.xp || 0).toLocaleString()} XP**`;

        return new EmbedBuilder()
          .setColor(0x00A8FC)
          .setTitle(`${CUSTOM_EMOJI.rank} ${isGlobalLvl ? "Global" : interaction.guild.name} • XP & Level Leaderboard`)
          .setDescription(
            `${CUSTOM_EMOJI.arrow13} *Scope: **${isGlobalLvl ? "Global" : "Per-Server"}** • Updates in real time.*\n\n` +
            listText + "\n\n" +
            userStandingText
          )
          .setFooter({ text: `Page 1/1 • ${isGlobalLvl ? "Global Levels" : "Per-Server Levels"}` })
          .setTimestamp();
      }

      function getButtons(activeMode, activeScope) {
        return [
          new ActionRowBuilder().addComponents(
            new ButtonBuilder()
              .setCustomId("lb_scope_server")
              .setLabel("Per-Server")
              .setStyle(activeScope === "server" ? ButtonStyle.Primary : ButtonStyle.Secondary),
            new ButtonBuilder()
              .setCustomId("lb_scope_global")
              .setLabel("Global")
              .setStyle(activeScope === "global" ? ButtonStyle.Primary : ButtonStyle.Secondary),
            new ButtonBuilder()
              .setCustomId("lb_daily")
              .setLabel("Messages (Today)")
              .setStyle(activeMode === "daily" ? ButtonStyle.Success : ButtonStyle.Secondary),
            new ButtonBuilder()
              .setCustomId("lb_levels")
              .setLabel("Levels & XP")
              .setStyle(activeMode === "levels" ? ButtonStyle.Success : ButtonStyle.Secondary)
          )
        ];
      }

      let currentMode = interaction.options.getString("type") || "levels";
      let currentScope = "server";

      const replyMsg = await interaction.reply({
        embeds: [generateLeaderboardEmbed(currentMode, currentScope)],
        components: getButtons(currentMode, currentScope),
        withResponse: true
      }).then(r => r.resource?.message || interaction.fetchReply());

      const collector = replyMsg.createMessageComponentCollector({
        filter: (i) => i.user.id === interaction.user.id,
        time: 5 * 60 * 1000
      });

      collector.on("collect", async (i) => {
        if (i.customId === "lb_scope_server") currentScope = "server";
        if (i.customId === "lb_scope_global") currentScope = "global";
        if (i.customId === "lb_daily") currentMode = "daily";
        if (i.customId === "lb_levels") currentMode = "levels";

        await i.update({
          embeds: [generateLeaderboardEmbed(currentMode, currentScope)],
          components: getButtons(currentMode, currentScope)
        }).catch(() => {});
      });

      collector.on("end", async () => {
        const disabledRows = getButtons(currentMode, currentScope).map(row => {
          row.components.forEach(btn => btn.setDisabled(true));
          return row;
        });
        await replyMsg.edit({ components: disabledRows }).catch(() => {});
      });

      return;
    }
  }
     
  /* =========================================================
     VOICE CONTROL PANEL & TICKETS: DROPDOWN MENUS
  ========================================================= */
  if (interaction.isStringSelectMenu()) {

/* --- MODULE SELECTOR --- */     
if (interaction.customId === "module_select_menu") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Server Owner only.", flags: MessageFlags.Ephemeral });
      }
      const key = `${interaction.guildId}:${interaction.user.id}`;
      const state = pendingModuleSelections.get(key) || { mode: "multi", selected: [], action: "activate" };
      state.selected = interaction.values;
      pendingModuleSelections.set(key, state);

      const names = state.selected.map(k => `**${MODULE_CATALOG[k]?.label || k}**`).join(", ");
      return interaction.reply({ content: `📌 Selected (${state.selected.length}): ${names}. Click **Activate (PIN)** or **Turn Off (PIN)** to confirm.`, flags: MessageFlags.Ephemeral });
    }
     
/* --- PREFIX SELECTOR --- */
if (interaction.customId === "prefix_select_menu") {
      if (interaction.user.id !== interaction.guild?.ownerId) {
        return interaction.reply({ content: "❌ Only the **Server Owner** can select the server prefix.", flags: MessageFlags.Ephemeral });
      }
      const chosen = interaction.values[0];
      if (!ALLOWED_PREFIXES.includes(chosen)) return interaction.reply({ content: "❌ Invalid prefix.", flags: MessageFlags.Ephemeral });
      setSelectedServerPrefix(interaction.guildId, chosen);
      return interaction.update({ content: `✅ Server prefix set to **\`${chosen}\`**!`, embeds: [], components: [] }).catch(() => {});
    }
     
    /* --- 1. VOICE CONTROL PANEL DROPDOWNS --- */
    if (interaction.customId === "vc_settings_menu" || interaction.customId === "vc_permissions_menu") {
      const selected = interaction.values[0];
      const channel = interaction.member.voice.channel;

      if (!channel || !activeTempVoiceChannels.has(channel.id)) {
        return interaction.reply({
          content: "❌ You must be connected to your temporary voice channel to use this panel!",
          flags: MessageFlags.Ephemeral
        });
      }

      const currentOwnerId = tempVoiceOwners.get(channel.id);

      if (selected === "vc_claim") {
        if (currentOwnerId === interaction.user.id) {
          return interaction.reply({ content: "👑 You are already the owner of this voice channel!", flags: MessageFlags.Ephemeral });
        }

        const isOwnerStillInVC = channel.members.has(currentOwnerId);
        if (isOwnerStillInVC) {
          return interaction.reply({ content: "❌ You cannot claim ownership while the current owner is still inside the channel!", flags: MessageFlags.Ephemeral });
        }

        tempVoiceOwners.set(channel.id, interaction.user.id);
        await channel.permissionOverwrites.edit(interaction.user.id, {
          Connect: true,
          ManageChannels: true,
          MoveMembers: true
        });

        return interaction.reply({
          content: `👑 ${interaction.user} has successfully claimed ownership of this channel!`
        });
      }

      if (currentOwnerId !== interaction.user.id && !isGuildAdmin(interaction.member)) {
        return interaction.reply({
          content: "❌ Only the channel owner can modify channel settings and permissions!",
          flags: MessageFlags.Ephemeral
        });
      }

      if (selected === "vc_lock") {
        await channel.permissionOverwrites.edit(interaction.guild.id, { Connect: false });
        return interaction.reply({ content: "🔒 **Channel Locked:** Users can no longer join.", flags: MessageFlags.Ephemeral });
      }

      if (selected === "vc_unlock") {
        await channel.permissionOverwrites.edit(interaction.guild.id, { Connect: null });
        return interaction.reply({ content: "🔓 **Channel Unlocked:** Everyone can join.", flags: MessageFlags.Ephemeral });
      }

      if (selected === "vc_ghost") {
        await channel.permissionOverwrites.edit(interaction.guild.id, { ViewChannel: false });
        return interaction.reply({ content: "👻 **Channel Ghosted:** Your channel is now hidden from the server list.", flags: MessageFlags.Ephemeral });
      }

      if (selected === "vc_unghost") {
        await channel.permissionOverwrites.edit(interaction.guild.id, { ViewChannel: null });
        return interaction.reply({ content: "👁️ **Channel Visible:** Your channel is now visible to everyone.", flags: MessageFlags.Ephemeral });
      }

      if (selected === "vc_permit") {
        const userSelect = new UserSelectMenuBuilder()
          .setCustomId("vc_select_permit")
          .setPlaceholder("Select a user to permit into this channel")
          .setMaxValues(1);

        return interaction.reply({
          content: "Select the member you want to grant access to:",
          components: [new ActionRowBuilder().addComponents(userSelect)],
          flags: MessageFlags.Ephemeral
        });
      }

      if (selected === "vc_reject") {
        const userSelect = new UserSelectMenuBuilder()
          .setCustomId("vc_select_reject")
          .setPlaceholder("Select a user to disconnect / ban from VC")
          .setMaxValues(1);

        return interaction.reply({
          content: "Select the member you want to kick and block from this channel:",
          components: [new ActionRowBuilder().addComponents(userSelect)],
          flags: MessageFlags.Ephemeral
        });
      }

      if (selected === "vc_transfer") {
        const userSelect = new UserSelectMenuBuilder()
          .setCustomId("vc_select_transfer")
          .setPlaceholder("Select a user to transfer channel ownership to")
          .setMaxValues(1);

        return interaction.reply({
          content: "Select the member who will receive ownership:",
          components: [new ActionRowBuilder().addComponents(userSelect)],
          flags: MessageFlags.Ephemeral
        });
      }

      if (selected === "vc_name") {
        const modal = new ModalBuilder()
          .setCustomId("vc_modal_name")
          .setTitle("Change Channel Name");

        const input = new TextInputBuilder()
          .setCustomId("name_input")
          .setLabel("New Channel Name")
          .setStyle(TextInputStyle.Short)
          .setValue(channel.name)
          .setMaxLength(32)
          .setRequired(true);

        modal.addComponents(new ActionRowBuilder().addComponents(input));
        return interaction.showModal(modal);
      }

      if (selected === "vc_limit") {
        const modal = new ModalBuilder()
          .setCustomId("vc_modal_limit")
          .setTitle("Change User Limit");

        const input = new TextInputBuilder()
          .setCustomId("limit_input")
          .setLabel("User Limit (0 - 99, 0 for unlimited)")
          .setStyle(TextInputStyle.Short)
          .setValue(String(channel.userLimit || 0))
          .setMaxLength(2)
          .setRequired(true);

        modal.addComponents(new ActionRowBuilder().addComponents(input));
        return interaction.showModal(modal);
      }

      if (selected === "vc_status") {
        const modal = new ModalBuilder()
          .setCustomId("vc_modal_status")
          .setTitle("Change Channel Status");

        const input = new TextInputBuilder()
          .setCustomId("status_input")
          .setLabel("Voice Channel Status Text")
          .setStyle(TextInputStyle.Short)
          .setMaxLength(100)
          .setRequired(false);

        modal.addComponents(new ActionRowBuilder().addComponents(input));
        return interaction.showModal(modal);
      }

      if (selected === "vc_bitrate") {
        const modal = new ModalBuilder()
          .setCustomId("vc_modal_bitrate")
          .setTitle("Change Channel Bitrate");

        const input = new TextInputBuilder()
          .setCustomId("bitrate_input")
          .setLabel("Bitrate in kbps (e.g. 64, 96, 128, 256)")
          .setStyle(TextInputStyle.Short)
          .setValue(String(Math.round(channel.bitrate / 1000)))
          .setMaxLength(3)
          .setRequired(true);

        modal.addComponents(new ActionRowBuilder().addComponents(input));
        return interaction.showModal(modal);
      }
    }

   /* --- SELECT MENU TICKETS --- */
    if (interaction.customId === "ticket_menu") {
      const type = interaction.values[0];
      const cfg = getGuildConfig(interaction.guild.id);
      const staffCfg = ensureStaffConfig(cfg);

      const permissionOverwrites = [
        {
          id: interaction.guild.id,
          deny: [PermissionsBitField.Flags.ViewChannel]
        },
        {
          id: interaction.user.id,
          allow: [
            PermissionsBitField.Flags.ViewChannel,
            PermissionsBitField.Flags.SendMessages,
            PermissionsBitField.Flags.ReadMessageHistory,
            PermissionsBitField.Flags.AttachFiles
          ]
        },
        {
          id: client.user.id,
          allow: [
            PermissionsBitField.Flags.ViewChannel,
            PermissionsBitField.Flags.SendMessages,
            PermissionsBitField.Flags.ManageChannels
          ]
        }
      ];

      const staffIds = new Set(Object.keys(staffCfg.users || {}));
      if (interaction.guild.ownerId) staffIds.add(interaction.guild.ownerId);

      for (const uid of staffIds) {
        if (interaction.guild.members.cache.has(uid)) {
          permissionOverwrites.push({
            id: uid,
            allow: [
              PermissionsBitField.Flags.ViewChannel,
              PermissionsBitField.Flags.SendMessages,
              PermissionsBitField.Flags.ReadMessageHistory,
              PermissionsBitField.Flags.AttachFiles
            ]
          });
        }
      }

      for (const rid of Object.values(staffCfg.roleLinks || {})) {
        if (rid && interaction.guild.roles.cache.has(rid)) {
          permissionOverwrites.push({
            id: rid,
            allow: [
              PermissionsBitField.Flags.ViewChannel,
              PermissionsBitField.Flags.SendMessages,
              PermissionsBitField.Flags.ReadMessageHistory,
              PermissionsBitField.Flags.AttachFiles
            ]
          });
        }
      }

      const channel = await interaction.guild.channels.create({
        name: `${type}-${interaction.user.username}`,
        type: ChannelType.GuildText,
        topic: buildTicketTopic({
          openerId: interaction.user.id,
          claimedById: null,
          status: "Unclaimed"
        }),
        permissionOverwrites
      });

      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setTitle(`🎫 ${interaction.guild.name} Support Ticket`)
        .setDescription(
          `Hello ${interaction.user}!\n\n` +
          `**Category:** \`${type.toUpperCase()}\`\n` +
          `**Status:** 🟡 Unclaimed\n\n` +
          `Please describe your issue or inquiry in detail.\nA staff member will assist you shortly.`
        )
        .setImage(BANNER)
        .setTimestamp();

      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder()
          .setCustomId("claim_ticket")
          .setLabel("Claim Ticket")
          .setEmoji("🙋‍♂️")
          .setStyle(ButtonStyle.Success),
        new ButtonBuilder()
          .setCustomId("close_ticket")
          .setLabel("Close Ticket")
          .setEmoji("🔒")
          .setStyle(ButtonStyle.Danger)
      );

      await channel.send({
        content: `${interaction.user} Welcome! Staff will be with you soon.`,
        embeds: [embed],
        components: [row]
      });

      return interaction.reply({
        content: `${CUSTOM_EMOJI.checkAnim} Ticket created: ${channel}`,
        flags: MessageFlags.Ephemeral
      });
    }
  }
   
  /* =========================================================
     VOICE CONTROL PANEL: MODAL SUBMISSIONS
  ========================================================= */
  if (interaction.isModalSubmit()) {

if (interaction.customId === "module_pin_confirm_modal") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Server Owner only.", flags: MessageFlags.Ephemeral });
      }
      const pinVal = interaction.fields.getTextInputValue("owner_pin_input");
      if (!verifyGuildOwnerPin(interaction.guildId, pinVal)) {
        return interaction.reply({ content: "❌ Invalid Owner PIN. No changes applied.", flags: MessageFlags.Ephemeral });
      }

      const key = `${interaction.guildId}:${interaction.user.id}`;
      const state = pendingModuleSelections.get(key);
      if (!state || !state.selected?.length) {
        return interaction.reply({ content: "⚠️ No modules selected.", flags: MessageFlags.Ephemeral });
      }

      const mods = getGuildModules(interaction.guildId);
      const enableVal = state.action === "activate";
      for (const mKey of state.selected) mods[mKey] = enableVal;
      saveServerConfigs();

   if (state.panelChannelId && state.panelMessageId) {
        const panelCh = await client.channels.fetch(state.panelChannelId).catch(() => null);
        const panelMsg = panelCh ? await panelCh.messages.fetch(state.panelMessageId).catch(() => null) : null;
        if (panelMsg) {
          const refreshedState = { ...state, selected: [] };
          await panelMsg.edit(buildModulePanelPayload(interaction.guildId, refreshedState)).catch(() => {});
        }
      }

      const appliedLabels = state.selected.map(k => `**${MODULE_CATALOG[k]?.label || k}**`).join(", ");
      const updateCh = getModuleUpdateChannel(interaction.guild, "audit");
      if (updateCh) {
        updateCh.send(`🧩 **Modules ${enableVal ? "Activated" : "Turned Off"}** by ${interaction.user}: ${appliedLabels}`).catch(() => {});
      }

      state.selected = [];
      pendingModuleSelections.set(key, state);

      return interaction.reply({
        content: `✅ **PIN Verified!** ${enableVal ? "Activated" : "Turned off"}: ${appliedLabels}.`,
        flags: MessageFlags.Ephemeral
      });
    }
     
    const channel = interaction.member.voice.channel;
    if (!channel || !activeTempVoiceChannels.has(channel.id)) {
      return interaction.reply({ content: "❌ You are no longer in this voice channel.", flags: MessageFlags.Ephemeral });
    }

    if (interaction.customId === "vc_modal_name") {
      const newName = interaction.fields.getTextInputValue("name_input").trim();
      await channel.setName(newName).catch(() => {});
      return interaction.reply({ content: `✅ Channel name updated to: **${newName}**`, flags: MessageFlags.Ephemeral });
    }

    if (interaction.customId === "vc_modal_limit") {
      const val = parseInt(interaction.fields.getTextInputValue("limit_input"));
      if (isNaN(val) || val < 0 || val > 99) {
        return interaction.reply({ content: "❌ Please enter a valid number between 0 and 99.", flags: MessageFlags.Ephemeral });
      }
      await channel.setUserLimit(val).catch(() => {});
      return interaction.reply({ content: `👥 User limit updated to: **${val === 0 ? "Unlimited" : val}**`, flags: MessageFlags.Ephemeral });
    }

    if (interaction.customId === "vc_modal_status") {
      const newStatus = interaction.fields.getTextInputValue("status_input").trim();
      if (channel.setStatus) {
        await channel.setStatus(newStatus).catch(() => {});
      }
      return interaction.reply({ content: `💬 Status updated to: **${newStatus || "*Cleared*"}**`, flags: MessageFlags.Ephemeral });
    }

    if (interaction.customId === "vc_modal_bitrate") {
      const kbps = parseInt(interaction.fields.getTextInputValue("bitrate_input"));
      if (isNaN(kbps) || kbps < 8 || kbps > 384) {
        return interaction.reply({ content: "❌ Bitrate must be between 8 and 384 kbps.", flags: MessageFlags.Ephemeral });
      }
      await channel.setBitrate(kbps * 1000).catch(err => {
        return interaction.reply({ content: `❌ Could not set bitrate: ${err.message}`, flags: MessageFlags.Ephemeral });
      });
      return interaction.reply({ content: `🎚️ Bitrate updated to: **${kbps} kbps**`, flags: MessageFlags.Ephemeral });
    }
  }

  /* =========================================================
     VOICE CONTROL PANEL: USER SELECT HANDLERS
  ========================================================= */
  if (interaction.isUserSelectMenu()) {
    const channel = interaction.member.voice.channel;
    if (!channel || !activeTempVoiceChannels.has(channel.id)) {
      return interaction.reply({ content: "❌ You are no longer in this voice channel.", flags: MessageFlags.Ephemeral });
    }

    const targetId = interaction.values[0];

    if (interaction.customId === "vc_select_permit") {
      await channel.permissionOverwrites.edit(targetId, { Connect: true, ViewChannel: true });
      return interaction.update({ content: `✅ Access granted to <@${targetId}>!`, components: [] });
    }

    if (interaction.customId === "vc_select_reject") {
      if (targetId === interaction.user.id) {
        return interaction.update({ content: "❌ You cannot reject yourself!", components: [] });
      }
      const targetMember = await interaction.guild.members.fetch(targetId).catch(() => null);
      if (targetMember && targetMember.voice.channelId === channel.id) {
        await targetMember.voice.disconnect().catch(() => {});
      }
      await channel.permissionOverwrites.edit(targetId, { Connect: false });
      return interaction.update({ content: `🚫 <@${targetId}> has been disconnected and blocked from joining.`, components: [] });
    }

    if (interaction.customId === "vc_select_transfer") {
      if (targetId === interaction.user.id) {
        return interaction.update({ content: "❌ You already own this channel!", components: [] });
      }
      tempVoiceOwners.set(channel.id, targetId);
      await channel.permissionOverwrites.edit(targetId, {
        Connect: true,
        ManageChannels: true,
        MoveMembers: true
      });
      await interaction.update({ content: `👑 Transferred channel ownership to <@${targetId}>!`, components: [] });
      return channel.send(`👑 **Channel Ownership Update:** Ownership has been transferred to <@${targetId}>!`).catch(() => {});
    }
  }

  /* =========================
     BUTTON INTERACTIONS
  ========================= */
  if (interaction.isButton()) {

/* --- MODULE TOGGLE MODE --- */
if (interaction.customId === "module_toggle_mode") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Server Owner only.", flags: MessageFlags.Ephemeral });
      }
      const key = `${interaction.guildId}:${interaction.user.id}`;
      const state = pendingModuleSelections.get(key) || { mode: "multi", selected: [], action: "activate" };
      state.mode = state.mode === "multi" ? "single" : "multi";
      if (state.mode === "single" && state.selected.length > 1) state.selected = [state.selected[0]];
      pendingModuleSelections.set(key, state);
      return interaction.reply({ content: `🔄 Mode switched to **${state.mode === "multi" ? "Multiple Select" : "Single Select"}**. Run \`/module\` again to refresh.`, flags: MessageFlags.Ephemeral });
    }

    if (interaction.customId === "module_confirm_activate" || interaction.customId === "module_confirm_deactivate") {
      if (!isServerOwner(interaction.user, interaction.guild)) {
        return interaction.reply({ content: "❌ Server Owner only.", flags: MessageFlags.Ephemeral });
      }
      const key = `${interaction.guildId}:${interaction.user.id}`;
      const state = pendingModuleSelections.get(key);
      if (!state || !state.selected?.length) {
        return interaction.reply({ content: "⚠️ Select at least one module from the dropdown first.", flags: MessageFlags.Ephemeral });
      }
      state.action = interaction.customId === "module_confirm_activate" ? "activate" : "deactivate";
      pendingModuleSelections.set(key, state);

      const modal = new ModalBuilder()
        .setCustomId("module_pin_confirm_modal")
        .setTitle(state.action === "activate" ? "Confirm Module Activation" : "Confirm Module Deactivation");

      const pinInput = new TextInputBuilder()
        .setCustomId("owner_pin_input")
        .setLabel("Enter Your Owner Security PIN")
        .setStyle(TextInputStyle.Short)
        .setRequired(true);

      modal.addComponents(new ActionRowBuilder().addComponents(pinInput));
      return interaction.showModal(modal);
    }
     
    /* --- CLAIM TICKET (OPEN TO ANY STAFF, LOCKED TO OTHERS AFTER CLAIM EXCEPT OWNER) --- */
    if (interaction.customId === "claim_ticket") {
      if (!canManageTickets(interaction.member)) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.crossAnim} Only server staff can claim tickets!`,
          flags: MessageFlags.Ephemeral
        });
      }

      const info = parseTicketTopic(interaction.channel.topic);
      const ownerCheck = isServerOwner(interaction.user, interaction.guild);

      if (info.claimedById && info.claimedById !== interaction.user.id && !ownerCheck) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.pinLock} This ticket is already claimed by <@${info.claimedById}>. Only they or the **Server Owner** can intervene.`,
          flags: MessageFlags.Ephemeral
        });
      }

      if (info.claimedById === interaction.user.id) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.warningAnim} You have already claimed this ticket!`,
          flags: MessageFlags.Ephemeral
        });
      }

      await interaction.channel.setTopic(
        buildTicketTopic({
          openerId: info.openerId,
          claimedById: interaction.user.id,
          status: `Claimed by ${interaction.user.tag}`
        })
      ).catch(() => {});

      const cfg = getGuildConfig(interaction.guild.id);
      const staffCfg = ensureStaffConfig(cfg);

      for (const uid of Object.keys(staffCfg.users || {})) {
        if (uid !== interaction.user.id && uid !== info.openerId && uid !== interaction.guild.ownerId) {
          await interaction.channel.permissionOverwrites.edit(uid, {
            SendMessages: false
          }).catch(() => {});
        }
      }

      for (const rid of Object.values(staffCfg.roleLinks || {})) {
        if (rid && interaction.guild.roles.cache.has(rid)) {
          await interaction.channel.permissionOverwrites.edit(rid, {
            SendMessages: false
          }).catch(() => {});
        }
      }

      await interaction.channel.permissionOverwrites.edit(interaction.user.id, {
        ViewChannel: true,
        SendMessages: true,
        ReadMessageHistory: true,
        AttachFiles: true
      }).catch(() => {});

      const claimButton = new ButtonBuilder()
        .setCustomId("claimed_btn")
        .setLabel(`Claimed by ${interaction.user.username}`)
        .setEmoji("✅")
        .setStyle(ButtonStyle.Secondary)
        .setDisabled(true);

      const closeButton = new ButtonBuilder()
        .setCustomId("close_ticket")
        .setLabel("Close Ticket")
        .setEmoji("🔒")
        .setStyle(ButtonStyle.Danger);

      const updatedRow = new ActionRowBuilder().addComponents(claimButton, closeButton);

      const originalEmbed = interaction.message.embeds?.[0];
      const updatedEmbed = originalEmbed
        ? EmbedBuilder.from(originalEmbed).setDescription(
            (originalEmbed.description || "").replace(
              /\*\*Status:\*\*\s*🟡\s*Unclaimed/i,
              `**Status:** 🟢 Claimed by ${interaction.user}`
            )
          )
        : null;

      await interaction.update({
        embeds: updatedEmbed ? [updatedEmbed] : interaction.message.embeds,
        components: [updatedRow]
      }).catch(() => {});

      return interaction.followUp({
        content: `${CUSTOM_EMOJI.pinLock} **Ticket Claimed!** You (${interaction.user}) are now handling this ticket privately. Other staff are locked out unless elevated or intervened by the **Server Owner**. Use \`/elevate\` to escalate to **Owner** or **CEO**.`,
        flags: MessageFlags.Ephemeral
      });
    }
     
    /* --- CLOSE TICKET WITH ADVANCED HTML TRANSCRIPT --- */
    if (interaction.customId === "close_ticket") {
      if (!canManageTickets(interaction.member) && parseTicketTopic(interaction.channel.topic).openerId !== interaction.user.id) {
        return interaction.reply({
          content: `${CUSTOM_EMOJI.crossAnim} Only staff or the ticket opener can close this ticket.`,
          flags: MessageFlags.Ephemeral
        });
      }

      await interaction.reply({
        content: `${CUSTOM_EMOJI.noteAnim} Generating transcript and closing ticket in **5 seconds**...`,
        flags: MessageFlags.Ephemeral
      });

      const fetchedMessages = await interaction.channel.messages.fetch({ limit: 100 });
      const sortedMessages = Array.from(fetchedMessages.values()).reverse();

      const ticketCreatedAt = interaction.channel.createdAt || new Date();
      const ticketClosedAt = new Date();
      const ticketId = interaction.channel.name.match(/\d+/)?.[0] || interaction.channel.id.slice(-4);

      const info = parseTicketTopic(interaction.channel.topic);
      const openerId = info.openerId || interaction.user.id;
      const openerUser = await client.users.fetch(openerId).catch(() => interaction.user);

      function escapeHtml(text) {
        if (!text) return "";
        return text
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#039;");
      }

      let messagesHtml = "";
      sortedMessages.forEach((m) => {
        const timeFormatted = new Date(m.createdTimestamp).toLocaleString("en-GB", {
          day: "2-digit",
          month: "2-digit",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit"
        }).replace(",", "");

        const avatarUrl = m.author.displayAvatarURL({ extension: "png", size: 128, forceStatic: false });
        let contentHtml = escapeHtml(m.content)
          .replace(/\n/g, "<br>")
          .replace(/&lt;@!?(\d+)&gt;/g, '<span class="mention">@User</span>');

        const isBot = m.author.bot;
        const appBadge = isBot ? '<span class="app-badge">APP</span>' : '';

        let embedsHtml = "";
        if (m.embeds.length > 0) {
          m.embeds.forEach((emb) => {
            const embedColor = emb.hexColor || "#5865f2";
            embedsHtml += `
              <div class="chat-embed" style="border-left-color: ${embedColor};">
                ${emb.title ? `<div class="embed-title">${escapeHtml(emb.title)}</div>` : ""}
                ${emb.description ? `<div class="embed-desc">${escapeHtml(emb.description).replace(/\n/g, "<br>")}</div>` : ""}
              </div>
            `;
          });
        }

        let attachmentsHtml = "";
        if (m.attachments.size > 0) {
          m.attachments.forEach((att) => {
            const isImage = att.contentType?.startsWith("image/") || /\.(png|jpe?g|gif|webp)$/i.test(att.name);
            if (isImage) {
              attachmentsHtml += `
                <div class="attachment-img">
                  <a href="${att.url}" target="_blank">
                    <img src="${att.url}" alt="${escapeHtml(att.name)}" />
                  </a>
                </div>
              `;
            } else {
              attachmentsHtml += `
                <div class="attachment-file">
                  <a href="${att.url}" target="_blank">📁 ${escapeHtml(att.name)}</a>
                </div>
              `;
            }
          });
        }

        messagesHtml += `
          <div class="chat-message">
            <img class="msg-avatar" src="${avatarUrl}" alt="${escapeHtml(m.author.username)}" />
            <div class="msg-body">
              <div class="msg-header">
                <span class="msg-author">${escapeHtml(m.author.username)}</span>
                ${appBadge}
                <span class="msg-timestamp">${timeFormatted}</span>
              </div>
              ${contentHtml ? `<div class="msg-text">${contentHtml}</div>` : ""}
              ${embedsHtml}
              ${attachmentsHtml}
            </div>
          </div>
        `;
      });

      const htmlContent = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>#${escapeHtml(interaction.channel.name)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: #313338;
      color: #dbdee1;
      font-family: 'gg sans', 'Noto Sans', 'Helvetica Neue', Helvetica, Arial, sans-serif;
      font-size: 15px;
      display: flex;
      flex-direction: column;
      min-height: 100vh;
    }
    .top-bar {
      height: 48px;
      background: #2b2d31;
      border-bottom: 1px solid #1f2023;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 16px;
      position: sticky;
      top: 0;
      z-index: 10;
    }
    .top-title {
      font-weight: 600;
      color: #f2f3f5;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .top-title span.tag { color: #80848e; }
    .content-area {
      max-width: 1000px;
      width: 100%;
      margin: 0 auto;
      padding: 24px 16px;
      flex: 1;
    }
    .welcome-card {
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid #3f4147;
    }
    .welcome-card h1 {
      font-size: 28px;
      color: #f2f3f5;
      margin-bottom: 8px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .welcome-card p {
      color: #949ba4;
      font-size: 14px;
    }
    .chat-message {
      display: flex;
      gap: 16px;
      padding: 6px 8px;
      margin-bottom: 6px;
      border-radius: 4px;
      transition: background 0.1s;
    }
    .chat-message:hover {
      background-color: #2e3035;
    }
    .msg-avatar {
      width: 40px;
      height: 40px;
      border-radius: 50%;
      flex-shrink: 0;
      background: #1e1f22;
    }
    .msg-body {
      flex: 1;
      overflow: hidden;
    }
    .msg-header {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 4px;
    }
    .msg-author {
      font-weight: 600;
      color: #f2f3f5;
      font-size: 15px;
    }
    .app-badge {
      background: #5865f2;
      color: #fff;
      font-size: 10px;
      font-weight: 700;
      padding: 1px 4px;
      border-radius: 3px;
      text-transform: uppercase;
    }
    .msg-timestamp {
      font-size: 12px;
      color: #949ba4;
    }
    .msg-text {
      color: #dbdee1;
      line-height: 1.4;
      word-break: break-word;
    }
    .mention {
      background: rgba(88, 101, 242, 0.2);
      color: #c9cdfb;
      padding: 1px 4px;
      border-radius: 3px;
      font-weight: 500;
    }
    .chat-embed {
      margin-top: 8px;
      background: #2b2d31;
      border-radius: 4px;
      border-left: 4px solid #5865f2;
      padding: 12px 16px;
      max-width: 520px;
    }
    .embed-title {
      font-weight: 700;
      color: #f2f3f5;
      margin-bottom: 6px;
    }
    .embed-desc {
      color: #dbdee1;
      font-size: 13px;
      line-height: 1.4;
    }
    .attachment-img img {
      max-width: 100%;
      max-height: 350px;
      border-radius: 8px;
      margin-top: 8px;
      display: block;
    }
    .attachment-file a {
      display: inline-block;
      margin-top: 6px;
      padding: 8px 12px;
      background: #2b2d31;
      color: #00a8fc;
      border-radius: 4px;
      text-decoration: none;
      font-size: 13px;
    }
    .transcript-footer {
      background: #232428;
      text-align: center;
      padding: 16px;
      color: #949ba4;
      font-size: 13px;
      border-top: 1px solid #1e1f22;
    }
    @media (max-width: 768px) {
      .content-area { padding: 16px 8px; }
      .welcome-card h1 { font-size: 22px; }
      .chat-message { gap: 10px; }
      .msg-avatar { width: 34px; height: 34px; }
      .chat-embed { max-width: 100%; }
    }
  </style>
</head>
<body>
  <div class="top-bar">
    <div class="top-title"><span class="tag">#</span> ${escapeHtml(interaction.channel.name)}</div>
    <div style="font-size: 13px; color: #949ba4;">${escapeHtml(interaction.guild.name)} Archive</div>
  </div>

  <div class="content-area">
    <div class="welcome-card">
      <h1>Welcome to #${escapeHtml(interaction.channel.name)}!</h1>
      <p>This is the start of the #${escapeHtml(interaction.channel.name)} channel transcript.</p>
    </div>

    ${messagesHtml}
  </div>

  <div class="transcript-footer">
    This transcript was generated on ${new Date().toUTCString()}
  </div>
</body>
</html>`;

      const transcriptBuffer = Buffer.from(htmlContent, "utf-8");
      const transcriptFile = new AttachmentBuilder(transcriptBuffer, {
        name: `transcript-${interaction.channel.name}.html`
      });

      const cfg = getGuildConfig(interaction.guild.id);
      const logChannel = cfg.channels.ticket ? client.channels.cache.get(cfg.channels.ticket) : null;
      let transcriptUrl = null;

      if (logChannel) {
        const uploadedMsg = await logChannel.send({ files: [transcriptFile] }).catch(console.error);
        transcriptUrl = uploadedMsg?.attachments?.first()?.url || null;

        const logEmbed = new EmbedBuilder()
          .setColor(0x2B2D31)
          .setTitle(`Ticket #${ticketId} Closed`)
          .addFields(
            { name: "🆔 ID", value: `\`${ticketId}\``, inline: true },
            { name: "🌐 Guild", value: interaction.guild.name, inline: true },
            { name: "👤 Creator", value: `${openerUser}`, inline: true },
            { name: "🔒 Closed By", value: `${interaction.user}`, inline: true },
            { name: "🕒 Created At", value: `<t:${Math.floor(ticketCreatedAt.getTime() / 1000)}:f>`, inline: true },
            { name: "🕒 Closed At", value: `<t:${Math.floor(ticketClosedAt.getTime() / 1000)}:f>`, inline: true },
            { name: "# Channel ID", value: `\`${interaction.channel.id}\``, inline: false },
            {
              name: "📜 Transcript",
              value: transcriptUrl ? `[Click to view transcript](${transcriptUrl})` : "*Archived as file*",
              inline: false
            }
          )
          .setFooter({ text: `Powered by ${interaction.guild.name}` })
          .setTimestamp();

        const row = new ActionRowBuilder();
        if (transcriptUrl) {
          row.addComponents(
            new ButtonBuilder()
              .setLabel("Transcript")
              .setStyle(ButtonStyle.Link)
              .setEmoji("📜")
              .setURL(transcriptUrl)
          );
        }

        if (uploadedMsg) {
          await uploadedMsg.edit({ embeds: [logEmbed], components: row.components.length ? [row] : [] }).catch(() => {});
        }
      }

      if (openerUser) {
        const dmEmbed = new EmbedBuilder()
          .setColor(0x2B2D31)
          .setTitle(`Ticket #${ticketId} Closed`)
          .setDescription(`Your ticket **#${interaction.channel.name}** in **${interaction.guild.name}** has been closed.`)
          .addFields(
            { name: "🔒 Closed By", value: `${interaction.user}`, inline: true },
            { name: "🕒 Closed At", value: `<t:${Math.floor(ticketClosedAt.getTime() / 1000)}:f>`, inline: true },
            {
              name: "📜 Transcript",
              value: transcriptUrl ? `[Click to view transcript](${transcriptUrl})` : "*Attached below*",
              inline: false
            }
          )
          .setFooter({ text: `Powered by ${interaction.guild.name}` })
          .setTimestamp();

        const dmRow = new ActionRowBuilder();
        if (transcriptUrl) {
          dmRow.addComponents(
            new ButtonBuilder()
              .setLabel("Transcript")
              .setStyle(ButtonStyle.Link)
              .setEmoji("📜")
              .setURL(transcriptUrl)
          );
        }

        const dmAttachment = new AttachmentBuilder(transcriptBuffer, {
          name: `transcript-${interaction.channel.name}.html`
        });

        await openerUser.send({
          embeds: [dmEmbed],
          components: dmRow.components.length ? [dmRow] : [],
          files: [dmAttachment]
        }).catch(() => {});
      }

      setTimeout(() => {
        interaction.channel.delete().catch(() => {});
      }, 5000);
      return;
    }

    /* --- GIVEAWAY ENTER BUTTON --- */
    if (interaction.customId === "giveaway_enter") {
      const gw = activeGiveaways.find((g) => g.messageId === interaction.message.id);
      if (!gw || gw.ended) {
        return interaction.reply({ content: "❌ This giveaway has ended.", ephemeral: true });
      }

      const userId = interaction.user.id;
      if (gw.entries.includes(userId)) {
        gw.entries = gw.entries.filter((id) => id !== userId);
        await interaction.reply({ content: "❌ You left the giveaway.", ephemeral: true });
      } else {
        gw.entries.push(userId);
        await interaction.reply({ content: "✅ You entered the giveaway! Good luck!", ephemeral: true });
      }

      saveGiveaways();

      const updatedButton = new ButtonBuilder()
        .setCustomId("giveaway_enter")
        .setLabel(`Enter (${gw.entries.length})`)
        .setEmoji("🎉")
        .setStyle(ButtonStyle.Success);

      const updatedRow = new ActionRowBuilder().addComponents(updatedButton);
      const updatedEmbed = EmbedBuilder.from(interaction.message.embeds[0])
        .setFooter({ text: `Entries: ${gw.entries.length} | Ends at` });

      return interaction.message.edit({ embeds: [updatedEmbed], components: [updatedRow] }).catch(() => {});
    }
  }
});

/* =========================
   INVITE TRACKING & WELCOME
========================= */
client.on("guildMemberAdd", async (member) => {
  const cfg = getGuildConfig(member.guild.id);

  if (isModuleEnabled(member.guild.id, "auto_role") && Array.isArray(cfg.autoRoles) && cfg.autoRoles.length > 0) {
    const botMember = member.guild.members.me;
    const rolesToAdd = cfg.autoRoles
      .filter(entry => entry && entry.roleId && (!member.user.bot || entry.includeBots))
      .map(entry => member.guild.roles.cache.get(entry.roleId))
      .filter(role => role && !role.managed && (!botMember || role.position < botMember.roles.highest.position));

    if (rolesToAdd.length > 0) {
      await member.roles.add(rolesToAdd, "[AutoRole] Automatic role on join").catch((err) => {
        console.error(`[AUTOROLE] Failed to assign roles to ${member.user.tag} in ${member.guild.name}:`, err.message);
      });
    }
  }

  // 1. Invite Tracking
  if (isModuleEnabled(member.guild.id, "invite_tracker")) {
    const guildInvites = await member.guild.invites.fetch().catch(() => {});
    if (guildInvites) {
      const cached = inviteCache.get(member.guild.id);
      let usedInvite = null;

      guildInvites.forEach((inv) => {
        const oldUses = cached?.get(inv.code) || 0;
        if (inv.uses > oldUses) {
          usedInvite = inv;
        }
      });

      const newCache = new Map();
      guildInvites.forEach((inv) => {
        newCache.set(inv.code, inv.uses);
      });
      inviteCache.set(member.guild.id, newCache);

      if (usedInvite && usedInvite.inviter) {
        const inviterId = usedInvite.inviter.id;

        if (!invites[inviterId]) {
          invites[inviterId] = createInviteData();
        }

        const data = invites[inviterId];
        const accountAge = Date.now() - member.user.createdTimestamp;
        const isFake = accountAge < 7 * 24 * 60 * 60 * 1000;

        data.total = (data.total || 0) + 1;

        if (isFake) {
          data.fake = (data.fake || 0) + 1;
        } else {
          data.current = (data.current || 0) + 1;
        }

        if (!Array.isArray(data.history)) {
          data.history = [];
        }

        data.history.push({
          user: member.id,
          inviter: inviterId,
          time: Date.now(),
          type: isFake ? "fake" : "real"
        });

        if (isModuleEnabled(member.guild.id, "invite_msg_log")) {
          const logChannel = getModuleUpdateChannel(member.guild, "invite");
          if (logChannel) {
            const joinEmbed = new EmbedBuilder()
              .setColor(0x00A8FC)
              .setTitle(`${CUSTOM_EMOJI.checkAnim} Member Joined via Invite`)
              .setDescription(
                `${CUSTOM_EMOJI.arrow13} **Invited By:** <@${inviterId}> (**${data.current}** active invite(s))\n` +
                `${CUSTOM_EMOJI.arrow13} **Member:** ${member} (\`${member.user.tag}\`)\n` +
                `${CUSTOM_EMOJI.arrow13} **Status:** ${isFake ? "⚠️ Suspected Fake Account (<7d)" : "✨ Verified Invite"}`
              )
              .setTimestamp();
            await logChannel.send({ embeds: [joinEmbed] }).catch(console.error);
          }
        }

        saveInvites();
      }
    }
  }

  // 2. Custom Welcome Message
  if (!isModuleEnabled(member.guild.id, "welcome_auto_msg")) return;

  const welcomeChannel = cfg.channels.welcome
    ? await client.channels.fetch(cfg.channels.welcome).catch(() => null)
    : null;

  if (!welcomeChannel) return;

  const welcomePayload = buildCustomEventMessagePayload(
    member.guild,
    "welcome",
    { member, user: member.user, guild: member.guild, client },
    () => {
      const formattedWelcome = formatTemplate(cfg.messages.welcome, { member, guild: member.guild });
      const embed = new EmbedBuilder()
        .setColor(0x8600FF)
        .setAuthor({
          name: member.user.username,
          iconURL: member.user.displayAvatarURL()
        })
        .setTitle(`🎉 Welcome to ${member.guild.name}!`)
        .setDescription(
          `${formattedWelcome}\n\n` +
          `✨ We hope you enjoy your stay!`
        )
        .setThumbnail(member.user.displayAvatarURL({ dynamic: true }))
        .setImage(BANNER)
        .setFooter({
          text: `You are our #${member.guild.memberCount} member!`
        })
        .setTimestamp();

      return { content: `${member}`, embeds: [embed] };
    }
  );

  await welcomeChannel.send(welcomePayload).catch(() => {});
});

   
/* =========================
   INVITE TRACKING REMOVE & GOODBYE
========================= */
client.on("guildMemberRemove", async (member) => {
  const cfg = getGuildConfig(member.guild.id);
  const memberId = member.id || member.user?.id;

  if (memberId && isModuleEnabled(member.guild.id, "invite_tracker")) {
    for (const inviterId in invites) {
      if (!invites[inviterId]) continue;

      const data = invites[inviterId];
      if (!Array.isArray(data.history)) continue;

      const index = data.history.findIndex(
        h => String(h.user) === String(memberId)
      );

      if (index !== -1) {
        const record = data.history[index];

        if (record.type === "real") {
          data.current = Math.max(0, (data.current || 0) - 1);
          data.left = (data.left || 0) + 1;
        }

        if (record.type === "fake") {
          data.fake = Math.max(0, (data.fake || 0) - 1);
          data.left = (data.left || 0) + 1;
        }

        if (isModuleEnabled(member.guild.id, "invite_msg_log")) {
          const logChannel = getModuleUpdateChannel(member.guild, "invite");
          if (logChannel) {
            const username = member.user?.tag || member.displayName || "An unknown user";
            const leaveEmbed = new EmbedBuilder()
              .setColor(0x00A8FC)
              .setTitle(`${CUSTOM_EMOJI.crossAnim} Member Left`)
              .setDescription(
                `${CUSTOM_EMOJI.arrow13} **Member:** **${username}**\n` +
                `${CUSTOM_EMOJI.arrow13} **Invited By:** <@${inviterId}>\n` +
                `${CUSTOM_EMOJI.arrow13} **Remaining Invites:** **${data.current}**`
              )
              .setTimestamp();
            await logChannel.send({ embeds: [leaveEmbed] }).catch(console.error);
          }
        }

        data.history.splice(index, 1);
        break;
      }
    }

    saveInvites();
  }

  // Custom Goodbye Message
  if (!isModuleEnabled(member.guild.id, "goodbye_auto_msg")) return;

  const goodbyeChannel = cfg.channels.goodbye
    ? await client.channels.fetch(cfg.channels.goodbye).catch(() => null)
    : null;

  if (!goodbyeChannel) return;

  const goodbyePayload = buildCustomEventMessagePayload(
    member.guild,
    "goodbye",
    { member, user: member.user, guild: member.guild, client },
    () => {
      const formattedGoodbye = formatTemplate(cfg.messages.goodbye, { member, guild: member.guild });
      const embed = new EmbedBuilder()
        .setColor(0xED4245)
        .setAuthor({
          name: member.user?.username || member.displayName,
          iconURL: member.user?.displayAvatarURL({ dynamic: true })
        })
        .setTitle(`👋 Goodbye from ${member.guild.name}`)
        .setDescription(
          `${formattedGoodbye}\n\n` +
          "💔 We're sad to see you go\n" +
          "🌍 You're always welcome back!"
        )
        .setThumbnail(member.user?.displayAvatarURL({ dynamic: true }))
        .setImage(BANNER)
        .setFooter({
          text: `We now have ${member.guild.memberCount} members...`
        })
        .setTimestamp();

      return { embeds: [embed] };
    }
  );

  await goodbyeChannel.send(goodbyePayload).catch(() => {});
});

/* =========================
   SERVER BOOST MESSAGE
========================= */
client.on("guildMemberUpdate", async (oldMember, newMember) => {
  if (!oldMember.premiumSince && newMember.premiumSince) {
    if (!isModuleEnabled(newMember.guild.id, "boost_auto_msg")) return;

    const cfg = getGuildConfig(newMember.guild.id);
    const channel = cfg.channels.boost
      ? await client.channels.fetch(cfg.channels.boost).catch(() => null)
      : null;

    if (!channel) return;

    const boostPayload = buildCustomEventMessagePayload(
      newMember.guild,
      "boost",
      { member: newMember, user: newMember.user, guild: newMember.guild, client },
      () => {
        const formattedBoost = formatTemplate(cfg.messages.boost, { member: newMember, guild: newMember.guild });
        const embed = new EmbedBuilder()
          .setColor(0xFF73FA)
          .setTitle("🚀 New Server Boost!")
          .setDescription(
            `${formattedBoost}\n\n` +
            `Your support helps us improve **${newMember.guild.name}**, unlock new perks, and keep the community growing stronger every day.\n\n` +
            `✨ We truly appreciate your support and generosity!`
          )
          .setThumbnail(newMember.user.displayAvatarURL({ dynamic: true }))
          .setImage(BANNER)
          .setFooter({
            text: `${newMember.guild.name} Booster System`
          })
          .setTimestamp();

        return { content: `🎉 ${newMember} just boosted the server!`, embeds: [embed] };
      }
    );

    await channel.send(boostPayload).catch(() => {});
  }
});

/* =========================
   JOIN TO CREATE / TEMP VOICE
========================= */
client.on("voiceStateUpdate", async (oldState, newState) => {
  const { member, guild } = newState;
  if (!guild) return;

  const cfg = getGuildConfig(guild.id);

  // 1. User joins the configured "Join to Create" voice channel
  if (cfg.channels.jtc && newState.channelId === cfg.channels.jtc) {
    try {
      const parentCategory = newState.channel.parent;

      const tempChannel = await guild.channels.create({
        name: `🔊・${member.displayName}'s VC`,
        type: ChannelType.GuildVoice,
        parent: parentCategory || null,
        position: newState.channel.rawPosition + 1,
        permissionOverwrites: [
          {
            id: guild.id,
            allow: [PermissionsBitField.Flags.Connect, PermissionsBitField.Flags.ViewChannel]
          },
          {
            id: member.id,
            allow: [
              PermissionsBitField.Flags.Connect,
              PermissionsBitField.Flags.ViewChannel,
              PermissionsBitField.Flags.ManageChannels,
              PermissionsBitField.Flags.MoveMembers,
              PermissionsBitField.Flags.MuteMembers
            ]
          }
        ]
      });

      activeTempVoiceChannels.add(tempChannel.id);
      tempVoiceOwners.set(tempChannel.id, member.id);

      await newState.setChannel(tempChannel);

      const panelEmbed = new EmbedBuilder()
        .setColor(0x2B2D31)
        .setTitle("⚙️ Welcome to your own temporary voice channel")
        .setDescription(
          "Control your channel using the menus below\n" +
          "• Use the dropdowns to manage settings and permissions\n" +
          "• Only the channel owner can adjust these controls\n" +
          "• If the owner leaves, anyone inside can use **Claim** to take ownership!\n\n" +
          `👑 **Channel Owner:** ${member} (\`${member.displayName}\`)`
        )
        .setThumbnail(member.user.displayAvatarURL({ dynamic: true }))
        .setFooter({ text: "VoiceMaster • Temp Voice Control" });

      const settingsRow = new ActionRowBuilder().addComponents(
        new StringSelectMenuBuilder()
          .setCustomId("vc_settings_menu")
          .setPlaceholder("Change channel settings")
          .addOptions([
            { label: "Name", description: "Change the channel name", emoji: "🪪", value: "vc_name" },
            { label: "Limit", description: "Change the channel user limit", emoji: "👥", value: "vc_limit" },
            { label: "Status", description: "Change the channel status text", emoji: "💬", value: "vc_status" },
            { label: "Bitrate", description: "Change the channel voice bitrate", emoji: "🎚️", value: "vc_bitrate" },
            { label: "Claim", description: "Claim ownership of the channel", emoji: "👑", value: "vc_claim" }
          ])
      );

      const permissionsRow = new ActionRowBuilder().addComponents(
        new StringSelectMenuBuilder()
          .setCustomId("vc_permissions_menu")
          .setPlaceholder("Change channel permissions")
          .addOptions([
            { label: "Lock", description: "Lock the channel for everyone", emoji: "🔒", value: "vc_lock" },
            { label: "Unlock", description: "Unlock the channel for everyone", emoji: "🔓", value: "vc_unlock" },
            { label: "Ghost", description: "Make your channel invisible", emoji: "👻", value: "vc_ghost" },
            { label: "Unghost", description: "Make your channel visible", emoji: "👁️", value: "vc_unghost" },
            { label: "Permit", description: "Permit a user/friend to access", emoji: "✅", value: "vc_permit" },
            { label: "Reject", description: "Disconnect & block a user", emoji: "🚫", value: "vc_reject" },
            { label: "Transfer", description: "Transfer ownership to another user", emoji: "👑", value: "vc_transfer" }
          ])
      );

      await tempChannel.send({
        content: `${member}`,
        embeds: [panelEmbed],
        components: [settingsRow, permissionsRow]
      }).catch(() => {});
    } catch (err) {
      console.error("Error creating temp voice channel:", err);
    }
  }

  // 2. Member leaves temporary voice channel -> Auto delete if empty
  if (oldState.channelId && activeTempVoiceChannels.has(oldState.channelId)) {
    const channel = oldState.channel;
    if (channel && channel.members.size === 0) {
      activeTempVoiceChannels.delete(channel.id);
      tempVoiceOwners.delete(channel.id);
      await channel.delete().catch(() => {});
    }
  }
});

/* =========================
   ANTI-NUKE EVENT LISTENERS
========================= */
client.on("channelDelete", async (channel) => {
  if (!channel.guild) return;
  if (!isModuleEnabled(channel.guild.id, "anti_auto_nuke") && !isModuleEnabled(channel.guild.id, "anti_auto_deletion_roles_channels")) return;

  try {
    const fetchedLogs = await channel.guild.fetchAuditLogs({
      limit: 1,
      type: AuditLogEvent.ChannelDelete
    });
    const entry = fetchedLogs.entries.first();
    if (!entry || !entry.executor) return;

    if (Date.now() - entry.createdTimestamp > 5000) return;

    const count = recordNukeAction(entry.executor.id, "channelDeletes");
    if (count >= NUKE_LIMITS.CHANNEL_DELETE) {
      await punishNukeActors(channel.guild, entry.executor, "Channel Deletions", count);
    }
  } catch (err) {
    console.error("Error inspecting channelDelete audit log:", err);
  }
});

client.on("roleDelete", async (role) => {
  if (!role.guild) return;
  if (!isModuleEnabled(role.guild.id, "anti_auto_nuke") && !isModuleEnabled(role.guild.id, "anti_auto_deletion_roles_channels")) return;

  try {
    const fetchedLogs = await role.guild.fetchAuditLogs({
      limit: 1,
      type: AuditLogEvent.RoleDelete
    });
    const entry = fetchedLogs.entries.first();
    if (!entry || !entry.executor) return;

    if (Date.now() - entry.createdTimestamp > 5000) return;

    const count = recordNukeAction(entry.executor.id, "roleDeletes");
    if (count >= NUKE_LIMITS.ROLE_DELETE) {
      await punishNukeActors(role.guild, entry.executor, "Role Deletions", count);
    }
  } catch (err) {
    console.error("Error inspecting roleDelete audit log:", err);
  }
});

client.on("guildBanAdd", async (ban) => {
  if (!isModuleEnabled(ban.guild.id, "anti_auto_nuke")) return;

  try {
    const fetchedLogs = await ban.guild.fetchAuditLogs({
      limit: 1,
      type: AuditLogEvent.MemberBanAdd
    });
    const entry = fetchedLogs.entries.first();
    if (!entry || !entry.executor) return;

    if (Date.now() - entry.createdTimestamp > 5000) return;

    const count = recordNukeAction(entry.executor.id, "memberBans");
    if (count >= NUKE_LIMITS.MEMBER_BAN) {
      await punishNukeActors(ban.guild, entry.executor, "Mass Member Bans", count);
    }
  } catch (err) {
    console.error("Error inspecting guildBanAdd audit log:", err);
  }
});

   
/* =========================
   AUDIT LOGS: MESSAGE DELETE
========================= */
client.on("messageDelete", async (message) => {
  if (!message.guild || message.author?.bot) return;
  if (MONITORED_CHANNEL_ID && message.channel.id !== MONITORED_CHANNEL_ID) return;

  const cfg = getGuildConfig(message.guild.id);
  const logChannel = cfg.channels.msglog ? message.guild.channels.cache.get(cfg.channels.msglog) : null;
  if (!logChannel) return;

  const content = message.content ? message.content.slice(0, 1000) : "*No text content (Embed or Attachment only)*";
  const attachments = message.attachments.size > 0
    ? message.attachments.map((a) => a.url).join("\n")
    : null;

  const deleteEmbed = new EmbedBuilder()
    .setColor(0xED4245)
    .setAuthor({
      name: message.author?.tag || "Unknown User",
      iconURL: message.author?.displayAvatarURL({ dynamic: true })
    })
    .setTitle("🗑️ Message Deleted")
    .setDescription(
      `**Author:** ${message.author || "Unknown"} (\`${message.author?.id || "N/A"}\`)\n` +
      `**Channel:** ${message.channel} (\`${message.channel.id}\`)\n\n` +
      `**Content:**\n\`\`\`\n${content}\n\`\`\`` +
      (attachments ? `\n**Attachments:**\n${attachments}` : "")
    )
    .setFooter({ text: `Message ID: ${message.id}` })
    .setTimestamp();

  await logChannel.send({ embeds: [deleteEmbed] }).catch(() => {});
});

/* =========================
   AUDIT LOGS: MESSAGE EDIT
========================= */
client.on("messageUpdate", async (oldMessage, newMessage) => {
  if (!newMessage.guild || newMessage.author?.bot) return;
  if (MONITORED_CHANNEL_ID && newMessage.channel.id !== MONITORED_CHANNEL_ID) return;
  if (oldMessage.content === newMessage.content) return;

  const cfg = getGuildConfig(newMessage.guild.id);
  const logChannel = cfg.channels.msglog ? newMessage.guild.channels.cache.get(cfg.channels.msglog) : null;
  if (!logChannel) return;

  const oldText = oldMessage.content ? oldMessage.content.slice(0, 900) : "*Original content uncached*";
  const newText = newMessage.content ? newMessage.content.slice(0, 900) : "*Empty content*";

  const editEmbed = new EmbedBuilder()
    .setColor(0x5865F2)
    .setAuthor({
      name: newMessage.author.tag,
      iconURL: newMessage.author.displayAvatarURL({ dynamic: true })
    })
    .setTitle("✏️ Message Edited")
    .setDescription(
      `**Author:** ${newMessage.author} (\`${newMessage.author.id}\`)\n` +
      `**Channel:** ${newMessage.channel} (\`${newMessage.channel.id}\`)\n` +
      `**Jump to Message:** [Click Here](${newMessage.url})\n\n` +
      `**Before:**\n\`\`\`\n${oldText}\n\`\`\`\n` +
      `**After:**\n\`\`\`\n${newText}\n\`\`\``
    )
    .setFooter({ text: `Message ID: ${newMessage.id}` })
    .setTimestamp();

  await logChannel.send({ embeds: [editEmbed] }).catch(() => {});
});

/* =========================
   LOGIN & MEMORY PURGE
========================= */
const bootToken = process.env.DISCORD_TOKEN;

client.login(bootToken).then(() => {
  delete process.env.DISCORD_TOKEN;
  Object.freeze(process.env);
  console.log("🛡️ [SECURITY] Bot logged in. Token purged from runtime memory.");
}).catch((err) => {
  console.error("Login failed:", err);
});
