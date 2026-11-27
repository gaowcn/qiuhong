'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell, Tray, Menu, nativeImage, safeStorage, powerMonitor, nativeTheme, session } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { IpmsgClient, cleanupReservations } = require('./ipmsg/client');
const P = require('./ipmsg/protocol');
const { atomicJson, atomicJsonSync } = require('./ipmsg/atomic');
const { advanceMessageStatus, failMessageStatus, groupReceiptStatus } = require('./message-state');
const { createGroupFileState, recomputeGroupFile: computeGroupFileState } = require('./file-receipt-state');
const { createGroupReceiptState, recordGroupReceipt, markUnconfirmedReceiptsFailed } = require('./group-receipt-state');
const { runInBatches } = require('./async-batch');

const APP_NAME = '秋鸿';
const APP_SLUG = 'qiuhong';
const APP_VERSION = app.getVersion();

const isDev = process.argv.includes('--dev');
const isScreenshotMode = process.argv.includes('--screenshot');

// 配置与数据目录统一使用 qiuhong；测试时允许 --user-data-dir 覆盖
const hasCustomUserData = process.argv.some((arg) => arg.startsWith('--user-data-dir'));
app.setName(APP_NAME);
// Windows 通知与任务栏分组需要固定的 AppUserModelID
if (process.platform === 'win32') app.setAppUserModelId('com.qiuhong.im');
if (!hasCustomUserData) {
  const dataDir = path.join(app.getPath('appData'), APP_SLUG);
  try {
    fs.mkdirSync(dataDir, { recursive: true });
  } catch (e) {
    // 目录创建失败时由后续读写逻辑提示
  }
  app.setPath('userData', dataDir);
}

const LOG_DIR = path.join(app.getPath('userData'), 'logs');
const LOG_FILE = path.join(LOG_DIR, 'qiuhong.log');
const LOG_MAX_SIZE = 2 * 1024 * 1024;
// 每个备份 2MB，最多 5 个（约 12MB）；超过 7 天的备份自动删除
const LOG_MAX_BACKUPS = 5;
const LOG_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

function rotateLogs() {
  try {
    for (let i = 1; i <= LOG_MAX_BACKUPS; i++) {
      const backup = `${LOG_FILE}.${i}`;
      try {
        if (Date.now() - fs.statSync(backup).mtimeMs > LOG_MAX_AGE) fs.unlinkSync(backup);
      } catch (e) {
        // 不存在的旧日志忽略
      }
    }
    const stat = fs.statSync(LOG_FILE);
    if (stat.size < LOG_MAX_SIZE) return;
    for (let i = LOG_MAX_BACKUPS - 1; i >= 1; i--) {
      try {
        fs.renameSync(`${LOG_FILE}.${i}`, `${LOG_FILE}.${i + 1}`);
      } catch (e) {
        // 不存在的旧日志忽略
      }
    }
    fs.renameSync(LOG_FILE, `${LOG_FILE}.1`);
  } catch (e) {
    // 文件不存在时无需轮转
  }
}

let logCount = 0;
function writeLog(level, args) {
  try {
    if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });
    if (logCount++ === 0 || logCount % 50 === 0) rotateLogs();
    const text = args
      .map((a) => {
        if (typeof a === 'string') return a;
        try {
          return JSON.stringify(a);
        } catch (e) {
          return String(a);
        }
      })
      .join(' ');
    fs.appendFileSync(
      LOG_FILE,
      `${new Date().toISOString()} [${level}] v${APP_VERSION} ${text}\n`,
      'utf8'
    );
  } catch (e) {
    // 日志写入失败不能影响主流程
  }
}

function log(...args) {
  writeLog('INFO', args);
}

function logError(...args) {
  writeLog('ERROR', args);
}

// 旧版本（neiwangtong-mac）数据目录迁移，仅执行一次
function migrateLegacyData() {
  if (hasCustomUserData) return;
  const legacyDir = path.join(app.getPath('appData'), 'neiwangtong-mac');
  const targetDir = app.getPath('userData');
  if (legacyDir === targetDir || !fs.existsSync(legacyDir)) return;
  for (const name of ['config.json', 'history.json', 'groups.json']) {
    const from = path.join(legacyDir, name);
    const to = path.join(targetDir, name);
    // history.json 会被新版改名成 .migrated，说明已经迁移过，不能再次复制造成重复记录
    const exists = fs.existsSync(to) || (name === 'history.json' && fs.existsSync(`${to}.migrated`));
    if (!exists && fs.existsSync(from)) {
      try {
        fs.copyFileSync(from, to);
        log('已迁移旧数据文件', name);
      } catch (e) {
        logError('迁移旧数据失败', name, String(e));
      }
    }
  }
}

process.on('uncaughtException', (err) => {
  logError('uncaughtException', err && err.stack ? err.stack : String(err));
  // 主进程已处于不可恢复状态：先把内存里的联系人/历史/配置尽量落盘，再退出。
  try {
    flushKnownPeers();
  } catch (e) {
    // 落盘失败也要继续退出
  }
  try {
    flushHistorySync();
  } catch (e) {
    // 同上
  }
  // 不使用模态对话框：异常可能发生在启动早期，模态框会阻塞退出并让进程永久卡住
  try {
    app.exit(1);
  } catch (e) {
    process.exit(1);
  }
});

process.on('unhandledRejection', (reason) => {
  logError('unhandledRejection', reason && reason.stack ? reason.stack : String(reason));
});

let mainWindow = null;
let client = null;
let tray = null;
let isQuitting = false;
// Windows 托盘未读闪烁
let trayBaseIcon = null;
let trayAlertIcon = null;
let trayFlashTimer = null;
let trayFlashOn = false;

const gotSingleLock = isScreenshotMode || app.requestSingleInstanceLock();
if (!gotSingleLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (!mainWindow.isVisible()) mainWindow.show();
      mainWindow.focus();
    }
  });
}

const configPath = () => path.join(app.getPath('userData'), 'config.json');
const historyPath = () => path.join(app.getPath('userData'), 'history.json');

function defaultConfig() {
  return {
    userName: os.userInfo().username || 'Mac 用户',
    hostName: os.hostname().replace(/\.local$/, ''),
    deviceName: os.hostname().replace(/\.local$/, ''),
    groupName: '',
    status: '在线',
    port: 2425,
    downloadDir: path.join(app.getPath('downloads'), APP_SLUG),
    autoAccept: false,
    onlyTrusted: false,
    emojiCompat: false,
    closeToTray: true,
    sound: true,
    refreshInterval: 5,
    scanSubnets: '',
    promoPeers: {},
  };
}

let config = null;

// B2：把配置里的主题偏好同步给 nativeTheme（仅 light/dark/system 合法值）
function applyNativeTheme() {
  const t = config && (config.theme === 'light' || config.theme === 'dark') ? config.theme : 'system';
  try {
    nativeTheme.themeSource = t;
  } catch (e) {
    // 部分平台/旧版不支持，忽略
  }
}

function loadConfig() {
  const base = defaultConfig();
  try {
    const raw = fs.readFileSync(configPath(), 'utf8');
    config = { ...base, ...JSON.parse(raw) };
  } catch (e) {
    config = base;
  }
  if (!config.downloadDir) config.downloadDir = base.downloadDir;
  if (!config.promoPeers || typeof config.promoPeers !== 'object') config.promoPeers = {};
  // 旧版默认 1 分钟；未手动改过的配置一次性迁移到新的 5 分钟默认值
  let migrated = false;
  if (config.refreshInterval === 1 && !config.refreshIntervalMigrated) {
    config.refreshInterval = base.refreshInterval;
    migrated = true;
  }
  if (!config.refreshIntervalMigrated) {
    config.refreshIntervalMigrated = true;
    migrated = true;
  }
  if (migrated) saveConfig();
  // 旧版默认下载目录迁移到 qiuhong
  if (config.downloadDir === path.join(app.getPath('downloads'), '内网通')) {
    config.downloadDir = base.downloadDir;
  }
  try {
    fs.mkdirSync(config.downloadDir, { recursive: true });
  } catch (e) {
    // 目录创建失败时保留配置，传输阶段会再次提示
  }
  applyNativeTheme();
  return config;
}

// Windows DPAPI 是否可用。
// macOS 绝对不能调用 safeStorage：Electron 在 macOS 上探活系统钥匙串会弹出授权框
// （要求输入登录密码），用户只是打开设置就被打断。只有用户明确点击
// “存入系统钥匙串”时（security:protectIdentity）才允许访问钥匙串。
let windowsSystemProtection = null;
function getWindowsSystemProtection() {
  if (process.platform === 'darwin') return null;
  if (windowsSystemProtection === null) {
    try {
      windowsSystemProtection = safeStorage.isEncryptionAvailable();
    } catch (e) {
      windowsSystemProtection = false;
    }
  }
  return windowsSystemProtection;
}

function saveConfig(patch = {}) {
  config = { ...config, ...patch };
  try {
    // 原子写：崩溃/断电不会留下半截 config.json 导致下次启动设置全丢
    atomicJsonSync(configPath(), config);
  } catch (e) {
    // 忽略写入失败
  }
  return config;
}

// ---------- 联系人信任记录 ----------
const knownPeersPath = () => path.join(app.getPath('userData'), 'peers.json');
let knownPeers = {};

function loadKnownPeers() {
  try {
    knownPeers = JSON.parse(fs.readFileSync(knownPeersPath(), 'utf8')) || {};
  } catch (e) {
    knownPeers = {};
  }
  pruneKnownPeers();
}

// 联系人记录只增不减会让 peers.json 无限膨胀；按 lastSeen 过期 + 数量上限收敛，
// 同一设备换过 ip:port 的旧记录在 notePeer 里按 deviceId 合并。
const KNOWN_PEERS_MAX = 2000;
const KNOWN_PEERS_TTL = 180 * 24 * 60 * 60 * 1000;

function pruneKnownPeers() {
  const t = Date.now();
  let changed = false;
  for (const [key, rec] of Object.entries(knownPeers)) {
    if (!rec || typeof rec !== 'object') {
      delete knownPeers[key];
      changed = true;
      continue;
    }
    if (rec.lastSeen && t - rec.lastSeen > KNOWN_PEERS_TTL) {
      delete knownPeers[key];
      changed = true;
    }
  }
  const keys = Object.keys(knownPeers);
  if (keys.length > KNOWN_PEERS_MAX) {
    keys.sort((a, b) => (knownPeers[a].lastSeen || 0) - (knownPeers[b].lastSeen || 0));
    for (let i = 0; i < keys.length - KNOWN_PEERS_MAX; i++) {
      delete knownPeers[keys[i]];
      changed = true;
    }
  }
  if (changed) saveKnownPeers();
  return changed;
}

// ---------- 设备级信任记录 ----------
// 白名单模式按 deviceId 判定信任，避免同网段 ARP 顶替 ip:port 后继承“已发过消息”的信任。
// 只有带自签名广告、证明持有对应私钥的设备标识才会写入这里。
const trustedDevicesPath = () => path.join(app.getPath('userData'), 'trusted-devices.json');
let trustedDevices = {};

function loadTrustedDevices() {
  try {
    const raw = JSON.parse(fs.readFileSync(trustedDevicesPath(), 'utf8'));
    trustedDevices = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  } catch (e) {
    trustedDevices = {};
  }
}

function saveTrustedDevices() {
  try {
    atomicJsonSync(trustedDevicesPath(), trustedDevices);
  } catch (e) {
    // 忽略写入失败
  }
}

function trustDevice(deviceId) {
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(String(deviceId || ''))) return false;
  if (trustedDevices[deviceId]) return false;
  trustedDevices[deviceId] = Date.now();
  saveTrustedDevices();
  return true;
}

function isTrustedDevice(deviceId) {
  return !!(deviceId && trustedDevices[deviceId]);
}

// 局域网人数多时，每收到一条 ENTRY 都会更新联系人记录。
// 这里改为延迟合并 + 异步写盘，避免上万联系人时每秒上百次全量同步写阻塞主进程。
let knownPeersTimer = null;
let knownPeersSaving = false;
let knownPeersPending = false;

function writeKnownPeers() {
  if (knownPeersSaving) {
    knownPeersPending = true;
    return;
  }
  knownPeersSaving = true;
  atomicJson(knownPeersPath(), knownPeers)
    .catch(() => {})
    .finally(() => {
      knownPeersSaving = false;
      if (knownPeersPending) {
        knownPeersPending = false;
        writeKnownPeers();
      }
    });
}

function saveKnownPeers() {
  if (knownPeersTimer) return;
  knownPeersTimer = setTimeout(() => {
    knownPeersTimer = null;
    writeKnownPeers();
  }, 2000);
}

// 退出前把尚未落盘的修改同步写入
function flushKnownPeers() {
  if (knownPeersTimer) {
    clearTimeout(knownPeersTimer);
    knownPeersTimer = null;
  }
  try {
    atomicJsonSync(knownPeersPath(), knownPeers);
  } catch (e) {
    // 忽略写入失败
  }
}

// 记录联系人首次出现，返回是否为首次见到
function notePeer(peer) {
  const rec = knownPeers[peer.key];
  if (rec) {
    rec.name = peer.name;
    rec.lastSeen = Date.now();
    if (peer.deviceId) rec.deviceId = peer.deviceId;
    saveKnownPeers();
    return false;
  }
  // 同一设备换过 ip:port：删掉旧键，避免同一个联系人留下多条历史记录
  if (peer.deviceId) {
    for (const key of Object.keys(knownPeers)) {
      if (key !== peer.key && knownPeers[key] && knownPeers[key].deviceId === peer.deviceId) {
        delete knownPeers[key];
      }
    }
  }
  knownPeers[peer.key] = {
    name: peer.name,
    userName: peer.userName,
    hostName: peer.hostName,
    deviceId: peer.deviceId || '',
    firstSeen: Date.now(),
    lastSeen: Date.now(),
    sentTo: false,
  };
  saveKnownPeers();
  return true;
}

// 本次运行内首次出现的联系人（用于界面上的“新”标记）
const newPeersThisRun = new Set();

// 主动给对方发过消息，视为信任（白名单模式下才允许接收其文件）
function markTrusted(peerKey) {
  const peer = client && client.peers ? client.peers.get(peerKey) : null;
  // 已验证的设备身份优先：换 IP/端口后信任仍然有效；旧 ip:port 记录保留作兼容回退
  if (peer && peer.securitySigned && peer.deviceId) trustDevice(peer.deviceId);
  if (!knownPeers[peerKey]) knownPeers[peerKey] = { firstSeen: Date.now() };
  if (!knownPeers[peerKey].sentTo) {
    knownPeers[peerKey].sentTo = true;
    saveKnownPeers();
  }
}

// 旧版本按 ip:port 记录信任；对端上线且带自签名身份时迁移为设备级信任。
function migrateLegacyTrust(peer) {
  if (!peer || !peer.securitySigned || !peer.deviceId) return;
  const rec = knownPeers[peer.key];
  if (!rec || !rec.sentTo || isTrustedDevice(peer.deviceId)) return;
  if (trustDevice(peer.deviceId)) log('已迁移联系人信任到设备身份', peer.key, peer.deviceId);
}

function isTrustedSender(msg) {
  const peer = msg.peer || {};
  const known = peer.securitySigned ? peer.deviceId : '';
  if (known) return isTrustedDevice(known);
  const rec = knownPeers[msg.peerKey];
  return !!(rec && rec.sentTo);
}

// ---------- 表情兼容：把 emoji 替换成纯文字，避免不支持 UTF-8 表情的客户端乱码 ----------
const EMOJI_FALLBACK = {
  '😀': ':)',
  '😁': '^_^',
  '😂': ':D',
  '🤣': 'XD',
  '😊': ':)',
  '😍': '(♥)',
  '😘': '^3^',
  '🤔': '?',
  '😎': 'B)',
  '😭': 'T_T',
  '😡': '>:( ',
  '👍': '[赞]',
  '👏': '[鼓掌]',
  '🙏': '[谢谢]',
  '💪': '[加油]',
  '🎉': '[庆祝]',
  '🔥': '[火]',
  '❤️': '<3',
  '🌟': '[星]',
  '☕': '[咖啡]',
  '🌹': '[玫瑰]',
  '🍀': '[幸运]',
  '😅': "^^'",
  '😴': 'zzZ',
  '🤝': '[握手]',
  '👌': 'OK',
  '🙌': '[万岁]',
  '💡': '[点子]',
  '📌': '[重点]',
  '✅': '[对]',
  '❌': '[错]',
  '⏰': '[时间]',
};

function applyEmojiCompat(text) {
  if (!config.emojiCompat || !text) return text;
  let out = String(text);
  for (const [emoji, alt] of Object.entries(EMOJI_FALLBACK)) {
    if (out.indexOf(emoji) !== -1) out = out.split(emoji).join(alt);
  }
  // 未收录的表情统一去掉，避免对方显示成乱码
  out = out.replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}]/gu, '');
  // 清理残留的变体选择符与零宽连接符
  out = out.replace(/[\uFE0F\u200D]/g, '');
  return out;
}

// ---------- 聊天记录 ----------
// 历史按联系人/群分文件存放，避免 500 人局域网时单文件数百 MB、每次全量重写卡死主进程。
// 内存结构保持 { peers, groups, unread, unreadGroups } 不变，渲染层与 bootstrap 零改动。
let history = null;
const GLOBAL_HISTORY_LIMIT = 20000;
const PER_PEER_HISTORY_LIMIT = 2000;

const historyDir = () => path.join(app.getPath('userData'), 'history');
const historyHash = (value) => crypto.createHash('sha1').update(String(value)).digest('hex');
const historyFileOf = (kind, id) => path.join(historyDir(), `${kind}-${historyHash(id)}.json`);
const historyMetaFile = () => path.join(historyDir(), 'meta.json');

let historyDirtyPeers = new Set();
let historyDirtyGroups = new Set();
let historyDirtyMeta = false;
let historyInFlight = { peers: new Set(), groups: new Set(), meta: false };

function markHistoryPeer(peerKey) {
  if (peerKey) historyDirtyPeers.add(peerKey);
}
function markHistoryGroup(groupId) {
  if (groupId) historyDirtyGroups.add(groupId);
}
function markHistoryMeta() {
  historyDirtyMeta = true;
}

function loadHistory() {
  history = { peers: {}, groups: {}, unread: {}, unreadGroups: {} };
  const dir = historyDir();
  let migrated = false;
  try {
    if (fs.existsSync(dir)) {
      for (const name of fs.readdirSync(dir)) {
        if (!name.endsWith('.json')) continue;
        const full = path.join(dir, name);
        let data;
        try {
          data = JSON.parse(fs.readFileSync(full, 'utf8'));
        } catch (e) {
          continue;
        }
        if (name === 'meta.json') {
          if (data && typeof data === 'object') {
            if (data.unread && typeof data.unread === 'object') history.unread = data.unread;
            if (data.unreadGroups && typeof data.unreadGroups === 'object') {
              history.unreadGroups = data.unreadGroups;
            }
          }
        } else if (name.startsWith('peer-') && data && data.peerKey) {
          history.peers[data.peerKey] = Array.isArray(data.entries) ? data.entries : [];
        } else if (name.startsWith('group-') && data && data.groupId) {
          history.groups[data.groupId] = Array.isArray(data.entries) ? data.entries : [];
        }
      }
    }
  } catch (e) {
    logError('加载分文件历史失败', String(e));
  }

  // 旧版单文件 history.json：读入内存后改名 .migrated，之后不再重复迁移
  const legacy = historyPath();
  if (fs.existsSync(legacy)) {
    try {
      const old = JSON.parse(fs.readFileSync(legacy, 'utf8')) || {};
      if (old.peers && typeof old.peers === 'object') {
        for (const [key, list] of Object.entries(old.peers)) {
          if (!Array.isArray(list)) continue;
          history.peers[key] = (history.peers[key] || []).concat(list);
        }
      }
      if (old.groups && typeof old.groups === 'object') {
        for (const [id, list] of Object.entries(old.groups)) {
          if (!Array.isArray(list)) continue;
          history.groups[id] = (history.groups[id] || []).concat(list);
        }
      }
      if (old.unread && typeof old.unread === 'object') {
        for (const [key, n] of Object.entries(old.unread)) {
          history.unread[key] = (history.unread[key] || 0) + (Number(n) || 0);
        }
      }
      if (old.unreadGroups && typeof old.unreadGroups === 'object') {
        for (const [id, n] of Object.entries(old.unreadGroups)) {
          history.unreadGroups[id] = (history.unreadGroups[id] || 0) + (Number(n) || 0);
        }
      }
      migrated = true;
      log('已读取旧版 history.json，将迁移为分文件历史');
    } catch (e) {
      logError('读取旧版历史失败', String(e));
    }
    try {
      fs.renameSync(legacy, `${legacy}.migrated`);
    } catch (e) {
      // 改名失败时保留原文件，下次启动会再次尝试
    }
  }
  if (migrated) {
    for (const key of Object.keys(history.peers)) markHistoryPeer(key);
    for (const id of Object.keys(history.groups)) markHistoryGroup(id);
    markHistoryMeta();
    saveHistory();
  }
  if (!history.peers) history.peers = {};
  if (!history.unread) history.unread = {};
  if (!history.groups) history.groups = {};
  if (!history.unreadGroups) history.unreadGroups = {};
  return history;
}

let saveTimer = null;
let historySaving = false;
let historySavePending = false;
// 允许 shell:openPath / showItem 打开的本地路径缓存（下载目录 + 历史里的文件路径）
let localPathCache = null;

async function writeHistoryFile() {
  // 退出流程由 before-quit 同步落盘，这里不再抢写，避免半截文件
  if (isQuitting) return;
  if (historySaving) {
    historySavePending = true;
    return;
  }
  historySaving = true;
  const peers = Array.from(historyDirtyPeers);
  const groups = Array.from(historyDirtyGroups);
  const writeMeta = historyDirtyMeta;
  historyDirtyPeers.clear();
  historyDirtyGroups.clear();
  historyDirtyMeta = false;
  historyInFlight = {
    peers: new Set(peers),
    groups: new Set(groups),
    meta: writeMeta,
  };
  try {
    await fs.promises.mkdir(historyDir(), { recursive: true });
    const tasks = [];
    for (const key of peers) {
      tasks.push(atomicJson(historyFileOf('peer', key), { peerKey: key, entries: history.peers[key] || [] }));
    }
    for (const id of groups) {
      tasks.push(atomicJson(historyFileOf('group', id), { groupId: id, entries: history.groups[id] || [] }));
    }
    if (writeMeta) {
      tasks.push(
        atomicJson(historyMetaFile(), { unread: history.unread, unreadGroups: history.unreadGroups })
      );
    }
    await Promise.all(tasks);
  } catch (e) {
    // 写入失败时把这一批重新标脏，下一轮继续写，避免静默丢记录
    for (const key of peers) historyDirtyPeers.add(key);
    for (const id of groups) historyDirtyGroups.add(id);
    if (writeMeta) historyDirtyMeta = true;
  } finally {
    historySaving = false;
    historyInFlight = { peers: new Set(), groups: new Set(), meta: false };
    if (historySavePending || historyDirtyPeers.size || historyDirtyGroups.size || historyDirtyMeta) {
      historySavePending = false;
      writeHistoryFile();
    }
  }
}

function saveHistory() {
  localPathCache = null;
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    writeHistoryFile();
  }, 400);
}

// 退出前把脏数据与正在写的批次同步落盘（原子写），避免最后一批消息丢失
function flushHistorySync() {
  if (!history) return;
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  try {
    fs.mkdirSync(historyDir(), { recursive: true });
  } catch (e) {
    return;
  }
  const peers = new Set([...historyDirtyPeers, ...historyInFlight.peers]);
  const groups = new Set([...historyDirtyGroups, ...historyInFlight.groups]);
  const writeMeta = historyDirtyMeta || historyInFlight.meta;
  for (const key of peers) {
    try {
      atomicJsonSync(historyFileOf('peer', key), { peerKey: key, entries: history.peers[key] || [] });
    } catch (e) {
      /* ignore */
    }
  }
  for (const id of groups) {
    try {
      atomicJsonSync(historyFileOf('group', id), { groupId: id, entries: history.groups[id] || [] });
    } catch (e) {
      /* ignore */
    }
  }
  if (writeMeta) {
    try {
      atomicJsonSync(historyMetaFile(), { unread: history.unread, unreadGroups: history.unreadGroups });
    } catch (e) {
      /* ignore */
    }
  }
}


// shell:openPath / showItem 只允许打开下载目录内的文件，或历史记录里出现过的文件路径。
// 这样不会影响「打开 / 在文件夹中显示」功能，同时挡住渲染层被利用去拉起任意系统路径。
function allowedLocalPath(target) {
  if (!target) return false;
  let p;
  try {
    p = path.resolve(String(target));
  } catch (e) {
    return false;
  }
  const dir = config.downloadDir ? path.resolve(config.downloadDir) : '';
  if (dir && (p === dir || p.startsWith(dir + path.sep))) return true;
  if (!localPathCache) {
    const set = new Set();
    const collect = (list) => {
      for (const entry of list || []) {
        for (const f of entry.files || []) {
          if (!f || !f.path) continue;
          try {
            set.add(path.resolve(f.path));
          } catch (e) {
            // 忽略非法路径
          }
        }
      }
    };
    Object.values(history.peers || {}).forEach(collect);
    Object.values(history.groups || {}).forEach(collect);
    localPathCache = set;
  }
  return localPathCache.has(p);
}

// 全局条数上限：单联系人 2000 条之外，再限制所有会话总和，避免长期运行无界增长
function totalHistoryEntries() {
  let total = 0;
  for (const list of Object.values(history.peers || {})) total += list.length;
  for (const list of Object.values(history.groups || {})) total += list.length;
  return total;
}

function trimGlobalHistory() {
  let total = totalHistoryEntries();
  while (total > GLOBAL_HISTORY_LIMIT) {
    let best = null;
    for (const [key, list] of Object.entries(history.peers)) {
      if (!list || !list.length) continue;
      const time = list[0].time || 0;
      if (!best || time < best.time) best = { kind: 'peer', key, time, list };
    }
    for (const [id, list] of Object.entries(history.groups)) {
      if (!list || !list.length) continue;
      const time = list[0].time || 0;
      if (!best || time < best.time) best = { kind: 'group', key: id, time, list };
    }
    if (!best) break;
    const remove = Math.min(best.list.length, Math.max(1, total - GLOBAL_HISTORY_LIMIT));
    best.list.splice(0, remove);
    total -= remove;
    if (best.kind === 'peer') markHistoryPeer(best.key);
    else markHistoryGroup(best.key);
  }
}

// 合并两份消息列表（同一设备换 IP 时把旧会话迁到新键），按 id 去重后按时间排序
function mergeHistoryEntries(a = [], b = []) {
  const seen = new Set();
  const out = [];
  for (const entry of [...a, ...b]) {
    if (!entry) continue;
    if (entry.id && seen.has(entry.id)) continue;
    if (entry.id) seen.add(entry.id);
    out.push(entry);
  }
  out.sort((x, y) => (x.time || 0) - (y.time || 0));
  return out;
}

function pushHistory(peerKey, entry) {
  if (!history.peers[peerKey]) history.peers[peerKey] = [];
  history.peers[peerKey].push(entry);
  if (history.peers[peerKey].length > PER_PEER_HISTORY_LIMIT) {
    history.peers[peerKey].splice(0, 500);
  }
  trimGlobalHistory();
  markHistoryPeer(peerKey);
  saveHistory();
}

// 文件被对方拒绝后，送达/已读回执不能把状态降级回去。
// 回执只对应我方发出的消息，必须限定方向，避免撞上同包号的入站消息。
function findHistoryEntry(peerKey, packetNo) {
  const list = history.peers[peerKey];
  if (!list) return null;
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].dir === 'out' && list[i].packetNo === packetNo) return list[i];
  }
  return null;
}

function updateHistoryEntry(peerKey, packetNo, patch) {
  const list = history.peers[peerKey];
  if (!list) return;
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].dir === 'out' && list[i].packetNo === packetNo) {
      Object.assign(list[i], patch);
      break;
    }
  }
  markHistoryPeer(peerKey);
  saveHistory();
}

// ---------- 群聊 ----------
let groups = [];
// 群消息是逐个成员单独加密发送的，成员过多会触顶加密载荷上限并放大回执开销
const MAX_GROUP_MEMBERS = P.MAX_GROUP_MEMBERS;
const incomingGroupPackets = new Map(); // `${peerKey}:${packetNo}` -> groupId
const outgoingGroupPackets = new Map(); // `${peerKey}:${packetNo}` -> { groupId, entryId, key }
const pendingAckTimers = new Map(); // `${peerKey}:${packetNo}` -> Timeout，超时未收到回执则标记发送失败
const groupReceiptStates = new Map(); // entryId -> { expected/delivered/read/memberResults/timer }
const ACK_TIMEOUT_MS = 15000;
// 对方已经下线时的统一提示：区分“已下线”与“在线但没回执”，
// 避免用户看到与实际不符的“未收到对方确认”。
const PEER_OFFLINE_TEXT = '对方已下线，消息无法发送';
const PEER_OFFLINE_FILE = '对方已下线，文件无法发送';

// 对端下线时，把该联系人下所有“已发出但还没收到回执”的消息立刻判失败，
// 文案直接说明对方已下线，而不是等 ACK 超时后的“未收到对方确认”。
function failPendingMessagesForOffline(peerKey) {
  if (!peerKey) return 0;
  const prefix = `${peerKey}:`;
  let failed = 0;
  for (const [key, timer] of Array.from(pendingAckTimers.entries())) {
    if (!key.startsWith(prefix)) continue;
    clearTimeout(timer);
    pendingAckTimers.delete(key);
    const packetNo = Number(key.slice(prefix.length));
    const list = history.peers[peerKey] || [];
    const target = list.find((m) => m.dir === 'out' && m.packetNo === packetNo);
    if (!target || (target.status !== 'sent' && target.status !== 'delivered')) continue;
    target.status = 'failed';
    target.failReason = PEER_OFFLINE_TEXT;
    markHistoryPeer(peerKey);
    saveHistory();
    sendToRenderer('message:status', {
      peerKey,
      packetNo,
      status: 'failed',
      reason: PEER_OFFLINE_TEXT,
    });
    failed++;
  }
  return failed;
}

function clearAckTimer(peerKey, packetNo) {
  const key = `${peerKey}:${packetNo}`;
  const timer = pendingAckTimers.get(key);
  if (timer) {
    clearTimeout(timer);
    pendingAckTimers.delete(key);
  }
}

// 消息 id：微秒时间戳-进程随机串-序列-方向。
// 时间戳保证本机内递增，随机串避免重启后与历史 id 撞号，序列防御同微秒重复，方向便于排查。
const NODE_TOKEN = crypto.randomBytes(8).toString('hex');
let lastMicros = 0;
let entrySeq = 0;
function newEntryId(dir) {
  lastMicros = Math.max(Date.now() * 1000, lastMicros + 1);
  entrySeq = (entrySeq + 1) % 0x1000000;
  const seq = entrySeq.toString(36).padStart(5, '0');
  return `${lastMicros}-${NODE_TOKEN}-${seq}-${dir === 'in' ? 'i' : 'o'}`;
}

function buildFailedEntry(text, reason) {
  const time = Date.now();
  return {
    id: newEntryId('out'),
    packetNo: null,
    dir: 'out',
    text: text || '',
    time,
    status: 'failed',
    failReason: reason || '发送失败',
    error: reason || '发送失败',
    files: [],
  };
}

// 长期运行下这些索引只增不减，统一做个上限保护
function trimMap(map, max) {
  if (map.size <= max) return;
  for (const k of map.keys()) {
    if (map.size <= max) break;
    map.delete(k);
  }
}

function groupsPath() {
  return path.join(app.getPath('userData'), 'groups.json');
}

function loadGroups() {
  try {
    const raw = JSON.parse(fs.readFileSync(groupsPath(), 'utf8'));
    groups = Array.isArray(raw) ? raw : [];
  } catch (e) {
    groups = [];
  }
  migrateGroupMembers();
  migrateGroupMemberIds();
}

function validStableId(value) {
  return /^[A-Za-z0-9_-]{16,64}$/.test(String(value || ''));
}

// memberIds 与 members 逐位对齐；旧数据没有该字段时补空串，不影响旧的「账号@昵称」匹配。
function migrateGroupMemberIds() {
  let changed = false;
  for (const g of groups) {
    if (!Array.isArray(g.members)) g.members = [];
    const prev = Array.isArray(g.memberIds) ? g.memberIds : null;
    const next = g.members.map((_, i) => (prev && validStableId(prev[i]) ? prev[i] : ''));
    if (!prev || next.length !== prev.length || next.some((v, i) => v !== prev[i])) {
      g.memberIds = next;
      changed = true;
    }
  }
  if (changed) saveGroups();
}

// 旧版本把「昵称@设备名」写进群成员表，与线上身份「账号@昵称」不一致，导致在线人数为 0。
// 这里把属于本机的旧格式条目统一替换成正确格式；对端旧条目会在对方升级后随群消息自动补齐。
function migrateGroupMembers() {
  const own = selfIdentity();
  const legacy = new Set(
    [
      `${config.userName || ''}@${config.hostName || ''}`,
      `${config.userName || ''}@${config.deviceName || ''}`,
    ].filter((k) => k !== '@' && k !== own)
  );
  if (!legacy.size) return;
  let changed = false;
  for (const g of groups) {
    if (!Array.isArray(g.members)) continue;
    const next = Array.from(new Set(g.members.map((m) => (legacy.has(m) ? own : m))));
    if (next.length !== g.members.length || next.some((m, i) => m !== g.members[i])) {
      g.members = next;
      changed = true;
    }
  }
  if (changed) saveGroups();
}

function saveGroups() {
  try {
    fs.writeFileSync(groupsPath(), JSON.stringify(groups, null, 2), 'utf8');
  } catch (e) {
    // 忽略写入失败
  }
}

function identityOf(peer) {
  return `${peer.userName || ''}@${peer.hostName || ''}`;
}

function selfIdentity() {
  // 与线上身份格式保持一致：系统账号@昵称（client 发送时的 userName@hostName）
  return `${os.userInfo().username || ''}@${config.userName || ''}`;
}

// 群规模：秋鸿之间首次/名单变化时发全量 GX，之后只带 id + 名单版本，避免每条消息重复数百成员。
// 旧客户端（内网通等）没有版本概念，始终发全量；每 10 分钟再做一次全量同步，兜底新成员。
const GROUP_FULL_SYNC_MS = 10 * 60 * 1000;
const groupSyncState = new Map(); // `${groupId}:${peerKey}` -> {version, at}

function groupMetaForPeer(group, meta, peer) {
  if (!peer || peer.app !== 'qiuhong') {
    // 旧客户端不识别 ids：不要把它们不需要的设备标识跟着全量名单一起广播出去
    return { ...meta, ids: [], slim: false };
  }
  const key = `${group.id}:${peer.key}`;
  const prev = groupSyncState.get(key);
  const nowTs = Date.now();
  const slim = !!(prev && prev.version === meta.version && nowTs - prev.at < GROUP_FULL_SYNC_MS);
  if (!slim) groupSyncState.set(key, { version: meta.version, at: nowTs });
  if (groupSyncState.size > 1000) {
    const first = groupSyncState.keys().next();
    if (!first.done) groupSyncState.delete(first.value);
  }
  return { ...meta, slim };
}

// 发送群消息时使用的元数据：成员表里的自己始终用当前昵称，避免改名后对端找不到发送者。
function groupMetaOf(group) {
  const members = Array.isArray(group.members) ? group.members.slice() : [];
  const ids = Array.isArray(group.memberIds) ? group.memberIds.slice() : [];
  while (ids.length < members.length) ids.push('');
  const own = selfIdentity();
  const accountPrefix = `${os.userInfo().username || ''}@`;
  let ownIdx = members.indexOf(own);
  if (ownIdx === -1) {
    ownIdx = members.findIndex(
      (m) => String(m).startsWith(accountPrefix) || String(m) === own
    );
  }
  const ownDevice =
    client && client.security && client.security.localInfo
      ? (client.security.localInfo() || {}).deviceId || ''
      : '';
  if (ownIdx === -1) {
    members.push(own);
    ids.push(validStableId(ownDevice) ? ownDevice : '');
  } else {
    members[ownIdx] = own;
    if (!validStableId(ids[ownIdx]) && validStableId(ownDevice)) ids[ownIdx] = ownDevice;
  }
  return { id: group.id, name: group.name, members, ids, version: P.groupRosterVersion(members, ids) };
}

// 稳定设备 id 优先，未知时回退旧的「账号@昵称」；两者任一命中即视为群成员。
function resolveGroupPeers(group) {
  if (!client || !group) return [];
  const legacy = new Set(group.members || []);
  const ids = new Set((group.memberIds || []).filter(validStableId));
  return client.getPeers().filter((p) => {
    if (p.securitySigned && validStableId(p.deviceId) && ids.has(p.deviceId)) return true;
    return legacy.has(identityOf(p));
  });
}

// 群文件是逐成员单独加密发送的，发送前按最坏情况估算一次载荷，避免触顶后每个成员都失败
const MAX_GROUP_FILE_COUNT = 200;
const MAX_GROUP_FILE_PAYLOAD = 36 * 1024;
function groupFilePayloadError(files, relativeNames, caption) {
  if (files.length > MAX_GROUP_FILE_COUNT) {
    return `文件数量过多（${files.length} 个），请分批发送`;
  }
  let bytes = Buffer.byteLength(String(caption || ''), 'utf8') + 512;
  for (const p of files) {
    const name = (relativeNames && relativeNames[p]) || path.basename(p);
    bytes += Buffer.byteLength(String(name), 'utf8') + 96;
  }
  if (bytes > MAX_GROUP_FILE_PAYLOAD) {
    return '文件数量或文件名过长，单个群消息载荷超过限制，请分批发送';
  }
  return '';
}

function groupSecuritySummary(results) {
  return {
    total: results.length,
    encryptedCount: results.filter((r) => r.status === 'sent' && r.encrypted).length,
    plainCount: results.filter((r) => r.status === 'sent' && !r.encrypted).length,
    blockedCount: results.filter((r) => r.status === 'blocked').length,
    failedCount: results.filter((r) => r.status === 'failed').length,
  };
}

// 收到群消息时按报文里的群信息补齐/更新本地群。
// 远端只能补充成员，不能改写本地群 id/名称；成员总数有硬上限，避免被无限注入。
const MAX_REMOTE_GROUP_MEMBERS = P.MAX_GROUP_MEMBERS;

function alignGroupIds(group) {
  const members = Array.isArray(group.members) ? group.members : [];
  const prev = Array.isArray(group.memberIds) ? group.memberIds : [];
  group.members = members;
  group.memberIds = members.map((_, i) => (validStableId(prev[i]) ? prev[i] : ''));
}

function addGroupMember(group, member, stableId) {
  const idx = group.members.indexOf(member);
  if (idx !== -1) {
    if (!group.memberIds[idx] && validStableId(stableId)) group.memberIds[idx] = stableId;
    return true;
  }
  if (group.members.length >= MAX_REMOTE_GROUP_MEMBERS) return false;
  group.members.push(member);
  group.memberIds.push(validStableId(stableId) ? stableId : '');
  return true;
}

function upsertGroup(info) {
  if (!info || !info.id) return null;
  let group = groups.find((g) => g.id === info.id);
  if (!group) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(String(info.id))) return null;
    group = {
      id: info.id,
      name: String(info.name || '群聊').slice(0, 64) || '群聊',
      members: [],
      memberIds: [],
      createdAt: Date.now(),
    };
    groups.push(group);
  }
  // 本地已有群：名称与 id 一律以本地为准，远端只允许补充成员
  alignGroupIds(group);
  // 精简 GX 只带名单版本：记录对端最近一次声明的版本，便于排查名单是否需要重新同步
  if (info.version) group.version = String(info.version).slice(0, 64);
  const members = Array.isArray(info.members) ? info.members : [];
  const ids = Array.isArray(info.ids) ? info.ids : [];
  members.forEach((m, i) => {
    if (m) addGroupMember(group, String(m), ids[i]);
  });
  saveGroups();
  if (!history.groups[group.id]) history.groups[group.id] = [];
  return group;
}

// 远端群消息发送者必须能对应到成员列表，否则直接忽略，避免靠猜群 id 注入消息/成员。
function groupHasSender(info, peer, existing) {
  const ident = identityOf(peer || {});
  const stable = peer && peer.securitySigned && validStableId(peer.deviceId) ? peer.deviceId : '';
  const infoMembers = Array.isArray(info.members) ? info.members : [];
  const infoIds = Array.isArray(info.ids) ? info.ids : [];
  if (infoMembers.includes(ident) || (stable && infoIds.includes(stable))) return true;
  if (!existing) return false;
  // 成员改名后本地旧身份仍在群成员里，允许继续接收；同账号不同昵称视为同一人
  if ((existing.members || []).includes(ident)) return true;
  if (stable && (existing.memberIds || []).includes(stable)) return true;
  const accountPrefix = ident.includes('@') ? `${ident.split('@')[0]}@` : '';
  return (
    accountPrefix.length > 1 &&
    (existing.members || []).some((m) => String(m).startsWith(accountPrefix))
  );
}

function handleGroupMessage(msg) {
  const info = msg.group || {};
  const existing = groups.find((g) => g.id === info.id);
  if (!groupHasSender(info, msg.peer || {}, existing)) return;
  const group = upsertGroup(info);
  if (!group) return;
  const chatKey = `g:${group.id}`;
  const entry = {
    id: newEntryId('in'),
    packetNo: msg.packetNo,
    dir: 'in',
    text: msg.text,
    time: msg.time,
    status: 'received',
    encrypted: !!msg.encrypted,
    securityState: msg.securityState || 'plain',
    senderName: msg.peer.userName,
    senderKey: msg.peerKey,
    requiresRead: !!msg.requiresRead,
    files: msg.files.map((f) => ({
      id: f.id,
      name: f.name,
      size: f.size,
      folder: String(f.name || '').includes('/') ? String(f.name).split('/')[0] : '',
      transferId: f.transferId || '',
      status: f.status,
      progress: 0,
      dir: !!f.dir,
    })),
  };
  const list = history.groups[group.id];
  list.push(entry);
  if (list.length > PER_PEER_HISTORY_LIMIT) list.splice(0, 500);
  trimGlobalHistory();
  history.unreadGroups[group.id] = (history.unreadGroups[group.id] || 0) + 1;
  incomingGroupPackets.set(`${msg.peerKey}:${msg.packetNo}`, group.id);
  trimMap(incomingGroupPackets, 2000);
  markHistoryGroup(group.id);
  markHistoryMeta();
  saveHistory();
  sendToRenderer('message:new', {
    chatKey,
    peerKey: msg.peerKey,
    peer: msg.peer,
    group,
    message: entry,
    unread: history.unreadGroups[group.id],
  });

  updateUnreadIndicators();
}

// 群消息送达/已读按成员聚合。Set 保证同一成员的多个包号/重复回执只计一次。
function groupReceiptStateFor(entry, expectedPeers) {
  let state = groupReceiptStates.get(entry.id);
  if (!state) {
    state = createGroupReceiptState();
    groupReceiptStates.set(entry.id, state);
  }
  for (const key of expectedPeers || []) state.expected.add(key);
  return state;
}

function removeGroupPacketsForEntry(entryId) {
  for (const [key, meta] of outgoingGroupPackets) {
    if (meta && meta.entryId === entryId) outgoingGroupPackets.delete(key);
  }
}

function groupStatusPayload(entry, groupId) {
  return {
    groupId,
    entryId: entry.id,
    status: entry.status,
    deliveredCount: entry.deliveredCount || 0,
    readCount: entry.readCount || 0,
    groupTotal: entry.groupTotal || 0,
    memberResults: entry.memberResults || [],
  };
}

function scheduleGroupReceiptTimeout(entry, groupId) {
  const state = groupReceiptStateFor(entry);
  if (state.timer) clearTimeout(state.timer);
  state.timer = setTimeout(() => {
    const current = groupReceiptStates.get(entry.id);
    if (!current) return;
    current.timer = null;
    markUnconfirmedReceiptsFailed(current, entry.memberResults);
    if (!current.delivered.size) {
      failMessageStatus(entry, 'failed');
      entry.failReason = '群消息发送失败：未收到成员确认';
    } else {
      entry.status = groupReceiptStatus(entry.groupTotal, current.delivered.size, current.read.size);
    }
    // 超时后这些包号不再等待回执；清掉映射，避免群发长期运行时无限增长。
    removeGroupPacketsForEntry(entry.id);
    groupReceiptStates.delete(entry.id);
    markHistoryGroup(groupId);
    saveHistory();
    sendToRenderer('group:status', groupStatusPayload(entry, groupId));
  }, ACK_TIMEOUT_MS);
  if (state.timer.unref) state.timer.unref();
}

function beginGroupReceipt(entry, groupId, deliveries) {
  const state = groupReceiptStateFor(entry, deliveries.map((d) => d.peerKey));
  entry.groupTotal = deliveries.length;
  entry.deliveredCount = 0;
  entry.readCount = 0;
  scheduleGroupReceiptTimeout(entry, groupId);
  return state;
}

function bumpGroupEntry(meta, kind, peerKey) {
  const list = history.groups[meta.groupId];
  if (!list || !peerKey) return;
  const entry = list.find((m) => m.id === meta.entryId);
  if (!entry) return;
  const state = groupReceiptStateFor(entry);
  recordGroupReceipt(state, peerKey, kind);
  const result = (entry.memberResults || []).find((m) => m.peerKey === peerKey);
  if (result && state.read.has(peerKey)) {
    result.status = 'read';
    delete result.error;
  } else if (result && state.delivered.has(peerKey)) {
    result.status = 'delivered';
    delete result.error;
  }
  entry.deliveredCount = state.delivered.size;
  entry.readCount = state.read.size;
  const nextStatus = groupReceiptStatus(entry.groupTotal, entry.deliveredCount, entry.readCount);
  if (nextStatus === 'read') advanceMessageStatus(entry, 'read');
  else if (nextStatus === 'delivered') advanceMessageStatus(entry, 'delivered');
  else if (entry.status !== 'read' && entry.status !== 'delivered') entry.status = 'sending';
  if (entry.status === 'read') {
    if (state.timer) clearTimeout(state.timer);
    state.timer = null;
    removeGroupPacketsForEntry(entry.id);
    groupReceiptStates.delete(entry.id);
  } else if (entry.status === 'delivered') {
    if (state.timer) clearTimeout(state.timer);
    state.timer = null;
  }
  markHistoryGroup(meta.groupId);
  saveHistory();
  sendToRenderer('group:status', groupStatusPayload(entry, meta.groupId));
}

// ---------- 未读提醒 ----------
// 不再使用系统通知与系统提示音：提示音由渲染层统一播放，
// 这里只负责托盘未读数字（macOS 菜单栏）和任务栏闪烁（Windows）。
function unreadTotal() {
  if (!history) return 0;
  let total = 0;
  for (const n of Object.values(history.unread || {})) total += Number(n) || 0;
  for (const n of Object.values(history.unreadGroups || {})) total += Number(n) || 0;
  return total;
}

function stopTrayFlash() {
  if (trayFlashTimer) {
    clearInterval(trayFlashTimer);
    trayFlashTimer = null;
  }
  trayFlashOn = false;
  if (tray && trayBaseIcon) {
    try {
      tray.setImage(trayBaseIcon);
    } catch (e) {
      // ignore
    }
  }
}

function startTrayFlash() {
  if (trayFlashTimer || !tray || !trayBaseIcon || !trayAlertIcon) return;
  trayFlashTimer = setInterval(() => {
    if (!tray) return stopTrayFlash();
    trayFlashOn = !trayFlashOn;
    try {
      tray.setImage(trayFlashOn ? trayAlertIcon : trayBaseIcon);
    } catch (e) {
      stopTrayFlash();
    }
  }, 550);
}

function updateUnreadIndicators() {
  const total = unreadTotal();
  if (process.platform === 'darwin') {
    if (!tray) return;
    try {
      // 菜单栏图标右侧显示未读数；0 时恢复为无标题
      tray.setTitle(total > 0 ? ` ${total}` : '');
      tray.setToolTip(total > 0 ? `${APP_NAME} · ${total} 条未读` : `${APP_NAME} v${APP_VERSION}`);
    } catch (e) {
      // 托盘不可用时忽略
    }
    return;
  }
  if (process.platform === 'win32' && mainWindow && !mainWindow.isDestroyed()) {
    const background = !mainWindow.isFocused() || !mainWindow.isVisible();
    const shouldFlash = total > 0 && background;
    try {
      mainWindow.flashFrame(shouldFlash);
    } catch (e) {
      // 部分系统不支持任务栏闪烁
    }
    if (shouldFlash) startTrayFlash();
    else stopTrayFlash();
  }
}

function sendToRenderer(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

// ---------- 协议客户端 ----------
function legacyKeychainIdentity() {
  try {
    const file = path.join(app.getPath('userData'), 'security-identity.json');
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (data && data.secret && data.secret.p && data.secret.m !== 'manual') return true;
  } catch (e) {
    // 没有旧身份文件
  }
  return false;
}

let legacyNoticeShown = false;
function explainLegacyKeychain() {
  if (process.platform !== 'darwin' || legacyNoticeShown) return;
  if (!legacyKeychainIdentity()) return;
  legacyNoticeShown = true;
  dialog.showMessageBoxSync({
    type: 'info',
    title: '迁移本机私钥',
    message: '新版本不再使用 macOS 系统钥匙串',
    detail:
      '旧版本的私钥还保存在系统钥匙串里。接下来系统会要求输入一次电脑密码，用于把私钥迁移到新版本；迁移完成后启动不再询问。',
    buttons: ['继续'],
    defaultId: 0,
    noLink: true,
  });
}

function watchLegacyMigration() {
  if (process.platform !== 'darwin' || !legacyKeychainIdentity()) return;
  let tries = 0;
  const timer = setInterval(() => {
    if (!legacyKeychainIdentity()) {
      clearInterval(timer);
      log('本机私钥已从系统钥匙串迁移到本地文件，后续启动不再要求授权');
    } else if (++tries >= 180) {
      clearInterval(timer);
    }
  }, 1000);
}

// 出站文件包号 → 消息 / 文件序号，用于把进度、送达、拒收精确绑定到具体消息
const outgoingFilePackets = new Map();
// 入站传输索引：`chatKey#transferId` → {entry, file}，避免进度事件反复遍历历史
const incomingTransferIndex = new Map();
function rememberOutgoingFiles(peerKey, packetNo, chatKey, entryId, fileIds, groupId) {
  if (packetNo == null) return;
  outgoingFilePackets.set(`${peerKey}:${packetNo}`, {
    chatKey,
    entryId,
    fileIds: fileIds || [],
    groupId: groupId || '',
  });
  trimMap(outgoingFilePackets, 2000);
}

function createClient() {
  explainLegacyKeychain();
  client = new IpmsgClient({
    userName: config.userName,
    // 设备名称以设置里的为准；旧配置没有 deviceName 时回退到 hostName
    hostName: config.deviceName || config.hostName,
    groupName: config.groupName,
    status: config.status,
    port: config.port,
    downloadDir: config.downloadDir,
    autoAccept: config.autoAccept,
    refreshInterval: config.refreshInterval,
    scanSubnets: config.scanSubnets,
    securityDir: app.getPath('userData'),
    appVersion: APP_VERSION,
    // macOS 的 safeStorage 依赖系统钥匙串，ad-hoc 签名的应用每次重装/更新都会弹授权框。
    // 因此 macOS 只用 0600 权限的本地身份文件，Windows 继续用 DPAPI 保护私钥。
    protectPrivateKey:
      process.platform === 'darwin'
        ? null
        : (value) => {
            if (!safeStorage.isEncryptionAvailable()) return null;
            return safeStorage.encryptString(value).toString('base64');
          },
    unprotectPrivateKey: (value) => safeStorage.decryptString(Buffer.from(value, 'base64')),
    // 文件复活：接收方按历史记录请求后，发送方从聊天记录重新找到原文件并登记共享
    reviveLookup: (peerKey, packetNo, fileId) => {
      const list = history.peers[peerKey];
      if (!list) return null;
      for (let i = list.length - 1; i >= 0; i--) {
        const entry = list[i];
        if (entry.dir !== 'out' || !entry.files || entry.packetNo !== packetNo) continue;
        const file = entry.files.find((f) => f.id === fileId);
        // 已取消/已拒收的文件不允许再从历史复活
        if (!file || !file.path || file.status === 'cancelled' || file.rejectedByPeer) continue;
        let stat;
        try {
          stat = fs.statSync(file.path);
        } catch (e) {
          return null;
        }
        if (!stat.isFile()) return null;
        return {
          path: file.path,
          name: file.name,
          size: stat.size,
          mtime: Math.floor(stat.mtimeMs / 1000),
          recipientDeviceId: entry.toDeviceId || '',
        };
      }
      return null;
    },
  });

  client.on('peer-online', (peer) => {
    if (notePeer(peer)) newPeersThisRun.add(peer.key);
    migrateLegacyTrust(peer);
    sendToRenderer('peer:update', { ...peer, isNew: newPeersThisRun.has(peer.key) });
  });

  client.on('peer-offline', (peer) => {
    log('联系人离线', peer.key, peer.name || '', peer.app || '');
    sendToRenderer('peer:offline', peer);
    // 对端已下线，正在等待回执的消息直接判失败并给出准确文案
    const failed = failPendingMessagesForOffline(peer.key);
    if (failed) log('对方已下线，结束等待回执的消息', peer.key, failed);
  });

  // 同一台设备换了 ip:port：把历史、未读、信任记录与当前会话迁到新键
  client.on('peer-migrated', ({ oldKey, newKey, peer } = {}) => {
    if (!oldKey || !newKey || oldKey === newKey) return;
    log('联系人地址变化，迁移会话', oldKey, '->', newKey);
    if (history.peers[oldKey]) {
      history.peers[newKey] = mergeHistoryEntries(history.peers[newKey] || [], history.peers[oldKey]);
      delete history.peers[oldKey];
      markHistoryPeer(newKey);
    }
    if (history.unread[oldKey]) {
      history.unread[newKey] = (history.unread[newKey] || 0) + history.unread[oldKey];
      delete history.unread[oldKey];
      markHistoryMeta();
    }
    if (knownPeers[oldKey]) {
      knownPeers[newKey] = { ...knownPeers[oldKey], ...(knownPeers[newKey] || {}) };
      delete knownPeers[oldKey];
      saveKnownPeers();
    }
    if (newPeersThisRun.has(oldKey)) {
      newPeersThisRun.delete(oldKey);
      newPeersThisRun.add(newKey);
    }
    for (const [k, v] of outgoingFilePackets) {
      if (!k.startsWith(`${oldKey}:`)) continue;
      outgoingFilePackets.delete(k);
      outgoingFilePackets.set(`${newKey}${k.slice(oldKey.length)}`, {
        ...v,
        chatKey: v.chatKey === oldKey ? newKey : v.chatKey,
      });
    }
    saveHistory();
    sendToRenderer('peer:migrated', { oldKey, newKey, peer });
  });

  client.on('security-event', (event) => {
    log('安全事件', event.state, event.peerKey, event.reason || event.message);
    sendToRenderer('security:event', event);
  });

  client.on('pairing-event', (event) => {
    log('配对事件', event.type, event.peerKey, event.code || '');
    sendToRenderer('security:pair', event);
  });

  // 内网通（shiyeline 版本）会把一条消息拆成多个连续 SENDMSG 发送，且不带任何分段标记，
  // 这里按“同一联系人 + 包号连续 + 间隔极短”把碎片拼回一条，避免界面上显示成多条。
  const FRAGMENT_WINDOW_MS = 60;

  // 碎片合并的额外判据：前一段以字母/数字结尾、后一段以字母/数字/符号开头，
  // 且前一段没有句末标点，才认为是被截断的同一条消息；用户快速连发的完整句子
  // 通常以标点结尾，不会被误合并。
  function looksLikeSplit(prevText, nextText) {
    const prev = String(prevText || '').trimEnd();
    const next = String(nextText || '');
    if (!prev || !next) return false;
    // 前一段已经以句末标点/换行结束，说明语义完整，不再向后拼接
    if (/[。！？!?…；;.~～\n]$/.test(prev)) return false;
    return /[A-Za-z0-9_\-.]+$/.test(prev) && /^[A-Za-z0-9_\-./(:$]/.test(next);
  }
  const pendingTextMsgs = new Map();

  function flushPendingText(peerKey) {
    const rec = pendingTextMsgs.get(peerKey);
    if (!rec) return;
    pendingTextMsgs.delete(peerKey);
    clearTimeout(rec.timer);
    // 合并后仍按联系人统一回 READMSG：client.markRead(peerKey) 会遍历 inbox 里
    // 该联系人的每个包号（含所有碎片），不会只回第一个包号。
    handleIncomingMessage(rec.msg);
  }

  function handleIncomingMessage(msg) {
    if (msg.group && msg.group.id) {
      handleGroupMessage(msg);
      return;
    }
    // 白名单模式：只接收“主动给对方发过消息”的联系人发来的文件。
    // 优先按已验证的设备身份判定，没有设备身份时才回退旧 ip:port 记录。
    if (config.onlyTrusted && msg.files && msg.files.length) {
      if (!isTrustedSender(msg)) {
        for (const f of msg.files) {
          if (f.status === 'waiting') f.status = 'blocked';
        }
        // 同步拦截底层传输，避免绕过 UI 通过 transferId 下载
        if (client) client.blockMessageFiles(msg.peerKey, msg.packetNo);
        log('warn', `已拦截非信任联系人的文件 ${msg.peerKey}`);
      }
    }
    const peerKey = msg.peerKey;
    const entry = {
      id: newEntryId('in'),
      packetNo: msg.packetNo,
      dir: 'in',
      text: msg.text,
      time: msg.time,
      status: 'received',
      encrypted: !!msg.encrypted,
      securityState: msg.securityState || 'plain',
      files: msg.files.map((f) => ({
        id: f.id,
        name: f.name,
        size: f.size,
        folder: String(f.name || '').includes('/') ? String(f.name).split('/')[0] : '',
        transferId: f.transferId || '',
        status: f.status,
        progress: 0,
        dir: !!f.dir,
      })),
    };
    pushHistory(peerKey, entry);
    history.unread[peerKey] = (history.unread[peerKey] || 0) + 1;
    markHistoryMeta();
    saveHistory();
    sendToRenderer('message:new', {
      chatKey: peerKey,
      peerKey,
      peer: msg.peer,
      message: entry,
      unread: history.unread[peerKey],
    });

    updateUnreadIndicators();
  }

  client.on('message', (msg) => {
    // 排查换行兼容：文本里出现反斜杠或回车时，记录原始形态
    if (msg.text && (msg.text.indexOf('\\') !== -1 || msg.text.indexOf('\r') !== -1)) {
      log('debug', `收到文本(疑似转义) ${JSON.stringify(msg.text)}`);
    }
    // 只对纯文本单聊消息做碎片合并；带文件或带群信息的消息立即处理
    const canMerge = !msg.group && (!msg.files || msg.files.length === 0) && !!msg.text;
    if (!canMerge) {
      handleIncomingMessage(msg);
      return;
    }
    const pending = pendingTextMsgs.get(msg.peerKey);
    const nowTs = Date.now();
    if (
      pending &&
      pending.lastPacketNo + 1 === msg.packetNo &&
      nowTs - pending.at <= FRAGMENT_WINDOW_MS &&
      looksLikeSplit(pending.msg.text, msg.text)
    ) {
      pending.msg.text += msg.text;
      pending.msg.requiresRead = pending.msg.requiresRead || msg.requiresRead;
      pending.lastPacketNo = msg.packetNo;
      pending.at = nowTs;
      clearTimeout(pending.timer);
      pending.timer = setTimeout(() => flushPendingText(msg.peerKey), FRAGMENT_WINDOW_MS);
      return;
    }
    if (pending) flushPendingText(msg.peerKey);
    const rec = { msg, at: nowTs, lastPacketNo: msg.packetNo, timer: null };
    rec.timer = setTimeout(() => flushPendingText(msg.peerKey), FRAGMENT_WINDOW_MS);
    pendingTextMsgs.set(msg.peerKey, rec);
  });

  client.on('ack', ({ peerKey, packetNo }) => {
    clearAckTimer(peerKey, packetNo);
    const ackEntry = findHistoryEntry(peerKey, packetNo);
    // findHistoryEntry 只查 1:1 历史；群消息没命中时不要发 entryId 为空的 message:status，
    // 否则渲染层会把它塞进 pendingStatus 永不消费。
    if (ackEntry && advanceMessageStatus(ackEntry, 'delivered')) {
      markHistoryPeer(peerKey);
      saveHistory();
      sendToRenderer('message:status', {
        peerKey,
        packetNo,
        status: 'delivered',
        entryId: ackEntry ? ackEntry.id : '',
      });
    }
    const meta = outgoingGroupPackets.get(`${peerKey}:${packetNo}`);
    if (meta) bumpGroupEntry(meta, 'ack', peerKey);
  });

  client.on('read', ({ peerKey, packetNo, app }) => {
    // 内网通 / 飞秋等第三方客户端收到消息就可能立即回 READMSG，无法代表用户真实阅读。
    // 这类回执只按「已发送」处理，避免误导；只有秋鸿之间的回执才升级为已读。
    const readEntry = findHistoryEntry(peerKey, packetNo);
    if (app !== 'qiuhong') {
      clearAckTimer(peerKey, packetNo);
      if (readEntry && advanceMessageStatus(readEntry, 'delivered')) {
        markHistoryPeer(peerKey);
        saveHistory();
        sendToRenderer('message:status', {
          peerKey,
          packetNo,
          status: 'delivered',
          entryId: readEntry.id,
        });
      }
      return;
    }
    clearAckTimer(peerKey, packetNo);
    if (readEntry && advanceMessageStatus(readEntry, 'read')) {
      markHistoryPeer(peerKey);
      saveHistory();
      sendToRenderer('message:status', {
        peerKey,
        packetNo,
        status: 'read',
        entryId: readEntry.id,
      });
    }
    const meta = outgoingGroupPackets.get(`${peerKey}:${packetNo}`);
    if (meta) bumpGroupEntry(meta, 'read', peerKey);
  });

  client.on('transfer', (t) => {
    const groupId = incomingGroupPackets.get(`${t.peerKey}:${t.packetNo}`);
    const chatKey = groupId ? `g:${groupId}` : t.peerKey;
    // transferId 索引：进度事件每 150ms 一次，不能每次都倒序遍历整个历史列表
    const indexKey = t.id ? `${chatKey}#${t.id}` : '';
    let entry = null;
    let file = null;
    const cached = indexKey ? incomingTransferIndex.get(indexKey) : null;
    if (cached && cached.entry && cached.file) {
      entry = cached.entry;
      file = cached.file;
    } else {
      const list = groupId ? history.groups[groupId] : history.peers[t.peerKey];
      if (list) {
        for (let i = list.length - 1; i >= 0; i--) {
          const item = list[i];
          if (item.dir !== 'in' || item.packetNo !== t.packetNo || !item.files) continue;
          // 群消息里同一包号可能来自不同成员，必须再按发送者区分
          if (groupId && item.senderKey && item.senderKey !== t.peerKey) continue;
          const found =
            item.files.find((f) => t.id && f.transferId === t.id) ||
            item.files.find((f) => f.id === t.fileId) ||
            (item.files.filter((f) => f.name === t.name).length === 1
              ? item.files.find((f) => f.name === t.name)
              : null);
          if (!found) continue;
          entry = item;
          file = found;
          break;
        }
      }
      if (entry && file && indexKey) {
        incomingTransferIndex.set(indexKey, { entry, file });
        trimMap(incomingTransferIndex, 2000);
      }
    }
    let resolved = null;
    if (entry && file) {
      if (file.id == null) file.id = t.fileId;
      file.transferId = t.id;
      file.status = t.status;
      file.progress =
        t.status === 'done'
          ? 100
          : t.size > 0
          ? Math.min(99, Math.round((t.received / t.size) * 100))
          : 0;
      if (t.path) file.path = t.path;
      file.resumeOffset = Math.max(0, Number(t.resumeOffset) || 0);
      if (t.status === 'waiting') {
        // 网络中断后保留已接收进度；磁盘预检失败等可重试原因继续显示，
        // 用户清理空间后可直接再次接收并走同一断点。
        file.progress = t.size > 0
          ? Math.min(99, Math.round((file.resumeOffset / t.size) * 100))
          : 0;
        if (!t.error) file.error = '';
      }
      resolved = { entryId: entry.id, fileIndex: entry.files.indexOf(file) };
      // 进度是瞬时状态，只推给渲染层；只有终态与“回到等待”才写入历史，
      // 否则 1GB 传输会产生成百上千次全量序列化 + 写盘。
      if (
        t.status === 'waiting' ||
        t.status === 'done' ||
        t.status === 'failed' ||
        t.status === 'cancelled' ||
        t.status === 'rejected'
      ) {
        if (groupId) markHistoryGroup(groupId);
        else markHistoryPeer(t.peerKey);
        saveHistory();
      }
    }
    sendToRenderer('transfer:update', {
      ...t,
      peerKey: chatKey,
      chatKey,
      entryId: resolved ? resolved.entryId : '',
      fileIndex: resolved ? resolved.fileIndex : -1,
    });
  });

  // 只在“我方发出”的消息里找文件；方向 + 包号一起校验，避免与对方发来的同号文件混淆
  const findOutgoingFile = (peerKey, fileId, packetNo) => {
    const list = history.peers[peerKey];
    if (!list) return null;
    for (let i = list.length - 1; i >= 0; i--) {
      const entry = list[i];
      if (entry.dir !== 'out' || !entry.files) continue;
      if (packetNo != null && entry.packetNo !== packetNo) continue;
      const file = entry.files.find((f) => f.id === fileId);
      if (file) return { entry, file };
    }
    return null;
  };

  // 出站文件包号 → 消息 / 文件序号，用于把进度、送达、拒收精确绑定到具体消息
  // 注：映射与写入函数定义在模块级，发送消息的 IPC 处理函数也要用

  function resolveOutgoingFile(peerKey, packetNo, fileId) {
    const meta = packetNo == null ? null : outgoingFilePackets.get(`${peerKey}:${packetNo}`);
    if (meta) {
      const list = meta.groupId ? history.groups[meta.groupId] : history.peers[meta.chatKey];
      const entry = list && list.find((m) => m.id === meta.entryId);
      if (entry) {
        const fileIndex = meta.fileIds.indexOf(fileId);
        const file = fileIndex >= 0 && entry.files ? entry.files[fileIndex] : null;
        return { entry, file, fileIndex, chatKey: meta.chatKey, groupId: meta.groupId };
      }
    }
    // 兜底：按方向 + 包号 + 文件号查找（兼容旧版本发出的消息）
    const found = findOutgoingFile(peerKey, fileId, packetNo);
    if (!found) return null;
    return {
      entry: found.entry,
      file: found.file,
      fileIndex: found.entry.files ? found.entry.files.indexOf(found.file) : -1,
      chatKey: peerKey,
      groupId: '',
    };
  }

  // 群文件按“每个成员每个文件”的进度聚合，全部成员都送达才算该文件送达
  const groupFileState = new Map(); // `${entryId}:${fileIndex}` -> 成员级文件状态集合
  const groupFileDone = new Map(); // entryId -> Set<peerKey>，整条消息全部文件都送达的成员
  function groupFileOf(entryId, fileIndex) {
    const key = `${entryId}:${fileIndex}`;
    let s = groupFileState.get(key);
    if (!s) {
      s = createGroupFileState();
      groupFileState.set(key, s);
      trimMap(groupFileState, 4000);
    }
    return s;
  }

  function allFilesAccepted(entry) {
    return !!(
      entry &&
      entry.files &&
      entry.files.length &&
      entry.files.every((f) => f.status === 'delivered' || f.status === 'received')
    );
  }

  function recomputeGroupFile(entry, fileIndex) {
    const file = entry.files && entry.files[fileIndex];
    if (!file) return null;
    return computeGroupFileState(file, groupFileOf(entry.id, fileIndex), entry.groupTotal || 1);
  }

  function groupFileMemberDone(entry, peerKey) {
    const n = entry.files ? entry.files.length : 0;
    if (!n) return false;
    for (let i = 0; i < n; i++) {
      const s = groupFileState.get(`${entry.id}:${i}`);
      if (!s || !s.delivered.has(peerKey)) return false;
    }
    return true;
  }

  function refreshGroupFileDone(entry, peerKey) {
    let done = groupFileDone.get(entry.id);
    if (!done) {
      done = new Set();
      groupFileDone.set(entry.id, done);
    }
    if (groupFileMemberDone(entry, peerKey)) done.add(peerKey);
    else done.delete(peerKey);
    const total = entry.groupTotal || 1;
    entry.deliveredCount = Math.min(total, done.size);
    return done;
  }

  function markGroupFileTransferred(entry, groupId, peerKey, fileIndex) {
    const state = groupFileOf(entry.id, fileIndex);
    // 明确失败/取消的成员不能被随后到达的 TCP 完成事件复活。
    if (
      !state.delivered.has(peerKey) &&
      !state.failed.has(peerKey) &&
      !state.rejected.has(peerKey) &&
      !state.stopped.has(peerKey)
    ) {
      state.transferred.add(peerKey);
    }
    recomputeGroupFile(entry, fileIndex);
    return groupStatusPayload(entry, groupId);
  }

  function markGroupFileFailed(entry, groupId, peerKey, fileIndex, reason) {
    const state = groupFileOf(entry.id, fileIndex);
    state.delivered.delete(peerKey);
    state.transferred.delete(peerKey);
    state.rejected.delete(peerKey);
    state.stopped.delete(peerKey);
    state.failed.add(peerKey);
    const file = recomputeGroupFile(entry, fileIndex);
    if (file && reason) file.error = String(reason).slice(0, 80);
    refreshGroupFileDone(entry, peerKey);
    return groupStatusPayload(entry, groupId);
  }

  function markGroupFileStopped(entry, groupId, peerKey, fileIndex) {
    const state = groupFileOf(entry.id, fileIndex);
    state.delivered.delete(peerKey);
    state.transferred.delete(peerKey);
    state.failed.delete(peerKey);
    state.stopped.add(peerKey);
    recomputeGroupFile(entry, fileIndex);
    refreshGroupFileDone(entry, peerKey);
    return groupStatusPayload(entry, groupId);
  }

  function markGroupFileDelivered(entry, groupId, peerKey, fileIndex) {
    const state = groupFileOf(entry.id, fileIndex);
    // 落盘确认是最终成功事实；支持失败后重新接收成功，清除该成员的旧终态。
    state.failed.delete(peerKey);
    state.rejected.delete(peerKey);
    state.stopped.delete(peerKey);
    state.delivered.add(peerKey);
    state.transferred.delete(peerKey);
    recomputeGroupFile(entry, fileIndex);
    const done = refreshGroupFileDone(entry, peerKey);
    const total = entry.groupTotal || 1;
    if (done.size >= total) advanceMessageStatus(entry, 'delivered');
    else if (entry.status === 'sent' || entry.status === 'sending') entry.status = 'sending';
    return groupStatusPayload(entry, groupId);
  }

  client.on('file-rejected', ({ peerKey, packetNo, fileId, cancelled }) => {
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) {
      log('info', `对方${cancelled ? '停止接收' : '拒绝接收'}文件 ${peerKey} 文件 ${fileId}（未找到会话记录）`);
      return;
    }
    const { entry, file } = target;
    log('info', `对方${cancelled ? '停止接收' : '拒绝接收'}文件 ${peerKey} 包号 ${entry.packetNo} 文件 ${fileId}`);
    let fileStatus;
    let groupStatus = null;
    if (target.groupId) {
      const state = groupFileOf(entry.id, target.fileIndex);
      if (cancelled) {
        groupStatus = markGroupFileStopped(entry, target.groupId, peerKey, target.fileIndex);
      } else {
        state.delivered.delete(peerKey);
        state.transferred.delete(peerKey);
        state.failed.delete(peerKey);
        state.rejected.add(peerKey);
        recomputeGroupFile(entry, target.fileIndex);
        refreshGroupFileDone(entry, peerKey);
        groupStatus = groupStatusPayload(entry, target.groupId);
      }
      fileStatus = file.status;
    } else {
      const wasStarted = file.status === 'sending' || Number(file.progress || 0) > 0;
      if (cancelled) {
        file.status = 'cancelled';
        file.rejectedByPeer = false;
        file.cancelledByPeer = true;
        file.cancelledStarted = wasStarted;
      } else {
        file.status = 'rejected';
        file.rejectedByPeer = true;
        file.cancelledByPeer = false;
        file.cancelledStarted = false;
      }
      // 拒收和取消要分开统计，避免“我取消了发送”被记成“对方拒收”
      const allRejected =
        entry.files.length > 0 && entry.files.every((f) => f.status === 'rejected');
      const allCancelled =
        entry.files.length > 0 && entry.files.every((f) => f.status === 'cancelled');
      if (allRejected) failMessageStatus(entry, 'rejected');
      else if (allCancelled) failMessageStatus(entry, 'cancelled');
      fileStatus = file.status;
    }
    if (target.groupId) markHistoryGroup(target.groupId);
    else markHistoryPeer(peerKey);
    saveHistory();
    sendToRenderer('message:file-rejected', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: !!target.groupId,
      fileStatus,
      allRejected: !target.groupId && entry.status === 'rejected',
      allCancelled: !target.groupId && entry.status === 'cancelled',
      cancelled: !!cancelled,
      cancelledStarted: file.cancelledStarted,
      status: entry.status,
    });
    if (groupStatus) sendToRenderer('group:status', groupStatus);
  });

  // 只为每个文件记一条起始日志。用有上限的集合，避免长期运行后无限增长；
  // 文件结束（送达/失败/取消）时立即删除，正常使用时几乎不会触顶。
  const sendProgressSeen = new Set();
  const SEND_PROGRESS_SEEN_MAX = 2000;
  function noteSendProgressSeen(key) {
    if (sendProgressSeen.has(key)) return false;
    sendProgressSeen.add(key);
    if (sendProgressSeen.size > SEND_PROGRESS_SEEN_MAX) {
      const first = sendProgressSeen.values().next();
      if (!first.done) sendProgressSeen.delete(first.value);
    }
    return true;
  }
  function clearSendProgressSeen(peerKey, fileId) {
    sendProgressSeen.delete(`${peerKey}:${fileId}`);
  }
  client.on('file-send-progress', (payload) => {
    const k = `${payload.peerKey}:${payload.fileId}`;
    if (noteSendProgressSeen(k)) {
      log(
        'info',
        `开始发送文件 ${payload.name}（${payload.size} 字节）→ ${payload.peerKey} 文件号 ${payload.fileId}`
      );
    }
    const target = resolveOutgoingFile(payload.peerKey, payload.packetNo, payload.fileId);
    let progress;
    let fileStatus = '';
    if (target && target.groupId && target.file) {
      const s = groupFileOf(target.entry.id, target.fileIndex);
      const ratio =
        payload.size > 0 ? Math.min(99, Math.floor((payload.sent / payload.size) * 100)) : 0;
      s.progress.set(payload.peerKey, ratio);
      const file = recomputeGroupFile(target.entry, target.fileIndex);
      if (file) file.speed = payload.speed || 0;
      progress = file ? file.progress : ratio;
      fileStatus = file ? file.status : '';
    }
    sendToRenderer('file:send-progress', {
      ...payload,
      chatKey: target ? target.chatKey : payload.peerKey,
      entryId: target ? target.entry.id : '',
      fileIndex: target ? target.fileIndex : -1,
      group: !!(target && target.groupId),
      fileStatus,
      groupProgress: progress,
    });
  });

  client.on('file-delivered', ({ peerKey, packetNo, fileId, expectAck }) => {
    clearSendProgressSeen(peerKey, fileId);
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) return;
    const { entry, file } = target;
    // TCP 写完不等于接收方已落盘。秋鸿对端必须等到 QA1 成功确认，旧客户端保持兼容。
    log(
      'info',
      expectAck
        ? `文件传输完成，等待对端落盘确认 ${peerKey} 包号 ${entry.packetNo} 文件 ${fileId}`
        : `文件发送完成，对端已接收 ${peerKey} 包号 ${entry.packetNo} 文件 ${fileId}`
    );
    let groupStatus = null;
    if (target.groupId) {
      groupStatus = expectAck
        ? markGroupFileTransferred(entry, target.groupId, peerKey, target.fileIndex)
        : markGroupFileDelivered(entry, target.groupId, peerKey, target.fileIndex);
    } else {
      // 失败、取消、拒收是终态，迟到的 TCP 完成事件不能把文件卡重新改成已接收。
      if (!['failed', 'cancelled', 'rejected', 'received'].includes(file.status)) {
        file.status = expectAck ? 'transferred' : 'delivered';
        file.progress = 100;
        file.rejectedByPeer = false;
        file.cancelledByPeer = false;
        file.cancelledStarted = false;
        if (!expectAck && allFilesAccepted(entry)) advanceMessageStatus(entry, 'delivered');
      }
    }
    if (target.groupId) markHistoryGroup(target.groupId);
    else markHistoryPeer(peerKey);
    saveHistory();
    sendToRenderer('file:delivered', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: !!target.groupId,
      fileStatus: file.status,
      progress: file.progress,
      status: entry.status,
    });
    if (groupStatus) sendToRenderer('group:status', groupStatus);
  });

  // 接收方落盘成功（或失败）后的 QA1 确认：成功才把“已送达”升级为“对方已接收”
  client.on('file-received', ({ peerKey, packetNo, fileId, ok, reason }) => {
    clearSendProgressSeen(peerKey, fileId);
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) return;
    const { entry, file } = target;
    if (target.groupId) {
      const groupStatus = ok
        ? markGroupFileDelivered(entry, target.groupId, peerKey, target.fileIndex)
        : markGroupFileFailed(entry, target.groupId, peerKey, target.fileIndex, reason);
      markHistoryGroup(target.groupId);
      saveHistory();
      if (ok) {
        sendToRenderer('file:delivered', {
          peerKey,
          chatKey: target.chatKey,
          packetNo: entry.packetNo,
          entryId: entry.id,
          fileId,
          fileIndex: target.fileIndex,
          group: true,
          fileStatus: file.status,
          progress: file.progress,
          status: entry.status,
        });
      } else {
        sendToRenderer('message:file-rejected', {
          peerKey,
          chatKey: target.chatKey,
          packetNo: entry.packetNo,
          entryId: entry.id,
          fileId,
          fileIndex: target.fileIndex,
          group: true,
          fileStatus: 'failed',
          failed: true,
          reason: reason || file.error || '对方保存文件失败',
          allRejected: false,
          status: entry.status,
        });
      }
      sendToRenderer('group:status', groupStatus);
      return;
    }
    if (ok) {
      if (file.status === 'received') return;
      file.status = 'received';
      file.progress = 100;
      file.error = '';
      file.rejectedByPeer = false;
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
      if (allFilesAccepted(entry)) advanceMessageStatus(entry, 'delivered');
      log('info', `对方已确认落盘 ${peerKey} 包号 ${entry.packetNo} 文件 ${fileId}`);
      markHistoryPeer(peerKey);
      saveHistory();
      sendToRenderer('file:delivered', {
        peerKey,
        chatKey: target.chatKey,
        packetNo: entry.packetNo,
        entryId: entry.id,
        fileId,
        fileIndex: target.fileIndex,
        group: false,
        fileStatus: 'received',
        progress: 100,
        status: entry.status,
      });
      return;
    }
    file.status = 'failed';
    file.progress = 0;
    file.rejectedByPeer = false;
    file.error = reason || '对方保存文件失败';
    const allFailed =
      entry.files && entry.files.length > 0 &&
      entry.files.every((f) => f.status === 'failed' || f.status === 'cancelled' || f.status === 'rejected');
    // 已送达/已读的消息不能因为文件保存失败而降级；失败只体现在文件卡上。
    if (allFailed) failMessageStatus(entry, 'failed');
    markHistoryPeer(peerKey);
    saveHistory();
    sendToRenderer('message:file-rejected', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: false,
      fileStatus: 'failed',
      failed: true,
      reason: file.error,
      allRejected: !!allFailed,
      status: entry.status,
    });
  });

  // 发送方长时间无字节推进（对端崩溃/掉线）：标记失败，避免永远停在“发送中”
  client.on('file-send-failed', ({ peerKey, packetNo, fileId, reason }) => {
    clearSendProgressSeen(peerKey, fileId);
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) return;
    const { entry, file } = target;
    log('warn', `文件发送失败 ${peerKey} 包号 ${entry.packetNo} 文件 ${fileId}：${reason || ''}`);
    let fileStatus = 'failed';
    let groupStatus = null;
    if (target.groupId) {
      // 发送失败不是“取消”：必须单独记为 failed，不能显示成对方停止接收。
      groupStatus = markGroupFileFailed(entry, target.groupId, peerKey, target.fileIndex, reason || '发送失败');
      fileStatus = file.status;
      markHistoryGroup(target.groupId);
    } else {
      file.status = 'failed';
      file.error = reason || '发送失败';
      const allFailed =
        entry.files && entry.files.length > 0 &&
        entry.files.every((f) => f.status === 'failed' || f.status === 'cancelled' || f.status === 'rejected');
      if (allFailed) failMessageStatus(entry, 'failed');
      markHistoryPeer(peerKey);
    }
    saveHistory();
    sendToRenderer('message:file-rejected', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: !!target.groupId,
      fileStatus,
      failed: true,
      reason: reason || '发送失败',
      allRejected: !target.groupId && entry.status === 'failed',
      status: entry.status,
    });
    if (groupStatus) sendToRenderer('group:status', groupStatus);
  });

  client.on('file-send-cancelled', ({ peerKey, packetNo, fileId }) => {
    clearSendProgressSeen(peerKey, fileId);
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) return;
    const { entry, file } = target;
    // 本地停止：区分“还没开始传”和“传到一半”，界面分别显示已取消发送/已停止发送
    const wasStarted = file.status === 'sending' || Number(file.progress || 0) > 0;
    file.status = 'cancelled';
    file.rejectedByPeer = false;
    file.cancelledByPeer = false;
    file.cancelledStarted = wasStarted;
    const allCancelled =
      !target.groupId &&
      entry.files.length > 0 &&
      entry.files.every((f) => f.status === 'cancelled');
    let groupStatus = null;
    if (target.groupId) {
      groupStatus = markGroupFileStopped(entry, target.groupId, peerKey, target.fileIndex);
      markHistoryGroup(target.groupId);
    } else {
      if (allCancelled) failMessageStatus(entry, 'cancelled');
      markHistoryPeer(peerKey);
    }
    saveHistory();
    sendToRenderer('message:file-rejected', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: !!target.groupId,
      fileStatus: 'cancelled',
      allRejected: false,
      allCancelled,
      cancelled: true,
      cancelledStarted: wasStarted,
      local: true,
      status: entry.status,
    });
    if (groupStatus) sendToRenderer('group:status', groupStatus);
  });

  // 10 分钟无进展只中断本次连接，对用户不可见：发送方文件回到“等待对方接收”，
  // 接收方重新点“接收”即可继续，不显示超时/失败。
  client.on('file-send-stalled', ({ peerKey, packetNo, fileId }) => {
    const target = resolveOutgoingFile(peerKey, packetNo, fileId);
    if (!target || !target.file) return;
    const { entry, file } = target;
    let fileStatus = 'sent';
    if (target.groupId) {
      groupFileOf(entry.id, target.fileIndex).progress.delete(peerKey);
      recomputeGroupFile(entry, target.fileIndex);
      fileStatus = file.status;
      markHistoryGroup(target.groupId);
    } else {
      file.status = 'sent';
      file.progress = 0;
      file.error = '';
      file.rejectedByPeer = false;
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
      if (
        entry.files &&
        entry.files.every((f) => f.status === 'sent') &&
        (entry.status === 'sending' || entry.status === 'sent')
      ) {
        entry.status = 'sent';
      }
      markHistoryPeer(peerKey);
    }
    saveHistory();
    sendToRenderer('file:reset', {
      peerKey,
      chatKey: target.chatKey,
      packetNo: entry.packetNo,
      entryId: entry.id,
      fileId,
      fileIndex: target.fileIndex,
      group: !!target.groupId,
      fileStatus,
      progress: file.progress || 0,
      status: entry.status,
    });
  });

  client.on('trace', (t) => {
    log('TRACE SENDMSG', t);
  });

  client.on('error', (err) => {
    sendToRenderer('app:error', String(err && err.message ? err.message : err));
  });

  client
    .start()
    .then(() => {
      sendToRenderer('app:ready', {
        config,
        peers: client.getPeers(),
        groups,
        history: {
          peers: history.peers,
          unread: history.unread,
          groups: history.groups,
          unreadGroups: history.unreadGroups,
        },
      });
      if (client.security && client.security.recoveredIdentity) {
        log('warn', '安全身份文件损坏，已隔离并重建', client.security.quarantined);
        sendToRenderer('security:event', {
          state: 'identity-rebuilt',
          peerKey: '',
          reason: '本机安全身份文件损坏，已重建。联系人会看到新的设备指纹，请重新核对。',
          message: '本机安全身份文件损坏，已重建。',
          time: Date.now(),
        });
      }
      if (client.security && client.security.recoveredTrust) {
        log('warn', '安全信任记录损坏，已隔离并重建', client.security.quarantined);
        sendToRenderer('security:event', {
          state: 'trust-rebuilt',
          peerKey: '',
          reason: '安全信任记录损坏，已重建。已配对设备的信任需要重新建立。',
          message: '安全信任记录损坏，已重建。',
          time: Date.now(),
        });
      }
    })
    .catch((err) => {
      const msg = String(err && err.message ? err.message : err);
      const hint =
        err && err.code === 'EADDRINUSE'
          ? `端口 ${config.port} 已被占用（可能已运行其他 IPMsg 客户端）。请关闭占用程序或在设置中更换端口。`
          : msg;
      sendToRenderer('app:error', hint);
      dialog.showErrorBox('启动失败', hint);
    });
}

// ---------- 窗口 ----------
// 递归收集文件夹内的文件（跳过隐藏文件与符号链接，避免循环）。
// 改异步遍历并在过程中提前中止：目录很深/文件很多时不再阻塞主进程。
const FOLDER_FILE_LIMIT = 200;
const FOLDER_DEPTH_LIMIT = 8;
async function collectFolderFiles(root, limit = FOLDER_FILE_LIMIT, maxDepth = FOLDER_DEPTH_LIMIT) {
  const files = [];
  async function walk(dir, depth) {
    if (files.length > limit || depth > maxDepth) return;
    let items;
    try {
      items = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch (e) {
      return;
    }
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      if (files.length > limit) return;
      if (item.name.startsWith('.')) continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) await walk(full, depth + 1);
      else if (item.isFile()) files.push(full);
    }
  }
  await walk(root, 0);
  return files;
}

// 下载失败/崩溃会留下 .part 临时文件；启动和每天清理一次超过 24 小时的残留，
// 只删自己命名的 *.part，绝不碰用户已有的正常文件。
const PART_MAX_AGE = 24 * 60 * 60 * 1000;
function cleanupPartFiles(root, depth = 0) {
  if (!root || depth > 16) return;
  let items;
  try {
    items = fs.readdirSync(root, { withFileTypes: true });
  } catch (e) {
    return;
  }
  for (const item of items) {
    const full = path.join(root, item.name);
    if (item.isDirectory()) {
      cleanupPartFiles(full, depth + 1);
      continue;
    }
    if (!item.name.startsWith('.') || !item.name.endsWith('.part')) continue;
    try {
      if (Date.now() - fs.statSync(full).mtimeMs > PART_MAX_AGE) fs.unlinkSync(full);
    } catch (e) {
      // 文件可能刚被正常流程删除
    }
  }
}

// 相对路径层级上限：过深目录不再静默平铺，直接提示压缩后再发，避免对端路径处理异常
const MAX_RELATIVE_DEPTH = 16;
function relativeDepthError(name) {
  const parts = String(name || '')
    .replace(/\\/g, '/')
    .split('/')
    .filter((s) => s && s !== '.');
  if (parts.some((s) => s === '..') || parts.length > MAX_RELATIVE_DEPTH) {
    return '目录层级过深，请压缩后发送';
  }
  return '';
}

// 发送前把目录展开成协议可传输的普通文件；界面仍按 folderByPath 聚合为一个文件夹。
async function expandSendPaths(inputPaths, suppliedRelativeNames) {
  const paths = [];
  const relativeNames = {};
  const folderByPath = {};
  const supplied = suppliedRelativeNames && typeof suppliedRelativeNames === 'object'
    ? suppliedRelativeNames
    : {};
  let sawDirectory = false;
  let missing = 0;

  for (const p of inputPaths || []) {
    let stat;
    try {
      stat = await fs.promises.stat(p);
    } catch (e) {
      // 原文件被移动/删除（多出现在“文件消息重发”）：单独提示重新选择，而不是笼统地说没有文件
      missing += 1;
      continue;
    }
    if (stat.isDirectory()) {
      sawDirectory = true;
      const rootName = path.basename(p) || '文件夹';
      const found = await collectFolderFiles(p);
      if (found.length > FOLDER_FILE_LIMIT) {
        return { error: `文件夹内文件数超过 ${FOLDER_FILE_LIMIT} 个，请分批发送` };
      }
      for (const file of found) {
        const rel = path.relative(p, file).split(path.sep).join('/');
        const relName = rel ? `${rootName}/${rel}` : rootName;
        const depthError = relativeDepthError(relName);
        if (depthError) return { error: depthError };
        paths.push(file);
        relativeNames[file] = relName;
        folderByPath[file] = rootName;
      }
    } else if (stat.isFile()) {
      paths.push(p);
      if (supplied[p]) {
        const depthError = relativeDepthError(supplied[p]);
        if (depthError) return { error: depthError };
        relativeNames[p] = supplied[p];
        const root = String(supplied[p]).split(/[\\/]+/).filter(Boolean)[0];
        if (root && String(supplied[p]).includes('/')) folderByPath[p] = root;
      }
    }
  }

  if (!paths.length) {
    if (missing && !sawDirectory) {
      return { error: '原文件已被移动或删除，请重新选择文件' };
    }
    return { error: sawDirectory ? '文件夹内没有可发送的文件' : '没有可发送的文件' };
  }
  if ((sawDirectory || Object.keys(folderByPath).length) && paths.length > FOLDER_FILE_LIMIT) {
    return { error: `文件夹内共有 ${paths.length} 个文件，超过 ${FOLDER_FILE_LIMIT} 个，请分批发送` };
  }
  return { paths, relativeNames, folderByPath };
}

function folderNameOfFile(file, folderByPath) {
  return (folderByPath && folderByPath[file.path]) ||
    (String(file.name || '').includes('/') ? String(file.name).split('/')[0] : '');
}

function createWindow() {
  const isMac = process.platform === 'darwin';
  const isWin = process.platform === 'win32';
  try {
    // Electron 22 默认自动批准网页权限请求；秋鸿不需要摄像头/麦克风/地理位置等权限，一律拒绝
    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  } catch (e) {
    // 会话尚未就绪时忽略
  }
  mainWindow = new BrowserWindow({
    width: 1080,
    height: isScreenshotMode ? 820 : 700,
    minWidth: 880,
    minHeight: 560,
    backgroundColor: '#eef3fa',
    // Windows 使用无边框窗口，标题栏与窗口按钮由界面自绘
    frame: !isWin,
    ...(isMac
      ? { titleBarStyle: 'hiddenInset', trafficLightPosition: { x: 14, y: 16 } }
      : {
          icon: path.join(
            __dirname,
            `../renderer/assets/${isWin ? 'icon.ico' : 'icon.png'}`
          ),
        }),
    title: APP_NAME,
    show: true,
    autoHideMenuBar: isWin,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false,
      // 隐藏到托盘/最小化时仍要按时播放提示音，不能被后台节流
      backgroundThrottling: false,
      v8CacheOptions: 'code',
      additionalArguments: isScreenshotMode ? ['--screenshot'] : [],
    },
  });

  mainWindow.loadFile(path.join(__dirname, '../renderer/index.html'));
  log('window created, loading renderer');

  mainWindow.webContents.on('did-finish-load', () => {
    log('did-finish-load');
  });
  mainWindow.webContents.on('did-fail-load', (_e, code, desc, url) => {
    log('did-fail-load', code, desc, url);
  });
  mainWindow.webContents.on('console-message', (_e, level, message, line, source) => {
    log('console', level, message, `(${source}:${line})`);
  });
  mainWindow.webContents.on('render-process-gone', (_e, details) => {
    log('render-process-gone', details);
  });
  mainWindow.webContents.on('preload-error', (_e, preloadPath, error) => {
    log('preload-error', preloadPath, String(error && error.stack ? error.stack : error));
  });

  mainWindow.once('ready-to-show', () => {
    log('ready-to-show');
    if (isDev) mainWindow.webContents.openDevTools({ mode: 'detach' });
  });

  mainWindow.on('close', (e) => {
    if (!isQuitting && config.closeToTray) {
      e.preventDefault();
      log('窗口关闭：隐藏到托盘，继续在线');
      mainWindow.hide();
    } else if (!isQuitting) {
      log('窗口关闭：按设置退出应用');
    }
  });

  // 从托盘恢复窗口时立即宣告在线，避免对方要等到下一个广播周期
  mainWindow.on('show', () => {
    if (client) client.announcePresence();
    updateUnreadIndicators();
  });

  // 窗口重新获得焦点后停止 Windows 任务栏闪烁；失焦/隐藏时按未读数重新计算
  mainWindow.on('focus', () => {
    if (process.platform === 'win32') {
      try {
        mainWindow.flashFrame(false);
      } catch (e) {
        // ignore
      }
    }
    updateUnreadIndicators();
  });
  mainWindow.on('blur', () => updateUnreadIndicators());
  mainWindow.on('hide', () => updateUnreadIndicators());

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  if (isWin) {
    // 无边框窗口下隐藏系统菜单栏，避免顶部多出一条菜单
    mainWindow.setMenuBarVisibility(false);
    const notifyMaximized = () => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        sendToRenderer('app:maximized', mainWindow.isMaximized());
      }
    };
    mainWindow.on('maximize', notifyMaximized);
    mainWindow.on('unmaximize', notifyMaximized);
  }

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^(https?:|mailto:)/i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  // 防止渲染层被导航到外部页面
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (url !== mainWindow.webContents.getURL()) event.preventDefault();
  });
}

function showMainWindow() {
  if (!mainWindow) return;
  if (!mainWindow.isVisible()) mainWindow.show();
  mainWindow.focus();
}

function createMenu() {
  // Windows / Linux 没有 macOS 的应用菜单语义，单独给一份精简菜单
  if (process.platform !== 'darwin') {
    Menu.setApplicationMenu(
      Menu.buildFromTemplate([
        {
          label: '文件',
          submenu: [
            {
              label: '设置…',
              accelerator: 'CmdOrCtrl+,',
              click: () => {
                showMainWindow();
                sendToRenderer('app:open-settings');
              },
            },
            { type: 'separator' },
            { role: 'quit', label: `退出${APP_NAME}` },
          ],
        },
        {
          label: '编辑',
          submenu: [
            { role: 'undo', label: '撤销' },
            { role: 'redo', label: '重做' },
            { type: 'separator' },
            { role: 'cut', label: '剪切' },
            { role: 'copy', label: '复制' },
            { role: 'paste', label: '粘贴' },
            { role: 'selectAll', label: '全选' },
          ],
        },
        {
          label: '帮助',
          submenu: [
            {
              label: '打开下载文件夹',
              click: () => {
                shell.openPath(config.downloadDir);
              },
            },
            { label: '刷新联系人', click: () => client && client.broadcastEntry(1) },
            { type: 'separator' },
            {
              label: `关于${APP_NAME}`,
              click: () => {
                showMainWindow();
                sendToRenderer('app:open-about');
              },
            },
          ],
        },
      ])
    );
    return;
  }
  const template = [
    {
      label: APP_NAME,
      submenu: [
        {
          label: `关于${APP_NAME}`,
          click: () => {
            showMainWindow();
            sendToRenderer('app:open-about');
          },
        },
        { type: 'separator' },
        {
          label: '设置…',
          accelerator: 'CmdOrCtrl+,',
          click: () => {
            showMainWindow();
            sendToRenderer('app:open-settings');
          },
        },
        { type: 'separator' },
        { role: 'hide', label: `隐藏${APP_NAME}` },
        { role: 'hideOthers', label: '隐藏其他' },
        { role: 'unhide', label: '全部显示' },
        { type: 'separator' },
        { role: 'quit', label: `退出${APP_NAME}` },
      ],
    },
    {
      label: '编辑',
      submenu: [
        { role: 'undo', label: '撤销' },
        { role: 'redo', label: '重做' },
        { type: 'separator' },
        { role: 'cut', label: '剪切' },
        { role: 'copy', label: '复制' },
        { role: 'paste', label: '粘贴' },
        { role: 'selectAll', label: '全选' },
      ],
    },
    {
      label: '窗口',
      role: 'windowMenu',
      submenu: [
        { role: 'minimize', label: '最小化' },
        { role: 'zoom', label: '缩放' },
        { type: 'separator' },
        { role: 'front', label: '前置全部窗口' },
      ],
    },
    {
      label: '帮助',
      role: 'help',
      submenu: [
        {
          label: '打开下载文件夹',
          click: () => {
            shell.openPath(config.downloadDir);
          },
        },
        { label: '刷新联系人', click: () => client && client.broadcastEntry(1) },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function createTray() {
  try {
    const trayAsset = process.platform === 'darwin' ? 'trayTemplate.png' : 'icon.png';
    const icon = nativeImage.createFromPath(path.join(__dirname, `../renderer/assets/${trayAsset}`));
    if (process.platform === 'darwin' && !icon.isEmpty()) icon.setTemplateImage(true);
    tray = new Tray(icon);
    trayBaseIcon = icon;
    trayAlertIcon = nativeImage.createFromPath(
      path.join(__dirname, '../renderer/assets/tray-unread.png')
    );
    if (trayAlertIcon.isEmpty()) trayAlertIcon = null;
    tray.setToolTip(`${APP_NAME} v${APP_VERSION}`);
    tray.setContextMenu(
      Menu.buildFromTemplate([
        {
          label: '打开主窗口',
          click: () => {
            if (mainWindow) {
              mainWindow.show();
              mainWindow.focus();
            }
          },
        },
        {
          label: '刷新联系人',
          click: () => client && client.broadcastEntry(1),
        },
        {
          label: '设置…',
          click: () => {
            showMainWindow();
            sendToRenderer('app:open-settings');
          },
        },
        { type: 'separator' },
        {
          label: '退出',
          click: () => {
            isQuitting = true;
            app.quit();
          },
        },
      ])
    );
    tray.on('click', () => {
      if (!mainWindow) return;
      if (mainWindow.isVisible()) mainWindow.hide();
      else {
        mainWindow.show();
        mainWindow.focus();
      }
    });
    // 启动时把历史未读数同步到菜单栏
    updateUnreadIndicators();
  } catch (e) {
    tray = null;
  }
}

// ---------- IPC ----------
// 本机局域网 IPv4，用于侧栏展示
function getLocalIpv4() {
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)) {
    for (const net of nets[name] || []) {
      if (net.family === 'IPv4' && !net.internal) return net.address;
    }
  }
  return '';
}

function setupIpc() {
  ipcMain.handle('app:bootstrap', () => ({
    config,
    peers: client ? client.getPeers() : [],
    groups,
    localIp: getLocalIpv4(),
    // 只传未读计数，历史由渲染层在切换会话时按需拉取（避免启动时灌入全部记录）
    history: {
      unread: history.unread,
      unreadGroups: history.unreadGroups,
    },
    version: APP_VERSION,
    logDir: LOG_DIR,
    platform: process.platform,
  }));

  ipcMain.handle('config:get', () => config);

  // B2：主题（跟随系统 / 浅色 / 深色）
  ipcMain.handle('theme:get', () => ({
    theme: nativeTheme.themeSource,
    shouldUseDarkColors: nativeTheme.shouldUseDarkColors,
  }));
  ipcMain.handle('theme:set', (_e, { theme } = {}) => {
    if (theme === 'light' || theme === 'dark' || theme === 'system') {
      try {
        nativeTheme.themeSource = theme;
      } catch (e) {
        // 忽略不支持的平台
      }
    }
    return { theme: nativeTheme.themeSource, shouldUseDarkColors: nativeTheme.shouldUseDarkColors };
  });
  nativeTheme.on('updated', () => {
    sendToRenderer('theme:change', { shouldUseDarkColors: nativeTheme.shouldUseDarkColors });
  });

  ipcMain.handle('config:save', (_e, patch) => {
    const clean = { ...(patch || {}) };
    if (clean.refreshInterval !== undefined) {
      const n = Number(clean.refreshInterval);
      clean.refreshInterval = Number.isFinite(n)
        ? Math.max(1, Math.min(60, Math.round(n)))
        : 1;
    }
    if (clean.scanSubnets !== undefined) {
      clean.scanSubnets = String(clean.scanSubnets || '').slice(0, 2000);
    }
    if (clean.port !== undefined) {
      const n = Number(clean.port);
      clean.port = Number.isInteger(n) && n >= 1 && n <= 65535 ? n : config.port;
    }
    if (clean.userName !== undefined) {
      clean.userName =
        String(clean.userName || '')
          .replace(/[\r\n]/g, ' ')
          .trim()
          .slice(0, 24) || config.userName;
    }
    if (clean.hostName !== undefined) {
      clean.hostName =
        String(clean.hostName || '')
          .replace(/[\r\n]/g, ' ')
          .trim()
          .slice(0, 64) || config.hostName;
    }
    if (clean.groupName !== undefined) {
      clean.groupName = String(clean.groupName || '')
        .replace(/[\r\n]/g, ' ')
        .trim()
        .slice(0, 24);
    }
    if (clean.downloadDir !== undefined) {
      const dir = String(clean.downloadDir || '').trim();
      clean.downloadDir = dir || config.downloadDir;
    }
    for (const key of ['autoAccept', 'onlyTrusted', 'emojiCompat', 'closeToTray', 'sound']) {
      if (clean[key] !== undefined) clean[key] = !!clean[key];
    }
    if (clean.status !== undefined) {
      clean.status =
        String(clean.status || '')
          .replace(/[\r\n]/g, ' ')
          .trim()
          .slice(0, 16) || '在线';
    }
    if (clean.deviceName !== undefined) {
      clean.deviceName =
        String(clean.deviceName || '')
          .replace(/[\r\n]/g, ' ')
          .trim()
          .slice(0, 32) ||
        config.deviceName ||
        os.hostname().replace(/\.local$/, '');
    }
    const next = saveConfig(clean);
    if (client) client.updateOptions(next);
    return next;
  });

  ipcMain.handle('config:restart', async () => {
    // 等 udp/tcp 真正关闭后再重新 bind，避免 Windows 上 EADDRINUSE
    if (client) {
      const old = client;
      client = null;
      try {
        await old.stop();
      } catch (e) {
        // 关闭失败不阻塞重建
      }
    }
    createClient();
    return true;
  });

  ipcMain.handle('config:chooseDir', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      properties: ['openDirectory', 'createDirectory'],
      defaultPath: config.downloadDir,
    });
    if (res.canceled || !res.filePaths.length) return null;
    return res.filePaths[0];
  });

  ipcMain.handle('peer:refresh', async () => {
    if (!client) return [];
    // 主动探测：对端异常退出时不会广播 BR_EXIT，只靠广播刷新识别不到下线。
    // 探测后未响应的联系人会被移出在线集合并通知界面。
    return client.probePeers(1600);
  });

  ipcMain.handle('peer:list', () => (client ? client.getPeers() : []));

  ipcMain.handle('security:get', (_e, { peerKey }) => {
    if (!client) return null;
    const info = client.getSecurityInfo(String(peerKey || ''));
    // 补充平台/系统加密可用性：Windows 上 DPAPI 不可用时私钥实际没有系统级保护，需要显式警告。
    // macOS 走 getWindowsSystemProtection 的平台守卫分支，不会触碰系统钥匙串。
    const systemProtection = getWindowsSystemProtection();
    return {
      ...info,
      platform: process.platform,
      systemProtection,
      // macOS 只表示“平台支持钥匙串”，实际是否可用留到用户点击按钮时再探测
      keychainAvailable: process.platform === 'darwin',
      identityRecovered: !!(client.security && client.security.recoveredIdentity),
    };
  });

  ipcMain.handle('security:pair', (_e, { peerKey }) =>
    client ? client.beginPairing(String(peerKey || '')) : { ok: false, error: '客户端未就绪' }
  );

  ipcMain.handle('security:pairConfirm', (_e, { peerKey }) =>
    client ? client.confirmPairing(String(peerKey || '')) : { ok: false, error: '客户端未就绪' }
  );

  ipcMain.handle('security:pairCancel', (_e, { peerKey }) =>
    client ? client.cancelPairing(String(peerKey || '')) : { ok: false, error: '客户端未就绪' }
  );

  ipcMain.handle('security:ignoreChange', (_e, { peerKey }) =>
    client ? client.ignorePeerChange(String(peerKey || '')) : { ok: false, error: '客户端未就绪' }
  );

  ipcMain.handle('security:protectIdentity', () => {
    if (!client) return { ok: false, error: '客户端未就绪' };
    if (process.platform !== 'darwin') {
      return { ok: false, error: '仅 macOS 支持存入系统钥匙串' };
    }
    // 这里是唯一允许访问系统钥匙串的入口：只有用户主动点击“存入系统钥匙串”才会走到。
    return client.protectIdentity((value) => {
      if (!safeStorage.isEncryptionAvailable()) throw new Error('系统钥匙串不可用');
      return safeStorage.encryptString(value).toString('base64');
    });
  });

  // 撤销钥匙串保护：把私钥改回秋鸿自己的本地文件，之后启动不再需要系统授权。
  ipcMain.handle('security:unprotectIdentity', () => {
    if (!client) return { ok: false, error: '客户端未就绪' };
    if (process.platform !== 'darwin') {
      return { ok: false, error: '仅 macOS 支持从系统钥匙串移除' };
    }
    return client.unprotectIdentity((value) => safeStorage.decryptString(Buffer.from(value, 'base64')));
  });

  // 推广记录只是“发过就不重复发”，不需要保留全部历史；超过 500 条按时间清最旧
  function trimPromoPeers() {
    const map = config && config.promoPeers;
    if (!map) return;
    const keys = Object.keys(map);
    if (keys.length <= 500) return;
    keys.sort((a, b) => (map[a] || 0) - (map[b] || 0));
    for (let i = 0; i < keys.length - 500; i++) delete map[keys[i]];
  }

  ipcMain.handle('message:send', (_e, { peerKey, text, needRead }) => {
    if (!client) return null;
    let body = applyEmojiCompat(text);
    const peer = client.peers.get(peerKey);
    const promoKey =
      peer && (peer.userName || peer.hostName)
        ? `${peer.userName || ''}@${peer.hostName || ''}`
        : peerKey;
    const shouldPromo = !!(
      peer &&
      peer.app !== 'qiuhong' &&
      promoKey &&
      !config.promoPeers[promoKey]
    );
    if (shouldPromo) {
      body += '\n我在用秋鸿，支持加密通信，你看看。https://gitee.com/gw-tools/qiuhong';
    }
    const res = client.sendText(peerKey, body, { needRead: needRead !== false });
    if (!res) {
      // 联系人已不在在线集合里（刷新/探测时判定为离线，或对方已退出），直接说明原因
      const entry = buildFailedEntry(body, PEER_OFFLINE_TEXT);
      pushHistory(peerKey, entry);
      return entry;
    }
    if (res.blocked || res.error) {
      const entry = buildFailedEntry(body, res.error || '发送失败');
      pushHistory(peerKey, entry);
      return entry;
    }
    if (shouldPromo) {
      config.promoPeers[promoKey] = Date.now();
      trimPromoPeers();
      saveConfig({ promoPeers: config.promoPeers });
    }
    markTrusted(peerKey);
    const entry = {
      id: newEntryId('out'),
      packetNo: res.packetNo,
      dir: 'out',
      text: body,
      time: res.time,
      status: 'sent',
      encrypted: !!res.encrypted,
      securityState: res.securityState || 'plain',
      files: [],
    };
    pushHistory(peerKey, entry);

    const ackKey = `${peerKey}:${res.packetNo}`;
    const timer = setTimeout(() => {
      pendingAckTimers.delete(ackKey);
      const list = history.peers[peerKey] || [];
      const target = list.find((m) => m.dir === 'out' && m.packetNo === res.packetNo);
      if (target && (target.status === 'sent' || target.status === 'delivered')) {
        target.status = 'failed';
        // 对方仍在在线集合里才说明是没收到确认；已被判定下线的直接说明对方已下线
        const peerNow = client.peers.get(peerKey);
        const offline = !peerNow || peerNow.online === false;
        const peerSec = peerNow && peerNow.security;
        if (peerSec && peerSec.blockedReason) {
          // 对方因密钥变更拒绝通信：文案必须与本机所处的位置一致
          // （未变更方：对端变了所以我方拒绝；变更方：我方变了所以对端拒绝）
          target.failReason = peerSec.blockedReason;
        } else if (offline) {
          target.failReason = PEER_OFFLINE_TEXT;
        } else {
          target.failReason = '发送失败：未收到对方确认';
        }
        markHistoryPeer(peerKey);
        saveHistory();
        sendToRenderer('message:status', {
          peerKey,
          packetNo: res.packetNo,
          status: 'failed',
          reason: target.failReason,
        });
      }
    }, ACK_TIMEOUT_MS);
    pendingAckTimers.set(ackKey, timer);
    return entry;
  });

  ipcMain.handle('file:choose', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      properties: ['openFile', 'multiSelections'],
    });
    if (res.canceled) return [];
    return res.filePaths;
  });

  ipcMain.handle('file:chooseFolder', async () => {
    const res = await dialog.showOpenDialog(mainWindow, {
      properties: ['openDirectory'],
    });
    if (res.canceled || !res.filePaths.length) return { paths: [], relativeNames: {}, error: '' };
    // 只把目录本身交给界面暂存；具体文件在真正发送时展开，避免显示几百个文件。
    return { paths: [res.filePaths[0]], relativeNames: {}, error: '' };
  });

  ipcMain.handle('file:send', async (_e, { peerKey, paths, text, plainOnce, relativeNames }) => {
    if (!client) return null;
    const expanded = await expandSendPaths(paths, relativeNames);
    if (expanded.error) return expanded;
    const caption = applyEmojiCompat(text || '');
    // 大文件是否需要「本次不加密」由界面询问，结果只作用于本次调用
    const res = client.sendFiles(peerKey, expanded.paths, caption, {
      plainOnce: !!plainOnce,
      relativeNames: expanded.relativeNames,
    });
    if (!res) {
      // 对方已不在在线集合：明确说明是对方已下线，而不是笼统的“文件发送失败”
      return { error: PEER_OFFLINE_FILE, status: 'failed' };
    }
    if (res.blocked || res.error) return res;
    markTrusted(peerKey);
    const filePeer = client.peers.get(peerKey);
    const entry = {
      id: newEntryId('out'),
      packetNo: res.packetNo,
      dir: 'out',
      text: caption || '',
      time: res.time,
      status: 'sent',
      encrypted: !!res.encrypted,
      securityState: res.securityState || 'plain',
      // 记录原始接收设备：之后对方从聊天记录“重新接收”时据此校验
      toDeviceId: (filePeer && filePeer.deviceId) || '',
      files: res.files.map((f) => ({
        id: f.id,
        name: f.name,
        size: f.size,
        path: f.path,
        folder: folderNameOfFile(f, expanded.folderByPath),
        status: 'sent',
        progress: 0,
        transferId: '',
      })),
    };
    pushHistory(peerKey, entry);
    rememberOutgoingFiles(
      peerKey,
      res.packetNo,
      peerKey,
      entry.id,
      entry.files.map((f) => f.id),
      ''
    );
    return entry;
  });

  ipcMain.handle('file:totalSize', async (_e, { paths }) => {
    let total = 0;
    for (const p of paths || []) {
      try {
        const stat = await fs.promises.stat(p);
        if (stat.isDirectory()) {
          const found = await collectFolderFiles(p);
          for (const file of found) {
            try {
              total += (await fs.promises.stat(file)).size;
            } catch (e) {
              // 忽略读取失败的单个文件
            }
          }
        } else if (stat.isFile()) {
          total += stat.size;
        }
      } catch (e) {
        // 无法读取的文件由发送流程提示
      }
    }
    return total;
  });

  ipcMain.handle('file:cancelSend', (_e, { peerKey, packetNo, fileId }) => {
    if (!client) return false;
    const ok = client.cancelSend(peerKey, packetNo, fileId);
    if (ok) log('info', `本机停止发送文件 ${peerKey} 文件 ${fileId}`);
    return ok;
  });

  ipcMain.handle('transfer:cancel', (_e, { transferId }) => {
    if (!client) return false;
    const ok = client.cancelTransfer(transferId);
    if (ok) log('info', `本机停止接收文件 ${transferId}`);
    return ok;
  });

  ipcMain.handle(
    'transfer:accept',
    (_e, { transferId, peerKey, packetNo, fileId, name, size }) => {
      if (!client) return false;
      if (client.acceptTransfer(transferId)) return true;
      // 应用重启后内存里的传输记录已不存在：按历史包号向对方发起复活，确认后自动开始下载
      if (peerKey && !String(peerKey).startsWith('g:') && packetNo != null && fileId != null) {
        const res = client.requestRevive(peerKey, packetNo, fileId, {
          name,
          size,
          autoAccept: true,
        });
        return !!(res && res.ok);
      }
      return false;
    }
  );

  ipcMain.handle('transfer:acceptMessage', (_e, { peerKey, packetNo }) => {
    if (!client) return false;
    client.acceptMessageFiles(peerKey, packetNo);
    return true;
  });

  ipcMain.handle('transfer:reject', (_e, { transferId }) => {
    if (!client) return false;
    const ok = client.rejectTransfer(transferId);
    if (ok) log('info', `本机拒绝接收文件 ${transferId}，已通知发送方`);
    return ok;
  });

  // 从聊天记录复活一份已经超时/中断的入站文件：请求发送方重新登记，成功后回到“等待接收”
  ipcMain.handle('transfer:revive', (_e, { peerKey, packetNo, fileId, name, size }) => {
    if (!client) return { ok: false, error: '客户端未就绪' };
    const res = client.requestRevive(peerKey, packetNo, fileId, { name, size });
    if (res.ok) log('info', `请求对方重新建立文件连接 ${peerKey} 包号 ${packetNo} 文件 ${fileId}`);
    return res;
  });

  ipcMain.handle('unread:clear', (_e, { peerKey }) => {
    history.unread[peerKey] = 0;
    markHistoryMeta();
    saveHistory();
    if (client) client.markRead(peerKey);
    updateUnreadIndicators();
    return true;
  });

  ipcMain.handle('history:get', (_e, { peerKey }) => {
    return history.peers[peerKey] || [];
  });

  ipcMain.handle('history:clear', (_e, { peerKey }) => {
    history.peers[peerKey] = [];
    history.unread[peerKey] = 0;
    markHistoryPeer(peerKey);
    markHistoryMeta();
    saveHistory();
    updateUnreadIndicators();
    return true;
  });

  // ---- 群聊 ----
  ipcMain.handle('group:list', () => groups);

  ipcMain.handle('group:create', (_e, { name, members, ids }) => {
    const id = `g-${crypto.randomUUID()}`;
    const own = selfIdentity();
    const ownDevice =
      client && client.security && client.security.localInfo
        ? (client.security.localInfo() || {}).deviceId || ''
        : '';
    const list = [];
    const idList = [];
    const givenIds = Array.isArray(ids) ? ids : [];
    (members || []).forEach((m, i) => {
      const member = m ? String(m) : '';
      if (!member || list.includes(member)) return;
      list.push(member);
      idList.push(validStableId(givenIds[i]) ? givenIds[i] : '');
    });
    const ownIdx = list.indexOf(own);
    if (ownIdx === -1) {
      list.push(own);
      idList.push(validStableId(ownDevice) ? ownDevice : '');
    } else if (!idList[ownIdx] && validStableId(ownDevice)) {
      idList[ownIdx] = ownDevice;
    }
    if (list.length > MAX_GROUP_MEMBERS) {
      log('创建群聊失败：成员数超过上限', list.length);
      return null;
    }
    const group = {
      id,
      name: String(name || '').trim().slice(0, 24) || '群聊',
      members: list,
      memberIds: idList,
      createdAt: Date.now(),
    };
    groups.push(group);
    saveGroups();
    if (!history.groups[id]) history.groups[id] = [];
    history.unreadGroups[id] = 0;
    markHistoryGroup(id);
    markHistoryMeta();
    saveHistory();
    return group;
  });

  ipcMain.handle('group:remove', (_e, { groupId }) => {
    groups = groups.filter((g) => g.id !== groupId);
    delete history.groups[groupId];
    delete history.unreadGroups[groupId];
    historyDirtyGroups.delete(groupId);
    try {
      fs.unlinkSync(historyFileOf('group', groupId));
    } catch (e) {
      // 文件不存在时忽略
    }
    saveGroups();
    markHistoryMeta();
    saveHistory();
    updateUnreadIndicators();
    return true;
  });

  ipcMain.handle('group:history', (_e, { groupId }) => history.groups[groupId] || []);

  ipcMain.handle('group:clearUnread', (_e, { groupId }) => {
    history.unreadGroups[groupId] = 0;
    markHistoryMeta();
    saveHistory();
    if (client) {
      const list = history.groups[groupId] || [];
      for (const m of list) {
        if (m.dir === 'in' && m.requiresRead && m.senderKey) {
          client.markRead(m.senderKey, m.packetNo);
        }
      }
    }
    updateUnreadIndicators();
    return true;
  });

  ipcMain.handle('group:clearHistory', (_e, { groupId }) => {
    history.groups[groupId] = [];
    history.unreadGroups[groupId] = 0;
    markHistoryGroup(groupId);
    markHistoryMeta();
    saveHistory();
    updateUnreadIndicators();
    return true;
  });

  ipcMain.handle('group:sendText', async (_e, { groupId, text, needRead }) => {
    if (!client || !text) return null;
    const group = groups.find((g) => g.id === groupId);
    if (!group) return null;
    const peers = resolveGroupPeers(group);
    if (!peers.length) return null;
    const meta = groupMetaOf(group);
    const body = applyEmojiCompat(text);
    // 群消息要逐成员复制且带 GX 扩展，按 UTF-8 字节提前拦截，避免每个成员都失败
    if (Buffer.byteLength(body, 'utf8') > 40 * 1024) {
      const entry = buildFailedEntry(body, '群消息过长，请改用文件发送');
      entry.senderName = config.userName;
      entry.memberResults = [];
      entry.securitySummary = groupSecuritySummary([]);
      entry.groupTotal = 0;
      entry.deliveredCount = 0;
      entry.readCount = 0;
      if (!history.groups[groupId]) history.groups[groupId] = [];
      history.groups[groupId].push(entry);
      trimGlobalHistory();
      markHistoryGroup(groupId);
      saveHistory();
      return entry;
    }
    const deliveries = [];
    const memberResults = [];
    const sent = await runInBatches(peers, 8, (peer) => ({
      peer,
      res: client.sendText(peer.key, body, {
        needRead: needRead !== false,
        group: groupMetaForPeer(group, meta, peer),
      }),
    }));
    for (const item of sent) {
      const peer = item.peer;
      const res = item.res;
      if (res && !res.blocked && !res.error) {
        deliveries.push({ peerKey: peer.key, packetNo: res.packetNo });
        memberResults.push({
          peerKey: peer.key,
          name: peer.name,
          status: 'sent',
          packetNo: res.packetNo,
          encrypted: !!res.encrypted,
          securityState: res.securityState || 'plain',
        });
      } else {
        memberResults.push({
          peerKey: peer.key,
          name: peer.name,
          status: res && res.blocked ? 'blocked' : 'failed',
          error: (res && res.error) || '发送失败',
        });
      }
    }
    const securitySummary = groupSecuritySummary(memberResults);
    if (!deliveries.length) {
      const reason = securitySummary.blockedCount
        ? '群消息未发送：所有在线成员均被安全策略阻止'
        : '群消息发送失败';
      const entry = buildFailedEntry(body, reason);
      entry.senderName = config.userName;
      entry.memberResults = memberResults;
      entry.securitySummary = securitySummary;
      entry.groupTotal = 0;
      entry.deliveredCount = 0;
      entry.readCount = 0;
      if (!history.groups[groupId]) history.groups[groupId] = [];
      history.groups[groupId].push(entry);
      trimGlobalHistory();
      markHistoryGroup(groupId);
      saveHistory();
      return entry;
    }
    const time = Date.now();
    const entry = {
      id: newEntryId('out'),
      packetNo: deliveries[0].packetNo,
      dir: 'out',
      text: body,
      time,
      status: 'sending',
      files: [],
      senderName: config.userName,
      memberResults,
      securitySummary,
      sendWarning:
        securitySummary.blockedCount + securitySummary.failedCount > 0
          ? `${securitySummary.blockedCount + securitySummary.failedCount} 位成员未发送`
          : '',
      groupTotal: deliveries.length,
      deliveredCount: 0,
      readCount: 0,
    };
    if (!history.groups[groupId]) history.groups[groupId] = [];
    history.groups[groupId].push(entry);
    trimGlobalHistory();
    markHistoryGroup(groupId);
    saveHistory();
    beginGroupReceipt(entry, groupId, deliveries);
    for (const d of deliveries) {
      const key = `${d.peerKey}:${d.packetNo}`;
      outgoingGroupPackets.set(key, { groupId, entryId: entry.id, key });
    }
    return entry;
  });

  ipcMain.handle('group:sendFiles', async (_e, { groupId, paths, text }) => {
    if (!client || !paths || !paths.length) return null;
    const group = groups.find((g) => g.id === groupId);
    if (!group) return null;
    const peers = resolveGroupPeers(group);
    if (!peers.length) return null;
    const expanded = await expandSendPaths(paths, null);
    if (expanded.error) return expanded;
    const payloadError = groupFilePayloadError(expanded.paths, expanded.relativeNames, text);
    if (payloadError) return { error: payloadError };
    const meta = groupMetaOf(group);
    const caption = applyEmojiCompat(text || '');
    const deliveries = [];
    const memberResults = [];
    let firstFiles = null;
    const sent = await runInBatches(peers, 8, (peer) => ({
      peer,
      res: client.sendFiles(peer.key, expanded.paths, caption, {
        group: groupMetaForPeer(group, meta, peer),
        relativeNames: expanded.relativeNames,
      }),
    }));
    for (const item of sent) {
      const peer = item.peer;
      const res = item.res;
      if (res && !res.blocked && !res.error) {
        deliveries.push({
          peerKey: peer.key,
          packetNo: res.packetNo,
          fileIds: (res.files || []).map((f) => f.id),
        });
        memberResults.push({
          peerKey: peer.key,
          name: peer.name,
          status: 'sent',
          packetNo: res.packetNo,
          encrypted: !!res.encrypted,
          securityState: res.securityState || 'plain',
        });
        if (!firstFiles) firstFiles = res.files;
      } else {
        memberResults.push({
          peerKey: peer.key,
          name: peer.name,
          status: res && res.blocked ? 'blocked' : 'failed',
          error: (res && res.error) || '发送失败',
        });
      }
    }
    const securitySummary = groupSecuritySummary(memberResults);
    if (!deliveries.length) {
      return {
        blocked: securitySummary.blockedCount > 0,
        error: securitySummary.blockedCount
          ? '群文件未发送：所有在线成员均被安全策略阻止'
          : '群文件发送失败',
        memberResults,
        securitySummary,
      };
    }
    const time = Date.now();
    const entry = {
      id: newEntryId('out'),
      packetNo: deliveries[0].packetNo,
      dir: 'out',
      text: caption || '',
      time,
      status: 'sent',
      files: (firstFiles || []).map((f) => ({
        id: f.id,
        name: f.name,
        size: f.size,
        path: f.path,
        folder: folderNameOfFile(f, expanded.folderByPath),
        status: 'sent',
        progress: 0,
        transferId: '',
      })),
      senderName: config.userName,
      memberResults,
      securitySummary,
      sendWarning:
        securitySummary.blockedCount + securitySummary.failedCount > 0
          ? `${securitySummary.blockedCount + securitySummary.failedCount} 位成员未发送`
          : '',
      groupTotal: deliveries.length,
      deliveredCount: 0,
      readCount: 0,
    };
    if (!history.groups[groupId]) history.groups[groupId] = [];
    history.groups[groupId].push(entry);
    trimGlobalHistory();
    markHistoryGroup(groupId);
    saveHistory();
    beginGroupReceipt(entry, groupId, deliveries);
    for (const d of deliveries) {
      const key = `${d.peerKey}:${d.packetNo}`;
      outgoingGroupPackets.set(key, { groupId, entryId: entry.id, key });
      rememberOutgoingFiles(d.peerKey, d.packetNo, `g:${groupId}`, entry.id, d.fileIds, groupId);
    }
    return entry;
  });

  ipcMain.handle('shell:openPath', (_e, { target }) => {
    if (!target || !allowedLocalPath(target)) return false;
    shell.openPath(target);
    return true;
  });

  ipcMain.handle('shell:showItem', (_e, { target }) => {
    if (!target || !allowedLocalPath(target)) return false;
    shell.showItemInFolder(target);
    return true;
  });

  ipcMain.handle('shell:openExternal', async (_e, { url }) => {
    const u = String(url || '');
    // 只允许 http/https/mailto，与正文链接点击的白名单保持一致
    if (!/^(https?|mailto):/i.test(u)) return false;
    try {
      await shell.openExternal(u);
    } catch (_) {
      /* ignore */
    }
    return true;
  });

  ipcMain.handle('app:quit', () => {
    isQuitting = true;
    app.quit();
  });

  ipcMain.handle('app:minimize', () => {
    if (mainWindow) mainWindow.minimize();
  });

  ipcMain.handle('app:toggleMaximize', () => {
    if (!mainWindow) return false;
    if (mainWindow.isMaximized()) mainWindow.unmaximize();
    else mainWindow.maximize();
    return mainWindow.isMaximized();
  });

  ipcMain.handle('app:close', () => {
    // 走 close 流程，保留「关闭到托盘」设置
    if (mainWindow) mainWindow.close();
  });

  ipcMain.handle('app:version', () => APP_VERSION);

  // 许可协议随包分发（asar 内 LICENSE），应用内可查看全文
  ipcMain.handle('app:license', () => {
    try {
      const file = path.join(app.getAppPath(), 'LICENSE');
      return fs.readFileSync(file, 'utf8').slice(0, 20000);
    } catch (e) {
      return '未找到许可协议文件。';
    }
  });

  ipcMain.handle('app:openLogs', () => {
    try {
      fs.mkdirSync(LOG_DIR, { recursive: true });
    } catch (e) {
      // ignore
    }
    shell.openPath(LOG_DIR);
    return LOG_FILE;
  });

  ipcMain.on('log:renderer', (_e, payload) => {
    const level = payload && payload.level === 'error' ? 'ERROR' : 'INFO';
    // 渲染层日志可能夹带换行/超长堆栈，压成单行并截断，防止伪造日志行或撑爆日志
    const message = String(payload && payload.message ? payload.message : '')
      .replace(/[\r\n]+/g, ' ')
      .slice(0, 2000);
    writeLog(level, [`[renderer] ${message}`]);
  });

  ipcMain.on('ui:ready', () => {
    log('ui:ready');
    if (!isScreenshotMode) return;
    setTimeout(captureAndQuit, 900);
  });
}

let captured = false;
async function captureAndQuit() {
  if (captured || !mainWindow) return;
  captured = true;
  try {
    const image = await mainWindow.webContents.capturePage();
    const out = '/tmp/qh-shot.png';
    fs.writeFileSync(out, image.toPNG());
    log('screenshot saved', out);
  } catch (e) {
    log('screenshot failed', String(e && e.stack ? e.stack : e));
  }
  isQuitting = true;
  app.quit();
}

// ---------- 生命周期 ----------
if (gotSingleLock) app
  .whenReady()
  .then(() => {
    log(`=== ${APP_NAME} v${APP_VERSION} 启动 ===`, {
      args: process.argv,
      screenshot: isScreenshotMode,
      appPath: app.getAppPath(),
      userData: app.getPath('userData'),
      logFile: LOG_FILE,
      electron: process.versions.electron,
      node: process.versions.node,
      platform: `${process.platform} ${process.arch}`,
    });
    migrateLegacyData();
    loadConfig();
    loadKnownPeers();
    loadTrustedDevices();
    loadHistory();
    loadGroups();
    cleanupPartFiles(config.downloadDir);
    cleanupReservations(config.downloadDir);
    // 联系人记录与下载残留各做一次低频维护；unref 不阻止应用退出
    const pruneTimer = setInterval(() => {
      pruneKnownPeers();
      cleanupPartFiles(config.downloadDir);
      cleanupReservations(
        config.downloadDir,
        0,
        client ? client.activeReservationPaths() : null
      );
    }, 60 * 60 * 1000);
    if (pruneTimer.unref) pruneTimer.unref();
    setupIpc();
    createMenu();
    createWindow();
    // 托盘与网络服务延后一轮事件循环，优先让窗口尽快出现
    setImmediate(() => {
      createTray();
      if (!isScreenshotMode) {
        createClient();
        watchLegacyMigration();
      } else setTimeout(captureAndQuit, 6000);
    });

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
      else if (mainWindow) mainWindow.show();
    });

    // 系统唤醒或解锁后立即补发上线广播：休眠期间对方会因超时判定离线，
    // 醒来后不必等下一个刷新周期，也不用手动点刷新。
    const announce = () => {
      if (client) client.announcePresence();
    };
    powerMonitor.on('suspend', () => log('系统休眠'));
    powerMonitor.on('resume', () => {
      log('系统唤醒，补发上线广播');
      announce();
    });
    powerMonitor.on('unlock-screen', announce);
  })
  .catch((err) => {
    log('app ready failed', String(err && err.stack ? err.stack : err));
    dialog.showErrorBox(`${APP_NAME}启动失败`, String(err && err.message ? err.message : err));
  });

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => {
  isQuitting = true;
  flushKnownPeers();
  if (client) {
    client.stop();
    // 退出前抹掉内存中的长期私钥（best-effort）
    try {
      if (client.security && typeof client.security.dispose === 'function') client.security.dispose();
    } catch (e) {
      /* ignore */
    }
  }
  // 无论防抖/异步写是否在飞行中，都把脏数据同步原子落盘到分文件历史里
  historySavePending = false;
  try {
    flushHistorySync();
  } catch (e) {
    /* ignore */
  }
});
