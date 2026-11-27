'use strict';

// 浏览器预览模式（直接双击 index.html 时）使用的最小假 API
const previewApi = {
  isScreenshot: true,
  bootstrap: async () => ({
    config: {},
    peers: [],
    history: { peers: {}, unread: {} },
  }),
  uiReady: () => {},
  on: () => () => {},
  saveConfig: async (patch) => patch,
  getTheme: async () => ({ theme: 'system', shouldUseDarkColors: false }),
  setTheme: async () => ({}),
  restartNetwork: async () => true,
  chooseDir: async () => null,
  refreshPeers: async () => [],
  listPeers: async () => [],
  getSecurityInfo: async () => null,
  beginPairing: async () => ({ ok: false, error: '预览模式不可用' }),
  confirmPairing: async () => ({ ok: false, error: '预览模式不可用' }),
  cancelPairing: async () => ({ ok: false, error: '预览模式不可用' }),
  protectIdentity: async () => ({ ok: false, error: '预览模式不可用' }),
  unprotectIdentity: async () => ({ ok: false, error: '预览模式不可用' }),
  sendText: async () => null,
  chooseFiles: async () => [],
  fileTotalSize: async () => 0,
  cancelSend: async () => false,
  cancelTransfer: async () => false,
  chooseFolder: async () => ({ paths: [], relativeNames: {}, error: '' }),
  sendFiles: async () => null,
  acceptTransfer: async () => false,
  acceptMessageFiles: async () => false,
  rejectTransfer: async () => false,
  clearUnread: async () => true,
  getHistory: async () => [],
  clearHistory: async () => true,
  listGroups: async () => [],
  createGroup: async () => null,
  removeGroup: async () => true,
  getGroupHistory: async () => [],
  clearGroupUnread: async () => true,
  clearGroupHistory: async () => true,
  sendGroupText: async () => null,
  sendGroupFiles: async () => null,
  openPath: async () => true,
  showItem: async () => true,
  quit: async () => true,
  minimize: async () => true,
  toggleMaximize: async () => false,
  closeWindow: async () => true,
  version: async () => '1.1.0',
  openLogs: async () => '',
  log: () => {},
};

// 在 Electron 里如果 preload 失败，window.api 会缺失；此时不能退回预览假数据，
// 必须显示明确的初始化失败面板，避免用户误以为“只是没联系人”。
const preloadMissing = !window.api && /Electron/i.test(navigator.userAgent);
const bridge = window.api || previewApi;

function showInitFailure() {
  const wrap = document.createElement('div');
  wrap.setAttribute('role', 'alert');
  wrap.style.cssText =
    'position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:32px;' +
    'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#eef3fa;color:#1f2d3d;';
  const box = document.createElement('div');
  box.style.cssText =
    'max-width:520px;line-height:1.7;background:#fff;border:1px solid #d7e2f0;border-radius:12px;' +
    'padding:24px 28px;box-shadow:0 8px 24px rgba(31,45,61,.08);';
  const title = document.createElement('h2');
  title.textContent = '秋鸿初始化失败';
  title.style.cssText = 'margin:0 0 12px;font-size:18px;';
  const desc = document.createElement('p');
  desc.textContent =
    '界面脚本未能加载（preload 失败）。请退出后重新打开秋鸿；如果仍然出现，请把日志目录中的 qiuhong.log 发给开发者。';
  desc.style.cssText = 'margin:0 0 10px;font-size:14px;';
  const pathHint = document.createElement('p');
  pathHint.textContent = '日志位置：应用数据目录 / logs / qiuhong.log';
  pathHint.style.cssText = 'margin:0;font-size:13px;color:#5a6b7d;';
  box.appendChild(title);
  box.appendChild(desc);
  box.appendChild(pathHint);
  wrap.appendChild(box);
  document.body.innerHTML = '';
  document.body.appendChild(wrap);
}

window.addEventListener('error', (e) => {
  try {
    bridge.log('error', `${e.message} @ ${e.filename}:${e.lineno}:${e.colno}`);
  } catch (err) {
    // ignore
  }
});

window.addEventListener('unhandledrejection', (e) => {
  try {
    const reason = e.reason && e.reason.stack ? e.reason.stack : String(e.reason);
    bridge.log('error', `unhandledrejection: ${reason}`);
  } catch (err) {
    // ignore
  }
});

window.addEventListener('error', (e) => {
  console.error('[renderer error]', e.message, `${e.filename}:${e.lineno}`);
});
window.addEventListener('unhandledrejection', (e) => {
  const reason = e.reason && e.reason.stack ? e.reason.stack : String(e.reason);
  console.error('[unhandled rejection]', reason);
});

const state = {
  config: null,
  version: '1.1.0',
  peers: new Map(),
  groups: new Map(),
  messages: new Map(),
  unread: {},
  currentKey: null,
  filter: '',
  activeTab: 'contacts',
  collapsed: new Set(),
  pendingStatus: new Map(),
  pendingGroupStatus: new Map(),
  seenNew: new Set(),
  screenshot: !!(bridge && bridge.isScreenshot),
  selfIp: '',
  platform: 'darwin',
  securityPeerKey: null,
  // 聊天记录当前页码；null 表示停留在最新一页
  msgPage: null,
  // 拖入或选择后暂存、等待点击发送的文件
  stagedFiles: [],
};

// 新消息提示音：双音短铃 + 轻量谐波。旧版峰值仅 0.13，在系统音量较低时很容易被忽略；
// 这里把单音包络峰值提升到 0.34，并用压缩器吸收重叠峰值，避免削波和刺耳爆音。
const BEEP_PROFILE = Object.freeze({
  primaryPeak: 0.34,
  harmonicMix: 0.16,
  masterGain: 0.95,
  attack: 0.008,
  compressor: Object.freeze({ threshold: -12, knee: 24, ratio: 4, attack: 0.003, release: 0.12 }),
  notes: Object.freeze([
    Object.freeze({ at: 0, frequency: 880, duration: 0.16 }),
    Object.freeze({ at: 0.105, frequency: 1174.66, duration: 0.2 }),
  ]),
});

const AVATAR_PALETTES = [
  ['#5aa9f7', '#1f6fc7'],
  ['#62c2a6', '#2a927b'],
  ['#f2a65a', '#dd7a2a'],
  ['#a58cf0', '#7159d0'],
  ['#ef8f9d', '#cf5c6d'],
  ['#7fb2e5', '#4a7fb5'],
  ['#d7a35c', '#a9762f'],
  ['#7ac2d8', '#3b93ad'],
];

// 群成员上限（含自己），与主进程保持一致
const GROUP_MEMBER_LIMIT = 256;

// 聊天记录每页条数，避免一次性渲染过多消息导致卡顿
const MESSAGE_PAGE_SIZE = 100;

const STATUS_DOT = {
  '在线': { bg: '#57e389', shadow: 'rgba(87,227,137,.28)' },
  '忙碌': { bg: '#e8a23d', shadow: 'rgba(232,162,61,.28)' },
  '离开': { bg: '#97a3b0', shadow: 'rgba(151,163,176,.28)' },
};

function statusDotStyle(status) {
  return STATUS_DOT[status] || STATUS_DOT['在线'];
}

const EMOJIS = [
  '😀', '😁', '😂', '🤣', '😊', '😍', '😘', '🤔',
  '😎', '😭', '😡', '👍', '👏', '🙏', '💪', '🎉',
  '🔥', '❤️', '🌟', '☕', '🌹', '🍀', '😅', '😴',
  '🤝', '👌', '🙌', '💡', '📌', '✅', '❌', '⏰',
];

const $ = (id) => document.getElementById(id);

// 未选中会话时隐藏输入区，只展示空状态（图标 + 使用说明）
function setEmptyState(show) {
  $('emptyState').classList.toggle('hidden', !show);
  const pane = document.querySelector('.chat-pane');
  if (pane) pane.classList.toggle('is-empty', !!show);
}

function iconSvg(name, cls) {
  const span = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  if (cls) span.setAttribute('class', cls);
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#i-${name}`);
  span.appendChild(use);
  return span;
}

function hashString(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
  return h;
}

function avatarGradient(name) {
  const p = AVATAR_PALETTES[hashString(String(name)) % AVATAR_PALETTES.length];
  return `linear-gradient(145deg, ${p[0]}, ${p[1]})`;
}

function initialOf(name) {
  const s = String(name || '?').trim();
  return s ? s.slice(0, 1) : '?';
}

function createAvatar(name, cls, online) {
  const div = document.createElement('div');
  div.className = `contact-avatar ${cls || ''}`;
  div.style.background = avatarGradient(name);
  div.textContent = initialOf(name);
  if (online) {
    const dot = document.createElement('span');
    dot.className = 'presence';
    div.appendChild(dot);
  }
  return div;
}

function peerName(peer) {
  if (!peer) return '';
  return peer.nick || peer.name || peer.userName || '未知用户';
}

function peerSub(peer) {
  if (!peer) return '';
  const parts = [];
  if (peer.ip) parts.push(peer.ip);
  if (peer.group) parts.push(peer.group);
  return parts.join(' · ');
}

// 默认在线不额外占位；非默认状态或离开标记才展示
function peerStatusText(peer) {
  if (!peer) return '';
  let st = peer.status || '';
  if (st === '工作中') st = '在线'; // 兼容历史值
  if (st && st !== '在线') return st;
  return peer.absence ? '离开' : '';
}

// ---------------- 群聊辅助 ----------------
const GROUP_PREFIX = 'g:';

// 可执行 / 安装包类文件，接收时提示风险
const RISKY_FILE_RE = /\.(app|command|sh|pkg|dmg|exe|bat|cmd|scr|msi|vbs|jar|workflow|tool)$/i;

function isGroupKey(key) {
  return typeof key === 'string' && key.indexOf(GROUP_PREFIX) === 0;
}

function groupKeyOf(id) {
  return GROUP_PREFIX + id;
}

function groupIdFromKey(key) {
  return String(key).slice(GROUP_PREFIX.length);
}

function peerIdentity(peer) {
  return `${peer.userName || ''}@${peer.hostName || ''}`;
}

function groupOnlinePeers(group) {
  if (!group) return [];
  const legacy = new Set(group.members || []);
  const ids = new Set((group.memberIds || []).filter(Boolean));
  return Array.from(state.peers.values()).filter(
    (p) =>
      p.online !== false &&
      ((p.securitySigned && p.deviceId && ids.has(p.deviceId)) || legacy.has(peerIdentity(p)))
  );
}

function groupMemberCount(group) {
  return group && group.members ? group.members.length : 0;
}

function setVersionLabels() {
  const label = `v${state.version}`;
  const profile = $('profileVersion');
  if (profile) profile.textContent = label;
  const empty = $('emptyVersion');
  if (empty) empty.textContent = `${label} · 兼容内网通 / 飞鸽 / 飞秋`;
  const settings = $('settingsVersion');
  if (settings) settings.textContent = `秋鸿 ${label}`;
}

function timeText(ts) {
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function isSameDay(a, b) {
  const d1 = new Date(a);
  const d2 = new Date(b);
  return (
    d1.getFullYear() === d2.getFullYear() &&
    d1.getMonth() === d2.getMonth() &&
    d1.getDate() === d2.getDate()
  );
}

function dividerText(ts) {
  const d = new Date(ts);
  const now = new Date();
  if (isSameDay(ts, now)) return timeText(ts);
  const yest = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (isSameDay(ts, yest)) return `昨天 ${timeText(ts)}`;
  const date =
    d.getFullYear() === now.getFullYear()
      ? `${d.getMonth() + 1}月${d.getDate()}日`
      : `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日`;
  return `${date} ${timeText(ts)}`;
}

// 时间间隔超过 5 分钟或跨天时插入时间/日期分隔
const DIVIDER_GAP = 5 * 60 * 1000;
function needTimeDivider(ts, prevTs) {
  if (!prevTs) return true;
  return ts - prevTs > DIVIDER_GAP || !isSameDay(ts, prevTs);
}

function sizeText(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function speedText(bytesPerSec) {
  const n = Number(bytesPerSec) || 0;
  if (n <= 0) return '';
  return `${sizeText(n)}/s`;
}

// 定位文件按钮的文案：macOS 叫访达，Windows 叫资源管理器
function revealFileLabel() {
  return state.platform === 'darwin' ? '在访达中显示' : '打开所在文件夹';
}

function toast(message, duration = 2200) {
  const box = $('toast');
  box.textContent = message;
  box.classList.remove('hidden');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => box.classList.add('hidden'), duration);
}

function beep() {
  if (!state.config || !state.config.sound) return;
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    if (!beep.ctx) beep.ctx = new Ctx();
    const ctx = beep.ctx;
    const play = () => {
      const now = ctx.currentTime;
      // 总线压缩器只在双音重叠时介入，保证音量明显提升但不产生 >0 dBFS 削波。
      const master = ctx.createGain();
      const compressor = ctx.createDynamicsCompressor();
      master.gain.setValueAtTime(BEEP_PROFILE.masterGain, now);
      compressor.threshold.setValueAtTime(BEEP_PROFILE.compressor.threshold, now);
      compressor.knee.setValueAtTime(BEEP_PROFILE.compressor.knee, now);
      compressor.ratio.setValueAtTime(BEEP_PROFILE.compressor.ratio, now);
      compressor.attack.setValueAtTime(BEEP_PROFILE.compressor.attack, now);
      compressor.release.setValueAtTime(BEEP_PROFILE.compressor.release, now);
      master.connect(compressor).connect(ctx.destination);

      for (const note of BEEP_PROFILE.notes) {
        const start = now + note.at;
        const end = start + note.duration;
        const env = ctx.createGain();
        const harmonic = ctx.createGain();
        const tone = ctx.createOscillator();
        const overtone = ctx.createOscillator();
        tone.type = 'triangle';
        tone.frequency.setValueAtTime(note.frequency, start);
        overtone.type = 'sine';
        overtone.frequency.setValueAtTime(note.frequency * 2, start);
        harmonic.gain.setValueAtTime(BEEP_PROFILE.harmonicMix, start);
        env.gain.setValueAtTime(0.0001, start);
        env.gain.exponentialRampToValueAtTime(BEEP_PROFILE.primaryPeak, start + BEEP_PROFILE.attack);
        env.gain.exponentialRampToValueAtTime(0.0001, end);
        tone.connect(env);
        overtone.connect(harmonic).connect(env);
        env.connect(master);
        tone.start(start);
        tone.stop(end);
        overtone.start(start);
        overtone.stop(end);
      }
    };
    // 启动后一直没交互时 AudioContext 可能是 suspended，恢复后再出声
    if (ctx.state === 'suspended') {
      ctx.resume().then(play).catch(() => {});
    } else {
      play();
    }
  } catch (e) {
    // ignore
  }
}

// ---------------- 初始化 ----------------
// B2：根据偏好（system/light/dark）计算生效配色，写到 :root[data-colorscheme]。
// 'system' 时用 matchMedia 跟随系统；CSS 深色规则统一挂在 [data-colorscheme="dark"] 下，
// 这样系统模式与手动模式共用同一套规则，无需重复写媒体查询。
function applyTheme(theme) {
  const pref = ['light', 'dark', 'system'].includes(theme) ? theme : 'system';
  const effective =
    pref === 'system'
      ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
      : pref;
  const root = document.documentElement;
  root.dataset.theme = pref;
  root.dataset.colorscheme = effective;
  root.style.colorScheme = effective; // 让原生滚动条 / 表单控件跟随配色
}

async function init() {
  bindEvents();

  let data;
  try {
    data = await bridge.bootstrap();
  } catch (e) {
    data = { config: {}, peers: [], history: { peers: {}, unread: {} } };
  }

  state.platform = data.platform || state.platform;
  document.body.classList.add(`platform-${state.platform}`);
  const closeTrayLabel = $('cfgCloseToTrayLabel');
  if (closeTrayLabel) {
    closeTrayLabel.textContent =
      state.platform === 'win32' ? '关闭窗口时最小化到托盘' : '关闭窗口时最小化到菜单栏';
  }
  state.config = normalizeConfig(data.config || {});
  applyTheme(state.config.theme);
  bridge.on('theme:change', () => {
    // 仅在「跟随系统」时响应系统主题切换；手动选了浅色/深色则不被覆盖
    if (state.config && state.config.theme === 'system') applyTheme('system');
  });
  // 渲染层直接监听系统配色变化，避免依赖主进程往返
  try {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', () => {
      if (state.config && state.config.theme === 'system') applyTheme('system');
    });
  } catch (e) {
    // 旧环境不支持 matchMedia，忽略
  }
  state.selfIp = data.localIp || '';
  state.version = data.version || state.version;
  setVersionLabels();
  state.messages = new Map(Object.entries((data.history && data.history.peers) || {}));
  state.unread = (data.history && data.history.unread) || {};
  state.groups = new Map((data.groups || []).map((g) => [g.id, g]));
  const groupHist = (data.history && data.history.groups) || {};
  for (const [id, list] of Object.entries(groupHist)) {
    state.messages.set(groupKeyOf(id), list);
  }
  const groupUnread = (data.history && data.history.unreadGroups) || {};
  for (const [id, count] of Object.entries(groupUnread)) {
    state.unread[groupKeyOf(id)] = count;
  }
  (data.peers || []).forEach((peer) => {
    state.peers.set(peer.key, { ...peer, online: true });
  });

  if (state.screenshot) seedMock();

  renderSelf();
  renderContacts();
  updateChatHeader();
  renderMessages();

  if (state.currentKey) {
    await selectPeer(state.currentKey, true);
  }

  bridge.on('app:ready', (payload) => {
    if (!payload) return;
    state.config = normalizeConfig({ ...state.config, ...(payload.config || {}) });
    for (const [key, peer] of state.peers.entries()) {
      state.peers.set(key, { ...peer, online: false });
    }
    (payload.peers || []).forEach((peer) => {
      state.peers.set(peer.key, { ...state.peers.get(peer.key), ...peer, online: true });
    });
    (payload.groups || []).forEach((group) => {
      state.groups.set(group.id, group);
    });
    if (payload.history && payload.history.peers) {
      for (const [key, list] of Object.entries(payload.history.peers)) {
        if (!state.messages.has(key) || state.messages.get(key).length === 0) {
          state.messages.set(key, list);
        }
      }
      state.unread = payload.history.unread || state.unread;
    }
    if (payload.history && payload.history.groups) {
      for (const [id, list] of Object.entries(payload.history.groups)) {
        const key = groupKeyOf(id);
        if (!state.messages.has(key) || state.messages.get(key).length === 0) {
          state.messages.set(key, list);
        }
      }
      for (const [id, count] of Object.entries(payload.history.unreadGroups || {})) {
        state.unread[groupKeyOf(id)] = count;
      }
    }
    renderSelf();
    renderContacts();
    updateChatHeader();
    if (state.currentKey) renderMessages();
  });

  bridge.on('peer:update', (peer) => {
    if (!peer || !peer.key) return;
    const old = state.peers.get(peer.key);
    const merged = { ...old, ...peer, online: true };
    if (old && old.isNew) merged.isNew = true;
    state.peers.set(peer.key, merged);
    // 内容没变化（例如只是重复广播）就不重绘列表
    if (!old || contactSignature(old) !== contactSignature(merged)) {
      scheduleContactsRender();
    }
    if (peer.key === state.currentKey || (state.currentKey && isGroupKey(state.currentKey))) {
      updateChatHeader();
    }
  });

  bridge.on('security:event', (event) => {
    if (!event) return;
    if (event.peer && event.peer.key) {
      state.peers.set(event.peer.key, {
        ...state.peers.get(event.peer.key),
        ...event.peer,
        online: true,
      });
      scheduleContactsRender();
      if (event.peer.key === state.currentKey || isGroupKey(state.currentKey || '')) {
        updateChatHeader();
      }
    }
    if (
      [
        'key-changed',
        'key-changed-local',
        'key-changed-blocked',
        'capability-revoked',
        'authentication-failed',
        'plaintext-downgrade',
        'identity-rebuilt',
        'trust-rebuilt',
      ].includes(event.state)
    ) {
      toast(event.message || '通信已被安全策略阻止', 6000);
    }
  });

  bridge.on('security:pair', async (event) => {
    if (!event || !event.peerKey) return;
    const key = event.peerKey;
    if (event.peer) {
      state.peers.set(key, { ...state.peers.get(key), ...event.peer, online: true });
      scheduleContactsRender();
    }
    if (event.type === 'request' || event.type === 'code') {
      if (state.currentKey !== key) {
        await selectPeer(key, true);
        toast(
          `${(event.peer && event.peer.name) || '对方'} 发起私密配对，请核对确认码`,
          5000
        );
      }
      state.securityPeerKey = key;
      $('securityMask').classList.remove('hidden');
      const info = await bridge.getSecurityInfo(key);
      if (state.securityPeerKey === key) renderSecurityInfo(info);
      return;
    }
    if (event.type === 'done') {
      toast('私密配对已生效', 3500);
    } else if (event.type === 'cancelled') {
      toast('配对已取消', 3500);
    } else if (event.type === 'cancelled-remote') {
      toast('对方已取消配对', 4000);
      const pairingOpen = !$('securityPairAbort').classList.contains('hidden');
      const info = await bridge.getSecurityInfo(key);
      const target = state.peers.get(key);
      if (target && info && info.peer && info.peer.security) {
        target.security = info.peer.security;
      }
      if (pairingOpen && state.securityPeerKey === key) {
        state.securityPeerKey = null;
        $('securityMask').classList.add('hidden');
      } else if (state.securityPeerKey === key && info) {
        renderSecurityInfo(info);
      }
      updateSecurityButton();
      return;
    }
    if (state.securityPeerKey === key) {
      const info = await bridge.getSecurityInfo(key);
      if (info) renderSecurityInfo(info);
    }
  });

  bridge.on('peer:offline', (peer) => {
    if (!peer || !peer.key) return;
    const old = state.peers.get(peer.key);
    state.peers.set(peer.key, { ...old, ...peer, online: false });
    scheduleContactsRender();
    if (peer.key === state.currentKey) {
      updateChatHeader();
      renderMessages();
    } else if (state.currentKey && isGroupKey(state.currentKey)) {
      updateChatHeader();
      renderMessages();
    }
  });

  // 同一台设备换了 IP：把旧会话的消息/未读合并到新键，并切换当前会话
  bridge.on('peer:migrated', (payload) => {
    if (!payload || !payload.oldKey || !payload.newKey) return;
    const { oldKey, newKey } = payload;
    const oldList = state.messages.get(oldKey);
    if (oldList) {
      const merged = (state.messages.get(newKey) || []).concat(oldList);
      merged.sort((a, b) => (a.time || 0) - (b.time || 0));
      state.messages.set(newKey, merged);
      state.messages.delete(oldKey);
    }
    if (state.unread[oldKey]) {
      state.unread[newKey] = (state.unread[newKey] || 0) + state.unread[oldKey];
      delete state.unread[oldKey];
    }
    if (payload.peer) {
      const old = state.peers.get(newKey);
      state.peers.set(newKey, { ...old, ...payload.peer, online: true });
    }
    state.peers.delete(oldKey);
    if (state.currentKey === oldKey) {
      state.currentKey = newKey;
      selectPeer(newKey, true);
    } else {
      scheduleContactsRender();
      if (state.currentKey && isGroupKey(state.currentKey)) updateChatHeader();
    }
  });

  bridge.on('message:new', (payload) => {
    if (!payload || !payload.message) return;
    const key = payload.chatKey || payload.peerKey;
    if (!key) return;
    if (payload.peer && payload.peerKey) {
      state.peers.set(payload.peerKey, {
        ...state.peers.get(payload.peerKey),
        ...payload.peer,
        online: true,
      });
    }
    if (payload.group && payload.group.id) {
      state.groups.set(payload.group.id, payload.group);
    }
    const list = state.messages.get(key) || [];
    if (!list.some((m) => m.id === payload.message.id)) {
      list.push(payload.message);
    }
    state.messages.set(key, list);
    const unread = Number(payload.unread);
    state.unread[key] =
      Number.isFinite(unread) && unread >= 0 ? unread : (state.unread[key] || 0) + 1;

    // 收到文件消息时，即使正在看这个会话也要有明显提示，否则文件很容易被忽略。
    const incomingFiles = payload.message.dir === 'in' ? payload.message.files || [] : [];
    const isFileMsg = incomingFiles.length > 0;
    const fileNames = incomingFiles
      .map((f) => f.name)
      .filter(Boolean)
      .join('、')
      .slice(0, 60);
    const senderName = payload.group
      ? payload.group.name || '群聊'
      : (payload.peer && (payload.peer.name || payload.peer.userName)) || '联系人';

    // 所有新消息统一使用秋鸿自己的提示音，不再依赖系统通知音
    beep();

    if (key === state.currentKey) {
      appendMessageToView(payload.message);
      // 窗口在后台、最小化或未获得焦点时，不发送已读回执
      if (isWindowActive()) {
        if (isFileMsg) toast(`收到文件：${fileNames}`, 2600);
        markChatRead(key);
      }
    } else if (isFileMsg && isWindowActive()) {
      toast(`来自 ${senderName} 的文件：${fileNames}`, 3000);
    }
    renderContacts();
  });

  bridge.on('group:status', (payload) => {
    if (!payload) return;
    const key = groupKeyOf(payload.groupId);
    const list = state.messages.get(key) || [];
    const msg = list.find((m) => m.id === payload.entryId);
    if (msg) {
      msg.status = payload.status;
      msg.deliveredCount = payload.deliveredCount;
      msg.readCount = payload.readCount;
      msg.groupTotal = payload.groupTotal;
      if (Array.isArray(payload.memberResults)) msg.memberResults = payload.memberResults;
      if (key === state.currentKey && !updateMessageRowStatus(msg)) {
        scheduleMessagesRender();
      }
    } else {
      state.pendingGroupStatus.set(payload.entryId, payload);
    }
  });

  bridge.on('message:status', (payload) => {
    if (!payload) return;
    const { peerKey, packetNo, status } = payload;
    const list = state.messages.get(peerKey) || [];
    const msg = payload.entryId
      ? list.find((m) => m.id === payload.entryId)
      : list.find((m) => m.dir === 'out' && m.packetNo === packetNo);
    if (msg) {
      msg.status = status;
      if (payload.reason) msg.failReason = payload.reason;
      else if (status === 'delivered' || status === 'read') delete msg.failReason;
      if (peerKey === state.currentKey && !updateMessageRowStatus(msg)) {
        scheduleMessagesRender();
      }
    } else {
      state.pendingStatus.set(`${peerKey}:${packetNo}`, status);
    }
  });

  bridge.on('message:file-rejected', (payload) => {
    if (!payload) return;
    const target = outgoingFileTarget(payload);
    if (!target) return;
    const { file, msg, key } = target;
    const wasStarted = file.status === 'sending' || Number(file.progress || 0) > 0;
    file.status = payload.fileStatus || (payload.cancelled ? 'cancelled' : 'rejected');
    // 只有本机主动停止发送才算“已停止”，其余都是对端的动作；传输失败不算对方拒收
    file.rejectedByPeer = !payload.local && !payload.failed;
    if (payload.cancelled) {
      file.cancelledByPeer = !payload.local;
      file.cancelledStarted =
        payload.cancelledStarted != null ? !!payload.cancelledStarted : wasStarted;
    } else {
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
    }
    if (payload.failed) {
      file.error = payload.reason || file.error || '发送失败';
      if (payload.allRejected) msg.status = 'failed';
    } else if (payload.allRejected) {
      msg.status = 'rejected';
    } else if (payload.allCancelled) {
      msg.status = 'cancelled';
    }
    if (key === state.currentKey) renderMessages();
  });

  bridge.on('file:send-progress', (payload) => {
    if (!payload) return;
    const target = outgoingFileTarget(payload);
    if (!target) return;
    const { file, msg, key } = target;
    // 停止/拒收/失败之后可能还有排队中的进度事件，不能让卡片又跳回“发送中”
    if (
      !payload.group &&
      (file.status === 'cancelled' ||
      file.status === 'rejected' ||
      file.status === 'failed' ||
      file.status === 'delivered' ||
      file.status === 'received')
    ) {
      return;
    }
    if (payload.group) {
      // 群文件的进度/状态由主进程按所有成员聚合，直接采用
      if (payload.fileStatus) file.status = payload.fileStatus;
      if (payload.groupProgress != null) file.progress = payload.groupProgress;
    } else {
      file.status = 'sending';
      file.sent = payload.sent;
      file.speed = payload.speed || 0;
      file.progress =
        payload.size > 0 ? Math.min(99, Math.floor((payload.sent / payload.size) * 100)) : 0;
    }
    if (state.currentKey === key) {
      updateFileCard(file, msg);
    }
  });

  bridge.on('file:delivered', (payload) => {
    if (!payload) return;
    const target = outgoingFileTarget(payload);
    if (!target) return;
    const { file, msg, key } = target;
    if (payload.group) {
      if (payload.fileStatus) file.status = payload.fileStatus;
      if (payload.progress != null) file.progress = payload.progress;
      file.speed = 0;
    } else {
      // 主进程会在收到对方落盘确认后再次推送，fileStatus 为 received 时显示“对方已接收”
      file.status = payload.fileStatus || 'delivered';
      file.progress = payload.progress != null ? payload.progress : 100;
      file.speed = 0;
    }
    if (payload.status) msg.status = payload.status;
    if (state.currentKey === key) {
      updateFileCard(file, msg);
      if (!updateMessageRowStatus(msg)) scheduleMessagesRender();
    }
  });

  // 长时间无进展只中断连接：发送方文件回到“等待对方接收”，不显示超时/失败
  bridge.on('file:reset', (payload) => {
    if (!payload) return;
    const target = outgoingFileTarget(payload);
    if (!target) return;
    const { file, msg, key } = target;
    if (payload.group) {
      if (payload.fileStatus) file.status = payload.fileStatus;
      if (payload.progress != null) file.progress = payload.progress;
    } else {
      file.status = 'sent';
      file.progress = 0;
      file.speed = 0;
      file.error = '';
      file.rejectedByPeer = false;
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
    }
    if (payload.status) msg.status = payload.status;
    if (state.currentKey === key) {
      updateFileCard(file, msg);
      if (!updateMessageRowStatus(msg)) scheduleMessagesRender();
    }
  });

  bridge.on('transfer:update', (t) => {
    if (!t) return;
    const key = t.chatKey || t.peerKey;
    // 入站文件优先按主进程给出的 entryId + 文件序号定位，再按 transferId / 文件号兜底
    let target = null;
    const direct = messageById(key, t.entryId);
    if (direct) {
      const files = direct.files || [];
      const file =
        (t.fileIndex != null && t.fileIndex >= 0 ? files[t.fileIndex] : null) ||
        files.find((f) => f.transferId === t.id || f.id === t.fileId);
      if (file) target = { file, msg: direct, key };
    }
    if (!target) {
      const found = findFileByTransfer(t);
      if (found) target = { ...found, key: t.peerKey };
    }
    if (!target) return;
    const { file, msg } = target;
    // 已经结束的状态不被迟到的进行中事件覆盖
    if (
      t.status === 'downloading' &&
      (file.status === 'cancelled' ||
        file.status === 'rejected' ||
        file.status === 'failed' ||
        file.status === 'done')
    ) {
      return;
    }
    file.transferId = t.id;
    file.status = t.status;
    file.resumeOffset = Math.max(0, Number(t.resumeOffset) || 0);
    file.progress =
      t.status === 'done'
        ? 100
        : t.size > 0
        ? Math.min(99, Math.round((t.received / t.size) * 100))
        : 0;
    if (t.status === 'waiting' && file.size > 0) {
      file.progress = Math.min(99, Math.round((file.resumeOffset / file.size) * 100));
    }
    if (t.status === 'downloading') {
      const at = Date.now();
      if (file.rxAt && at - file.rxAt >= 400) {
        const dt = (at - file.rxAt) / 1000;
        const delta = t.received - (file.rxBytes || 0);
        if (dt > 0 && delta >= 0) file.speed = delta / dt;
        file.rxAt = at;
        file.rxBytes = t.received;
      } else if (!file.rxAt) {
        file.rxAt = at;
        file.rxBytes = t.received;
      }
    } else {
      file.speed = 0;
      file.rxAt = 0;
      file.rxBytes = 0;
    }
    if (t.path) file.path = t.path;
    if (t.error) file.error = t.error;
    else if (t.status === 'waiting') file.error = '';
    // 入站文件被标记 rejected 一定是本机拒收，不能沿用“对方拒绝接收”的状态
    if (t.status === 'rejected') {
      file.rejectedByPeer = false;
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
    } else if (t.status === 'cancelled') {
      file.cancelledByPeer = !!t.cancelledByPeer;
      file.cancelledStarted = !!t.started;
      file.rejectedByPeer = !!t.cancelledByPeer;
    } else {
      file.cancelledByPeer = false;
      file.cancelledStarted = false;
    }
    if (state.currentKey === target.key) {
      updateFileCard(file, msg);
      if (state.config.sound && t.status === 'done' && t.id) {
        toast(`文件已保存：${t.name}`);
      }
    }
  });

  bridge.on('app:error', (message) => {
    toast(String(message || '发生错误'), 4000);
  });

  bridge.on('app:open-settings', () => {
    openSettings();
  });

  bridge.on('app:open-about', () => {
    openAboutModal();
  });

  if (state.screenshot) {
    bridge.uiReady();
  }
}

function normalizeConfig(cfg) {
  return {
    userName: cfg.userName || (state.platform === 'win32' ? 'Windows 用户' : 'Mac 用户'),
    hostName: cfg.hostName || '',
    deviceName: cfg.deviceName || cfg.hostName || '',
    groupName: cfg.groupName || '',
    status: (cfg.status === '工作中' ? '在线' : cfg.status) || '在线',
    port: cfg.port || 2425,
    downloadDir: cfg.downloadDir || '',
    autoAccept: !!cfg.autoAccept,
    closeToTray: cfg.closeToTray !== false,
    sound: cfg.sound !== false,
    onlyTrusted: !!cfg.onlyTrusted,
    emojiCompat: !!cfg.emojiCompat,
    refreshInterval: Math.max(1, Math.min(60, Number(cfg.refreshInterval) || 5)),
    scanSubnets: cfg.scanSubnets || '',
    theme: ['light', 'dark', 'system'].includes(cfg.theme) ? cfg.theme : 'system',
  };
}

function seedMock() {
  state.config = normalizeConfig({
    userName: '高伟',
    hostName: 'gaowei-macbook',
    groupName: '设计部',
    port: 2425,
    downloadDir: '/Users/gaowei/Downloads/qiuhong',
    autoAccept: false,
    closeToTray: true,
    sound: true,
  });
  const base = Date.now();
  const peers = [
    {
      key: '192.168.1.21:2425',
      ip: '192.168.1.21',
      port: 2425,
      userName: '王经理',
      hostName: 'WANG-PC',
      name: '王经理',
      group: '设计部',
      online: true,
      utf8: true,
    },
    {
      key: '192.168.1.35:2425',
      ip: '192.168.1.35',
      port: 2425,
      userName: '赵总监',
      hostName: 'ZHAO-PC',
      name: '赵总监',
      group: '技术部',
      online: true,
      utf8: true,
    },
    {
      key: '192.168.1.47:2425',
      ip: '192.168.1.47',
      port: 2425,
      userName: '杜拉拉',
      hostName: 'DULALA-PC',
      name: '杜拉拉',
      group: '产品部',
      online: true,
      utf8: true,
    },
    {
      key: '192.168.1.66:2425',
      ip: '192.168.1.66',
      port: 2425,
      userName: '陈工',
      hostName: 'CHEN-MAC',
      name: '陈工',
      group: '技术部',
      online: true,
      utf8: true,
    },
  ];
  peers.forEach((p) => state.peers.set(p.key, p));

  const msgs = [
    {
      id: 'm1',
      packetNo: 90001,
      dir: 'in',
      text: '产品设计制作完成了吗？',
      time: base - 1000 * 60 * 14,
      status: 'received',
      files: [],
    },
    {
      id: 'm2',
      packetNo: 90002,
      dir: 'out',
      text: '已经完成了，最终稿刚整理好，发你确认一下。',
      time: base - 1000 * 60 * 12,
      status: 'read',
      files: [],
    },
    {
      id: 'm3',
      packetNo: 90003,
      dir: 'out',
      text: '',
      time: base - 1000 * 60 * 11,
      status: 'read',
      files: [
        {
          name: '产品设计方案_V3.pdf',
          size: 2516582,
          path: '/Users/gaowei/Documents/产品设计方案_V3.pdf',
          status: 'sent',
          progress: 100,
          transferId: '',
        },
      ],
    },
    {
      // 演示“超大文件本次未加密”的接收方提示
      id: 'm35',
      packetNo: 90035,
      dir: 'in',
      text: '数据集太大了，这次为提高传输效率我选了不加密，你放心用。',
      time: base - 1000 * 60 * 4,
      status: 'received',
      encrypted: false,
      securityState: 'plain-once',
      files: [
        {
          name: '训练数据集_2026.tar.gz',
          size: 11 * 1024 * 1024 * 1024,
          status: 'waiting',
          progress: 0,
          transferId: 'mock-transfer-plain-once',
        },
      ],
    },
    {
      id: 'm4',
      packetNo: 90004,
      dir: 'in',
      text: '收到，我先看一下细节，稍后给你反馈。',
      time: base - 1000 * 60 * 6,
      status: 'received',
      files: [],
    },
    {
      id: 'm5',
      packetNo: 90005,
      dir: 'in',
      text: '对了，这是修改后的需求确认单，也一起看下。',
      time: base - 1000 * 60 * 3,
      status: 'received',
      files: [
        {
          name: '需求确认单.docx',
          size: 131072,
          status: 'waiting',
          progress: 0,
          transferId: 'mock-transfer-1',
        },
      ],
    },
  ];
  state.messages.set('192.168.1.21:2425', msgs);
  state.unread['192.168.1.47:2425'] = 2;
  state.currentKey = '192.168.1.21:2425';

  const demoGroup = {
    id: 'g-demo',
    name: '产品设计群',
    members: ['高伟@gaowei-macbook', '王经理@WANG-PC', '赵总监@ZHAO-PC'],
    createdAt: base - 1000 * 60 * 60 * 24,
  };
  state.groups.set(demoGroup.id, demoGroup);
  state.messages.set('g:g-demo', [
    {
      id: 'gm1',
      packetNo: 91001,
      dir: 'in',
      text: '新版界面稿已经发群里了，大家看看。',
      senderName: '王经理',
      time: base - 1000 * 60 * 9,
      status: 'received',
      files: [
        {
          name: '界面稿_V4.sketch',
          size: 4823449,
          status: 'done',
          progress: 100,
          transferId: '',
          path: '/Users/gaowei/Downloads/qiuhong/界面稿_V4.sketch',
        },
      ],
    },
    {
      id: 'gm2',
      packetNo: 91002,
      dir: 'out',
      text: '收到，我先看整体结构，稍后反馈。',
      senderName: '高伟',
      time: base - 1000 * 60 * 6,
      status: 'delivered',
      groupTotal: 2,
      deliveredCount: 2,
      readCount: 0,
      files: [],
    },
    {
      id: 'gm3',
      packetNo: 91003,
      dir: 'in',
      text: '配色没问题，动效细节再确认一下。',
      senderName: '赵总监',
      time: base - 1000 * 60 * 2,
      status: 'received',
      files: [],
    },
  ]);
  state.unread['g:g-demo'] = 2;
}

// ---------------- 渲染：自己 ----------------
function renderSelf() {
  if (!state.config) return;
  $('selfName').textContent = state.config.userName;
  $('selfName').title = state.config.userName;
  const avatar = $('selfAvatar');
  avatar.textContent = initialOf(state.config.userName);
  avatar.style.background = 'linear-gradient(145deg, #57a9f5, #1c6cc0)';
  const status = state.config.status || '在线';
  $('selfStatus').textContent = state.config.groupName
    ? `${status} · ${state.config.groupName}`
    : status;
  // 顶部状态圆点颜色
  const dot = document.querySelector('.profile-name-row .status-dot');
  if (dot) {
    const s = statusDotStyle(status);
    dot.style.background = s.bg;
    dot.style.boxShadow = `0 0 0 2px ${s.shadow}`;
  }
  // 标记当前选中项
  document.querySelectorAll('#statusMenu .status-item').forEach((btn) => {
    btn.style.background = btn.dataset.status === status ? '#eef5fd' : 'transparent';
  });
  const ipLabel = state.selfIp || state.config.deviceName || state.config.hostName || '本机';
  $('selfIp').textContent = `${ipLabel} · 端口 ${state.config.port}`;
  $('soundBtn').style.opacity = state.config.sound ? '1' : '0.45';
}

// ---------------- 渲染：联系人 ----------------
function groupedPeers() {
  const filter = state.filter.trim().toLowerCase();
  const all = Array.from(state.peers.values());
  // 搜索范围扩展到账号名 / 端口 / 主机名；离线同事也能被搜到
  const filtered = filter
    ? all.filter((p) => {
        const hay = [peerName(p), p.userName, p.hostName, p.ip, String(p.port || ''), p.group]
          .join(' ')
          .toLowerCase();
        return hay.includes(filter);
      })
    : all;
  const online = filtered.filter((p) => p.online !== false);
  const offline = filtered.filter((p) => p.online === false);
  const groups = new Map();
  for (const peer of online) {
    const g = peer.group || '未分组联系人';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(peer);
  }
  const entries = Array.from(groups.entries()).map(([name, list]) => {
    list.sort((a, b) => peerName(a).localeCompare(peerName(b), 'zh-Hans-CN'));
    return { name, list };
  });
  entries.sort((a, b) => {
    if (a.name === '未分组联系人') return 1;
    if (b.name === '未分组联系人') return -1;
    return a.name.localeCompare(b.name, 'zh-Hans-CN');
  });
  // 离线联系人统一归到「离线联系人」分组，无搜索关键词时默认折叠
  if (offline.length) {
    offline.sort((a, b) => peerName(a).localeCompare(peerName(b), 'zh-Hans-CN'));
    entries.push({ name: '离线联系人', list: offline });
  }
  return { entries, total: filtered.length };
}

// 人数很多时同一条联系人会反复广播，合并短时间内的刷新请求，避免反复重建整张列表
let contactsRenderTimer = null;
function scheduleContactsRender() {
  if (contactsRenderTimer) return;
  contactsRenderTimer = setTimeout(() => {
    contactsRenderTimer = null;
    renderContacts();
  }, 200);
}

// 列表行实际展示的内容，用于判断是否需要重绘
function contactSignature(peer) {
  return [
    peerName(peer),
    peer.ip,
    peerStatusText(peer),
    peer.app,
    peer.online ? 1 : 0,
    peer.isNew ? 1 : 0,
    state.unread[peer.key] || 0,
  ].join('|');
}

// 联系人行缓存：签名未变时复用已有 DOM 节点，避免 500 人时每次全量重建
const contactRowCache = new Map();

function renderContacts() {
  if (state.activeTab === 'groups') {
    renderGroups();
    return;
  }
  const listEl = $('contactList');
  listEl.setAttribute('role', 'listbox');
  listEl.setAttribute('aria-label', '联系人');
  const { entries, total } = groupedPeers();
  const seen = new Set();

  if (!total) {
    listEl.innerHTML = '';
    contactRowCache.clear();
    const empty = document.createElement('div');
    empty.className = 'list-empty';
    empty.appendChild(iconSvg('wifi'));
    const p1 = document.createElement('div');
    p1.textContent = state.filter ? '没有匹配的联系人' : '正在搜索局域网内的同事…';
    const p2 = document.createElement('div');
    p2.textContent = state.filter ? '换个关键词试试' : '请确认对方已打开秋鸿 / 飞鸽 / 飞秋';
    empty.appendChild(p1);
    empty.appendChild(p2);
    listEl.appendChild(empty);
    return;
  }

  const frag = document.createDocumentFragment();
  for (const group of entries) {
    const collapsed =
      state.filter.trim() === '' &&
      (state.activeTab === 'groups'
        ? !state.collapsed.has('__expanded__' + group.name)
        : group.name === '离线联系人'
        ? !state.collapsed.has(group.name)
        : state.collapsed.has(group.name));
    const block = document.createElement('div');
    block.className = 'group-block';
    if (collapsed) block.classList.add('collapsed');

    const header = document.createElement('div');
    header.className = 'group-header';
    header.appendChild(iconSvg('chevron', 'chevron'));
    const title = document.createElement('span');
    title.className = 'group-title';
    title.textContent = group.name;
    header.appendChild(title);
    const count = document.createElement('span');
    count.className = 'group-count';
    count.textContent = `(${group.list.length})`;
    header.appendChild(count);
    header.addEventListener('click', () => {
      if (state.activeTab === 'groups') {
        const key = '__expanded__' + group.name;
        if (state.collapsed.has(key)) state.collapsed.delete(key);
        else state.collapsed.add(key);
      } else if (state.collapsed.has(group.name)) {
        state.collapsed.delete(group.name);
      } else {
        state.collapsed.add(group.name);
      }
      renderContacts();
    });
    block.appendChild(header);

    if (!collapsed) {
      for (const peer of group.list) {
        seen.add(peer.key);
        const sig = contactSignature(peer);
        const cached = contactRowCache.get(peer.key);
        let row;
        if (cached && cached.sig === sig) {
          // 签名未变：复用已有 DOM 节点，只同步选中态
          row = cached.el;
          row.classList.toggle('selected', peer.key === state.currentKey);
          row.setAttribute('aria-selected', peer.key === state.currentKey ? 'true' : 'false');
        } else {
          row = renderContactRow(peer);
          contactRowCache.set(peer.key, { el: row, sig });
        }
        block.appendChild(row);
      }
    }
    frag.appendChild(block);
  }
  // 清理已消失联系人的缓存
  for (const key of Array.from(contactRowCache.keys())) {
    if (!seen.has(key)) contactRowCache.delete(key);
  }
  listEl.innerHTML = '';
  listEl.appendChild(frag);
  // 漫游 tabindex：仅一个可聚焦项，键盘 Tab 进入时落在选中行或第一行
  const optRows = listEl.querySelectorAll('.contact[role="option"]');
  for (let k = 0; k < optRows.length; k++) optRows[k].tabIndex = -1;
  if (optRows.length) {
    let focusIdx = 0;
    const sel = listEl.querySelector('.contact.selected[role="option"]');
    if (sel) focusIdx = Array.prototype.indexOf.call(optRows, sel);
    optRows[focusIdx].tabIndex = 0;
  }
}

function renderContactRow(peer) {
  const row = document.createElement('div');
  row.className = 'contact';
  row.setAttribute('role', 'option');
  row.setAttribute('tabindex', '-1');
  row.setAttribute('aria-selected', peer.key === state.currentKey ? 'true' : 'false');
  row.dataset.peerKey = peer.key;
  if (peer.key === state.currentKey) row.classList.add('selected');

  row.appendChild(createAvatar(peerName(peer), 'xs', true));

  const main = document.createElement('div');
  main.className = 'contact-main';
  const nameRow = document.createElement('div');
  nameRow.className = 'contact-name-row';
  const name = document.createElement('span');
  name.className = 'contact-name';
  name.textContent = peerName(peer);
  nameRow.appendChild(name);
  if (peer.app === 'qiuhong') {
    const appIcon = document.createElement('img');
    appIcon.className = 'contact-app-icon';
    appIcon.src = 'assets/icon.png';
    appIcon.alt = '秋鸿';
    appIcon.title = '对方正在使用秋鸿';
    nameRow.appendChild(appIcon);
  }
  if (peer.isNew && !state.seenNew.has(peer.key)) {
    const chip = document.createElement('span');
    chip.className = 'contact-new';
    chip.textContent = '新';
    chip.title = '首次出现在局域网的联系人';
    nameRow.appendChild(chip);
  }
  main.appendChild(nameRow);
  const sub = document.createElement('div');
  sub.className = 'contact-sub';
  sub.textContent = [peer.ip, peerStatusText(peer)].filter(Boolean).join(' · ');
  main.appendChild(sub);
  row.appendChild(main);

  const unread = state.unread[peer.key] || 0;
  if (unread > 0) {
    const badge = document.createElement('span');
    badge.className = 'contact-badge';
    badge.textContent = unread > 99 ? '99+' : String(unread);
    row.appendChild(badge);
  }

  row.addEventListener('click', () => selectPeer(peer.key));
  return row;
}

// 联系人列表键盘导航：↑↓ 移动、Home/End 跳首尾、Enter 打开
function wireContactKeyboard() {
  $('contactList').addEventListener('keydown', (e) => {
    if (state.activeTab === 'groups') return;
    const rows = Array.from($('contactList').querySelectorAll('.contact[role="option"]'));
    if (!rows.length) return;
    const idx = rows.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const step = e.key === 'ArrowDown' ? 1 : -1;
      const next = idx === -1 ? rows[0] : rows[(idx + step + rows.length) % rows.length];
      next.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      rows[0].focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      rows[rows.length - 1].focus();
    } else if (e.key === 'Enter' && idx >= 0) {
      e.preventDefault();
      rows[idx].click();
    }
  });
}

// ---------------- 渲染：群聊列表 ----------------
function renderGroups() {
  const listEl = $('contactList');
  listEl.innerHTML = '';
  const filter = state.filter.trim().toLowerCase();
  let groups = Array.from(state.groups.values());
  if (filter) {
    groups = groups.filter(
      (g) =>
        String(g.name || '').toLowerCase().includes(filter) ||
        (g.members || []).some((m) => String(m).toLowerCase().includes(filter))
    );
  }
  groups.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));

  if (!groups.length) {
    const empty = document.createElement('div');
    empty.className = 'list-empty';
    empty.appendChild(iconSvg('group'));
    const p1 = document.createElement('div');
    p1.textContent = filter ? '没有匹配的群聊' : '还没有群聊';
    const p2 = document.createElement('div');
    p2.textContent = filter ? '换个关键词试试' : '点击右上角 + 选择同事创建群聊';
    empty.appendChild(p1);
    empty.appendChild(p2);
    listEl.appendChild(empty);
    return;
  }

  for (const group of groups) {
    listEl.appendChild(renderGroupRow(group));
  }
}

function renderGroupRow(group) {
  const row = document.createElement('div');
  row.className = 'contact';
  const key = groupKeyOf(group.id);
  if (key === state.currentKey) row.classList.add('selected');

  const online = groupOnlinePeers(group).length;
  row.appendChild(createAvatar(group.name, 'xs', online > 0));

  const main = document.createElement('div');
  main.className = 'contact-main';
  const nameRow = document.createElement('div');
  nameRow.className = 'contact-name-row';
  const name = document.createElement('span');
  name.className = 'contact-name';
  name.textContent = group.name;
  nameRow.appendChild(name);
  main.appendChild(nameRow);
  const sub = document.createElement('div');
  sub.className = 'contact-sub';
  sub.textContent = `${groupMemberCount(group)} 人 · ${online} 人在线`;
  main.appendChild(sub);
  row.appendChild(main);

  const unread = state.unread[key] || 0;
  if (unread > 0) {
    const badge = document.createElement('span');
    badge.className = 'contact-badge';
    badge.textContent = unread > 99 ? '99+' : String(unread);
    row.appendChild(badge);
  }

  row.addEventListener('click', () => selectGroup(group.id));
  return row;
}

// 只有窗口可见且获得焦点时，当前会话才算真正被阅读
function isWindowActive() {
  return document.visibilityState === 'visible' && document.hasFocus();
}

function markChatRead(key) {
  if (!key) return;
  const had = (state.unread[key] || 0) > 0;
  state.unread[key] = 0;
  if (isGroupKey(key)) bridge.clearGroupUnread(groupIdFromKey(key));
  else bridge.clearUnread(key);
  // 立即重绘列表：只改 state 不重绘会让未读红点在界面上一直留着
  if (had) renderContacts();
}

function markActiveChatReadIfNeeded() {
  const key = state.currentKey;
  if (!key || !isWindowActive()) return;
  if ((state.unread[key] || 0) > 0) {
    markChatRead(key);
  } else {
    // state 可能已被别处清零但列表 DOM 仍是旧红点，回到前台时强制刷新一次
    renderContacts();
  }
}

async function selectGroup(id, keepInput) {
  const key = groupKeyOf(id);
  const group = state.groups.get(id);
  if (!group) {
    state.currentKey = null;
    renderContacts();
    updateChatHeader();
    renderMessages();
    return;
  }
  state.currentKey = key;
  state.msgPage = null;
  if (isWindowActive()) markChatRead(key);
  if (!keepInput) {
    $('msgInput').value = '';
    clearStagedFiles();
  }

  try {
    const history = await bridge.getGroupHistory(id);
    if (Array.isArray(history)) state.messages.set(key, history);
    else if (!state.messages.has(key)) state.messages.set(key, []);
  } catch (e) {
    // ignore
  }

  renderContacts();
  updateChatHeader();
  renderMessages(true);
  enableComposer();
  if (!state.screenshot) $('msgInput').focus();
}

// ---------------- 聊天区 ----------------
async function selectPeer(key, keepInput) {
  state.currentKey = key;
  state.msgPage = null;
  const peer = state.peers.get(key);
  if (!peer) {
    state.currentKey = null;
    renderContacts();
    updateChatHeader();
    renderMessages();
    return;
  }
  if (peer.isNew && !state.seenNew.has(key)) {
    state.seenNew.add(key);
    renderContacts();
  }
  if (isWindowActive()) markChatRead(key);
  if (!keepInput) {
    $('msgInput').value = '';
    clearStagedFiles();
  }

  try {
    const history = await bridge.getHistory(key);
    if (Array.isArray(history) && history.length) {
      state.messages.set(key, history);
    } else if (!state.messages.has(key)) {
      state.messages.set(key, []);
    }
  } catch (e) {
    // ignore
  }

  renderContacts();
  updateChatHeader();
  renderMessages(true);
  enableComposer();
  if (!state.screenshot) $('msgInput').focus();
}

function setSecurityButton(label, kind) {
  const btn = $('securityBtn');
  btn.className = `security-status ${kind || 'plain'}`;
  btn.querySelector('span').textContent = label;
  btn.querySelector('use').setAttribute('href', kind === 'plain' ? '#i-unlock' : '#i-lock');
  btn.title = `${label}；点击查看通信安全与私密配对`;
}

function updateSecurityButton() {
  if (!state.currentKey) {
    setSecurityButton('明文兼容', 'plain');
    return;
  }
  if (isGroupKey(state.currentKey)) {
    const group = state.groups.get(groupIdFromKey(state.currentKey));
    const peers = group ? groupOnlinePeers(group) : [];
    const secure = peers.filter((p) => p.security && p.security.enabled);
    const blocked = peers.filter(
      (p) => p.security && !p.security.enabled && !p.security.allowPlain && p.security.state !== 'plain'
    );
    if (blocked.length) {
      setSecurityButton(`部分成员已阻止 ${blocked.length}`, 'danger');
    } else if (peers.length && secure.length === peers.length) {
      const allPaired = secure.every((p) => p.security.state === 'paired');
      setSecurityButton(allPaired ? '全成员私密配对' : '全成员加密', allPaired ? 'paired' : 'secure');
    } else if (secure.length) {
      setSecurityButton(`混合通信 ${secure.length}/${peers.length} 加密`, 'secure');
    } else {
      setSecurityButton('明文兼容', 'plain');
    }
    return;
  }
  const peer = state.peers.get(state.currentKey);
  const sec = peer && peer.security;
  if (!sec || sec.state === 'plain') {
    setSecurityButton('明文兼容', 'plain');
  } else if (sec.state === 'key-changed') {
    setSecurityButton('指纹已变更·可忽略或配对', 'danger');
  } else if (sec.state === 'key-changed-local') {
    setSecurityButton('对方检测到指纹变更', 'danger');
  } else if (sec.state === 'key-changed-blocked') {
    // 变更方是我方密钥变了，未变更方是对方密钥变了，按钮文案要能一眼分清
    setSecurityButton(
      sec.changedSide ? '我方密钥变更·需重新配对' : '对方密钥变更·需重新配对',
      'danger'
    );
  } else if (sec.state === 'capability-revoked') {
    setSecurityButton('加密已关闭·已阻止', 'danger');
  } else if (sec.enabled && sec.state === 'paired') {
    setSecurityButton('私密配对', 'paired');
  } else if (sec.enabled && sec.unverified) {
    setSecurityButton('已加密·未验证身份', 'secure');
  } else if (sec.enabled) {
    setSecurityButton('已加密', 'secure');
  } else {
    setSecurityButton('安全状态已阻止', 'danger');
  }
}

function updateChatHeader() {
  const avatar = $('chatPeerAvatar');
  const title = $('chatTitle');
  const subtitle = $('chatSubtitle');
  updateSecurityButton();

  if (state.currentKey && isGroupKey(state.currentKey)) {
    const group = state.groups.get(groupIdFromKey(state.currentKey));
    if (!group) {
      title.textContent = '秋鸿';
      subtitle.textContent = '局域网即时通讯 · 兼容内网通 / 飞鸽 / 飞秋';
      avatar.classList.add('hidden');
      setEmptyState(true);
      disableComposer();
      return;
    }
    const online = groupOnlinePeers(group).length;
    avatar.classList.remove('hidden');
    avatar.textContent = initialOf(group.name);
    avatar.style.background = avatarGradient(group.name);
    title.textContent = group.name;
    subtitle.textContent = `${groupMemberCount(group)} 人 · ${online} 人在线`;
    subtitle.style.color = online ? '' : '#c98a2e';
    setEmptyState(false);
    if (online) enableComposer();
    else disableComposer();
    return;
  }

  const peer = state.currentKey ? state.peers.get(state.currentKey) : null;

  if (!peer) {
    title.textContent = '秋鸿';
    subtitle.textContent = '局域网即时通讯 · 兼容内网通 / 飞鸽 / 飞秋';
    avatar.classList.add('hidden');
    setEmptyState(true);
    disableComposer();
    return;
  }

  avatar.classList.remove('hidden');
  avatar.textContent = initialOf(peerName(peer));
  avatar.style.background = avatarGradient(peerName(peer));
  title.textContent = peer.group ? `${peerName(peer)} - ${peer.group}` : peerName(peer);
  const online = peer.online !== false;
  const shown = peerName(peer);
  // 优先显示对方的设备名称（对方可在设置里随时改名，改完立即生效）；
  // 只有拿不到设备名称的老客户端，才回退显示报文里的系统账号。
  const device = peer.deviceName && peer.deviceName !== shown ? peer.deviceName : '';
  const account = !device && peer.userName && peer.userName !== shown ? peer.userName : '';
  const peerStatus = peerStatusText(peer);
  subtitle.textContent = online
    ? [peer.ip, device || account, peerStatus].filter(Boolean).join(' · ')
    : '对方已离线 · 消息可能无法送达';
  subtitle.style.color = online ? '' : '#c98a2e';
  setEmptyState(false);
  if (online) enableComposer();
  else disableComposer();
}

function enableComposer() {
  if (state.currentKey && isGroupKey(state.currentKey)) {
    const group = state.groups.get(groupIdFromKey(state.currentKey));
    const online = group ? groupOnlinePeers(group).length : 0;
    $('msgInput').disabled = !online;
    $('sendBtn').disabled = !online;
    $('closeChatBtn').disabled = !online;
    $('msgInput').placeholder = online
      ? '发送消息到群聊，Enter 发送，Shift+Enter 换行'
      : '群成员均不在线，暂时无法发送消息';
    return;
  }
  const peer = state.currentKey ? state.peers.get(state.currentKey) : null;
  const online = peer && peer.online !== false;
  $('msgInput').disabled = !online;
  $('sendBtn').disabled = !online;
  $('closeChatBtn').disabled = !online;
  $('msgInput').placeholder = online
    ? '请输入消息，Enter 发送，Shift+Enter 换行'
    : '对方已离线，暂时无法发送消息';
}

function disableComposer() {
  $('msgInput').disabled = true;
  $('sendBtn').disabled = true;
  $('closeChatBtn').disabled = true;
  $('msgInput').placeholder = '选择左侧联系人开始聊天';
}

// 当前会话新增消息时只追加一行，避免每次消息都重建整个列表
function appendMessageToView(msg) {
  const key = state.currentKey;
  const wrap = $('messages');
  if (!key || !wrap || !msg) return;
  const isGroup = isGroupKey(key);
  const group = isGroup ? state.groups.get(groupIdFromKey(key)) : null;
  const peer = !isGroup ? state.peers.get(key) : null;
  if (!peer && !group) return;
  const list = state.messages.get(key) || [];
  // 正在翻看旧页，或已超过一页时重新按页渲染，保持分页条与页码正确
  if (state.msgPage != null || list.length > MESSAGE_PAGE_SIZE) {
    renderMessages();
    return;
  }
  const prev = list.length >= 2 ? list[list.length - 2] : null;
  if (needTimeDivider(msg.time, prev && prev.time)) {
    const divider = document.createElement('div');
    divider.className = 'time-divider';
    divider.textContent = dividerText(msg.time);
    wrap.appendChild(divider);
  }
  wrap.appendChild(renderMessageRow(msg, peer, group));
  setEmptyState(false);
  wrap.scrollTop = wrap.scrollHeight;
}

// 按页切分聊天记录：从最新消息往前分页，最新一页始终是满的
function messagePageOf(list) {
  const total = Math.max(1, Math.ceil(list.length / MESSAGE_PAGE_SIZE));
  let page = state.msgPage == null ? total - 1 : state.msgPage;
  page = Math.min(Math.max(0, page), total - 1);
  const end = list.length - (total - 1 - page) * MESSAGE_PAGE_SIZE;
  const start = Math.max(0, end - MESSAGE_PAGE_SIZE);
  return { total, page, start, end };
}

function buildMessagePager(list) {
  const pg = messagePageOf(list);
  if (pg.total <= 1) return null;
  const bar = document.createElement('div');
  bar.className = 'msg-pager';

  const older = document.createElement('button');
  older.type = 'button';
  older.textContent = '更早';
  older.disabled = pg.page <= 0;
  older.addEventListener('click', () => {
    state.msgPage = pg.page - 1;
    renderMessages('top');
  });

  const label = document.createElement('span');
  label.textContent = `第 ${pg.page + 1} / ${pg.total} 页 · 共 ${list.length} 条`;

  const newer = document.createElement('button');
  newer.type = 'button';
  newer.textContent = '更近';
  newer.disabled = pg.page >= pg.total - 1;
  newer.addEventListener('click', () => {
    state.msgPage = pg.page + 1 >= pg.total - 1 ? null : pg.page + 1;
    renderMessages('bottom');
  });

  bar.appendChild(older);
  bar.appendChild(label);
  bar.appendChild(newer);
  return bar;
}

// 回执密集时（例如几百人的群）只替换对应消息的状态行，必要时再合并重绘
let messagesRenderTimer = null;
function scheduleMessagesRender() {
  if (messagesRenderTimer) return;
  messagesRenderTimer = setTimeout(() => {
    messagesRenderTimer = null;
    renderMessages();
  }, 200);
}

function updateMessageRowStatus(msg) {
  const row = messageRowOf(msg);
  const meta = row && row.querySelector('.msg-meta');
  if (!meta) return false;
  meta.replaceWith(buildMessageMeta(msg));
  return true;
}

function renderMessages(scrollTarget) {
  if (messagesRenderTimer) {
    clearTimeout(messagesRenderTimer);
    messagesRenderTimer = null;
  }
  const wrap = $('messages');
  const pagerHost = $('messagePager');
  const chatBody = document.querySelector('.chat-body');
  const wasBottom =
    wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight < 80;
  wrap.innerHTML = '';
  pagerHost.innerHTML = '';
  pagerHost.classList.add('hidden');
  chatBody.classList.remove('has-pager');

  const key = state.currentKey;
  const isGroup = !!key && isGroupKey(key);
  const group = isGroup ? state.groups.get(groupIdFromKey(key)) : null;
  const peer = !isGroup && key ? state.peers.get(key) : null;
  if (!peer && !group) {
    setEmptyState(true);
    return;
  }
  setEmptyState(false);

  const list = state.messages.get(key) || [];
  const pager = buildMessagePager(list);
  if (pager) {
    pagerHost.appendChild(pager);
    pagerHost.classList.remove('hidden');
    chatBody.classList.add('has-pager');
  }

  if (group) {
    if (!groupOnlinePeers(group).length) {
      const notice = document.createElement('div');
      notice.className = 'notice-bar';
      notice.textContent = '群成员当前均不在线，历史记录仍可查看';
      wrap.appendChild(notice);
    }
  } else if (peer.online === false) {
    const notice = document.createElement('div');
    notice.className = 'notice-bar';
    notice.textContent = '对方已离线，历史记录仍可查看';
    wrap.appendChild(notice);
  }

  const pg = messagePageOf(list);
  for (let i = pg.start; i < pg.end; i++) {
    const msg = list[i];
    const prev = i > 0 ? list[i - 1] : null;
    if (i === pg.start || needTimeDivider(msg.time, prev && prev.time)) {
      const divider = document.createElement('div');
      divider.className = 'time-divider';
      divider.textContent = dividerText(msg.time);
      wrap.appendChild(divider);
    }
    wrap.appendChild(renderMessageRow(msg, peer, group));
  }

  if (scrollTarget === 'top') {
    wrap.scrollTop = 0;
  } else if (scrollTarget === 'bottom' || scrollTarget === true || wasBottom) {
    wrap.scrollTop = wrap.scrollHeight;
  }
}

function appendMessageSecurity(meta, msg) {
  let label = msg.encrypted ? '加密' : '明文';
  let kind = msg.encrypted ? 'secure' : 'plain';
  let title = '';
  const summary = msg.securitySummary;
  if (summary) {
    const failed = (summary.blockedCount || 0) + (summary.failedCount || 0);
    if (failed) {
      label = `部分受阻 · ${summary.encryptedCount || 0} 加密 / ${summary.plainCount || 0} 明文`;
      kind = 'danger';
      title = `${failed} 位成员未发送，未对这些成员进行明文补发`;
    } else if (summary.encryptedCount && summary.plainCount) {
      label = `混合通信 · ${summary.encryptedCount} 加密 / ${summary.plainCount} 明文`;
    } else if (summary.encryptedCount) {
      label = '全成员加密';
    } else {
      label = '全成员明文';
    }
  } else if (!msg.encrypted && msg.securityState === 'plain-once') {
    // 发送方是自己选的，接收方是对方选的，提示语必须与自身角色一致，
    // 并说明原因：超大文件为提高传输效率，发送方选择了本次不加密。
    const plainOnceOutgoing = msg.dir === 'out';
    label = plainOnceOutgoing ? '明文·本次未加密' : '明文·对方本次未加密';
    kind = 'danger';
    title = plainOnceOutgoing
      ? '你选择了本次不加密（文件较大时为提高传输效率）；内容可能被同网段设备截获，下次发送仍默认加密'
      : '因文件较大，为提高传输效率，发送方选择了本次不加密；内容可能被同网段设备截获，下次发送仍默认加密';
  } else if (!msg.encrypted && (msg.securityState === 'key-changed' || msg.securityState === 'key-changed-local' || msg.securityState === 'key-changed-blocked')) {
    label = '明文·指纹已变更';
    kind = 'danger';
    title =
      msg.securityState === 'key-changed-local'
        ? '对方检测到你的设备指纹已变更，当前消息以明文发送，存在被同网段窃听的风险'
        : '对方设备指纹已变更，当前消息以明文发送，存在被同网段窃听的风险';
  } else if (msg.encrypted && msg.securityState === 'paired') {
    label = '加密·私密配对';
    kind = 'paired';
  } else if (msg.encrypted) {
    label = '加密';
  }
  const item = document.createElement('span');
  item.className = `msg-security ${kind}`;
  item.title = title || label;
  item.appendChild(iconSvg(msg.encrypted ? 'lock' : 'unlock'));
  item.appendChild(document.createTextNode(label));
  meta.appendChild(item);
}

function renderMessageRow(msg, peer, group) {
  const out = msg.dir === 'out';
  const row = document.createElement('div');
  row.className = `msg-row ${out ? 'out' : 'in'}`;
  row.dataset.packetNo = msg.packetNo;
  if (msg.id) row.dataset.entryId = msg.id;

  const name = out
    ? state.config.userName
    : group
    ? msg.senderName || '群成员'
    : peerName(peer);
  const av = createAvatar(name, 'xs avatar-msg', false);
  row.appendChild(av);

  const body = document.createElement('div');
  body.className = 'msg-body';

  if (group && !out) {
    const sender = document.createElement('div');
    sender.className = 'msg-name';
    sender.textContent = name;
    body.appendChild(sender);
  }

  if (msg.text) {
    const wrap = document.createElement('div');
    wrap.className = 'bubble-wrap';
    const bubble = document.createElement('div');
    bubble.className = 'bubble';
    bubble.textContent = msg.text;
    wrap.appendChild(bubble);
    const copyBtn = document.createElement('button');
    copyBtn.className = 'copy-btn';
    copyBtn.title = '复制全文';
    copyBtn.setAttribute('aria-label', '复制全文');
    copyBtn.appendChild(iconSvg('copy'));
    copyBtn.addEventListener('click', () => copyMessageText(msg.text, copyBtn));
    wrap.appendChild(copyBtn);
    body.appendChild(wrap);
  }

  if (msg.files && msg.files.length) {
    for (const file of messageFileItems(msg)) {
      body.appendChild(renderFileCard(file, msg, peer));
    }
  }

  const meta = buildMessageMeta(msg);
  body.appendChild(meta);
  row.appendChild(body);
  return row;
}

// 发送方的文件消息已读后，如果还有文件没被对方接收，状态行显示“已读 · 待接收”
function pendingIncomingFileCount(msg) {
  if (!msg || msg.dir !== 'out' || !Array.isArray(msg.files)) return 0;
  // 只统计仍在传输或等待落盘确认的文件；失败/拒收/取消有自己的文案，不能归为“待接收”。
  return msg.files.filter((f) => f.status === 'sent' || f.status === 'sending' || f.status === 'transferred')
    .length;
}

// 消息行的取消文案复用文件卡规则，保证同一动作在界面任何位置说法一致
function cancelledTextOf(msg) {
  const files = Array.isArray(msg.files) ? msg.files : [];
  const file = files.find((f) => f.status === 'cancelled') || files[0];
  return file ? fileStatusText(file, false) : '已取消发送';
}

// 单独生成消息状态行：只更新某条消息时复用，避免重建整段聊天记录
function buildMessageMeta(msg) {
  const meta = document.createElement('div');
  meta.className = 'msg-meta';
  meta.appendChild(document.createTextNode(timeText(msg.time)));
  appendMessageSecurity(meta, msg);
  if (msg.dir === 'out') {
    const status = msg.status || 'sent';
    const total = msg.groupTotal || 0;
    // 群发消息的状态行可点击，查看每位成员的发送 / 送达 / 已读明细
    const statusWrap = (icon, iconCls, text) => {
      const node = total > 0 ? document.createElement('button') : document.createElement('span');
      if (total > 0) {
        node.className = 'msg-status-btn';
        node.type = 'button';
        node.title = '查看发送详情';
        node.setAttribute('aria-label', '查看发送详情');
        node.addEventListener('click', () => showDeliveryDetail(msg));
      }
      if (icon) {
        const svg = iconSvg(icon, iconCls || '');
        svg.setAttribute('aria-hidden', 'true');
        node.appendChild(svg);
      }
      node.appendChild(document.createTextNode(text));
      return node;
    };
    if (status === 'sending') {
      meta.appendChild(
        statusWrap('clock', 'sending', total ? `已送达 ${msg.deliveredCount || 0}/${total}` : '发送中')
      );
    } else if (status === 'failed') {
      meta.classList.add('failed');
      meta.appendChild(iconSvg('alert', 'failed'));
      meta.appendChild(document.createTextNode(msg.failReason || '发送失败'));
      // 文件消息不能“重发文字”：文件卡上有“重新发送”，这里只对纯文本消息显示重发
      if (!total && !(msg.files && msg.files.length)) {
        const retry = document.createElement('button');
        retry.className = 'msg-retry';
        retry.type = 'button';
        retry.textContent = '重发';
        retry.addEventListener('click', () => retryFailedMessage(msg));
        meta.appendChild(retry);
      }
    } else if (status === 'rejected') {
      meta.classList.add('rejected');
      meta.appendChild(iconSvg('alert', 'rejected'));
      meta.appendChild(document.createTextNode(msg.failReason || '对方拒绝接收文件'));
    } else if (status === 'read') {
      // 已读：圆圈对号；已送达：对号（与之前的约定保持一致）
      // 文件消息已读但文件还没接收时，明确显示“已读 · 待接收”，不额外拆分未读计数
      const waiting = pendingIncomingFileCount(msg);
      meta.appendChild(
        statusWrap(
          'check-circle',
          'read',
          total
            ? `已读 ${msg.readCount || 0}/${total}`
            : waiting
              ? `已读 · 待接收 ${waiting} 个文件`
              : '已读'
        )
      );
    } else if (status === 'delivered') {
      meta.appendChild(
        statusWrap(
          'check',
          'delivered',
          total ? `已送达 ${msg.deliveredCount || 0}/${total}` : '已送达'
        )
      );
    } else if (status === 'cancelled') {
      // 消息行与文件卡共用同一套取消文案，避免一个写“已取消发送”、另一个写“对方已停止接收”
      meta.appendChild(statusWrap('clock', 'sent', msg.failReason || cancelledTextOf(msg)));
    } else {
      meta.appendChild(
        statusWrap('check', 'sent', total ? `已发送 ${msg.deliveredCount || 0}/${total}` : '已发送')
      );
    }
  }
  return meta;
}

// 群消息发送详情：列出每位成员的发送结果与整体送达 / 已读进度
function showDeliveryDetail(msg) {
  const mask = document.createElement('div');
  mask.className = 'modal-mask';
  mask.innerHTML =
    '<div class="modal modal-delivery" role="dialog" aria-modal="true">' +
    '<div class="modal-header"><h2>发送详情</h2>' +
    '<button class="icon-btn" data-delivery-close title="关闭" aria-label="关闭"><svg><use href="#i-close"/></svg></button></div>' +
    '<div class="modal-body">' +
    '<div class="delivery-summary"></div>' +
    '<div class="delivery-list"></div></div>' +
    '<div class="modal-footer"><button class="btn btn-primary" data-delivery-close>关闭</button></div>' +
    '</div>';
  const total = msg.groupTotal || 0;
  mask.querySelector('.delivery-summary').textContent =
    `共 ${total} 位成员 · 已送达 ${msg.deliveredCount || 0} · 已读 ${msg.readCount || 0}`;
  const list = mask.querySelector('.delivery-list');
  const members = msg.memberResults || [];
  if (!members.length) {
    list.innerHTML = '<div class="hint">暂无成员明细</div>';
  } else {
    for (const m of members) {
      const row = document.createElement('div');
      row.className = 'delivery-row';
      let st = '已发送';
      let cls = 'ok';
      if (m.status === 'blocked') {
        st = '已受阻';
        cls = 'blocked';
      } else if (m.status === 'failed') {
        st = m.error || '发送失败';
        cls = 'failed';
      } else if (m.status === 'read') {
        st = '已读';
        cls = 'ok';
      } else if (m.status === 'delivered') {
        st = '已送达';
        cls = 'ok';
      }
      const nameEl = document.createElement('span');
      nameEl.className = 'delivery-name';
      nameEl.textContent = m.name || m.peerKey;
      const stEl = document.createElement('span');
      stEl.className = 'delivery-st ' + cls;
      stEl.textContent = st;
      row.appendChild(nameEl);
      row.appendChild(stEl);
      list.appendChild(row);
    }
  }
  document.body.appendChild(mask);
  onModalOpen(mask);
  const close = () => {
    onModalClose(mask);
    mask.remove();
  };
  mask.querySelectorAll('[data-delivery-close]').forEach((b) => b.addEventListener('click', close));
  mask.addEventListener('click', (e) => {
    if (e.target === mask) close();
  });
  const onEsc = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
      document.removeEventListener('keydown', onEsc, true);
    }
  };
  document.addEventListener('keydown', onEsc, true);
}

// 重发失败的单聊文本消息（文件消息必须走文件卡上的“重新发送”，不能把文件名当文字发出去）
async function retryFailedMessage(msg) {
  if (!state.currentKey) return;
  if (msg && msg.files && msg.files.length) return;
  const key = state.currentKey;
  let ok = false;
  try {
    if (isGroupKey(key)) {
      ok = await bridge.sendGroupText(groupIdFromKey(key), msg.text || '');
    } else {
      ok = await bridge.sendText(key, msg.text || '');
    }
  } catch (e) {
    ok = false;
  }
  if (!ok) toast('重发失败', 2000);
}

// 复制整条文本消息
async function copyMessageText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (err) {
      /* ignore */
    }
    ta.remove();
  }
  if (btn) {
    btn.classList.add('copied');
    setTimeout(() => btn.classList.remove('copied'), 1200);
  }
  toast('已复制到剪贴板', 1500);
}

// incoming 决定同一状态在收发两侧的措辞，避免出现“我方停止却显示对方停止”
function fileStatusText(file, incoming) {
  const speed = file.speed ? ` · ${speedText(file.speed)}` : '';
  switch (file.status) {
    case 'waiting':
      if (Number(file.resumeOffset) > 0) {
        const percent = file.size > 0
          ? Math.min(99, Math.max(1, Math.floor((Number(file.resumeOffset) / file.size) * 100)))
          : 0;
        return `等待继续接收 · 已接收 ${percent}%`;
      }
      return file.error ? `等待接收 · ${String(file.error).slice(0, 36)}` : '等待接收';
    case 'downloading':
      return `接收中 ${file.progress || 0}%${speed}`;
    case 'sending':
      return `发送中 ${file.progress || 0}%${speed}`;
    case 'done':
      return '已接收';
    // TCP 写完只代表传输完成；秋鸿要等到接收方落盘确认后才能显示“对方已接收”。
    case 'transferred':
      return '传输完成，等待对方确认';
    // delivered / received 都是对端已收妥，统一文案，避免同一结果出现两种说法
    case 'delivered':
    case 'received':
      return '对方已接收';
    case 'sent':
      return '等待对方接收';
    case 'rejected':
      return file.rejectedByPeer ? '对方拒绝接收' : '我方已拒绝接收';
    case 'cancelled': {
      const byPeer =
        file.cancelledByPeer != null ? !!file.cancelledByPeer : !!file.rejectedByPeer;
      const started =
        file.cancelledStarted != null ? !!file.cancelledStarted : Number(file.progress || 0) > 0;
      if (byPeer) {
        if (incoming) return started ? '对方已停止发送' : '对方取消发送';
        return started ? '对方已停止接收' : '对方取消接收';
      }
      if (incoming) return started ? '已停止接收' : '已取消接收';
      return started ? '已停止发送' : '已取消发送';
    }
    case 'failed':
      return file.error ? `传输失败：${String(file.error).slice(0, 40)}` : '传输失败';
    case 'unsupported':
      return '暂不支持该类型';
    case 'blocked':
      return '已拦截（安全策略）';
    default:
      return '';
  }
}

function fileFolderName(file) {
  if (file.folder) return file.folder;
  const name = String(file.name || '');
  return name.includes('/') ? name.split('/')[0] : '';
}

function folderPathOf(folder, files) {
  for (const file of files) {
    const p = String(file.path || '');
    if (!p) continue;
    const sep = p.includes('\\') ? '\\' : '/';
    const needle = `${sep}${folder}${sep}`;
    const at = p.lastIndexOf(needle);
    if (at >= 0) return p.slice(0, at + needle.length - 1);
  }
  return '';
}

// 文件夹内部仍逐文件传输，但界面聚合成一个条目，操作也作用于整个文件夹。
function folderView(folder, files, dir) {
  const total = files.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
  const transferred = files.reduce((sum, f) => {
    const size = Number(f.size) || 0;
    if (f.status === 'done' || f.status === 'delivered' || f.status === 'received') return sum + size;
    if (f.sent != null) return sum + Math.min(size, Number(f.sent) || 0);
    return sum + size * Math.min(100, Number(f.progress) || 0) / 100;
  }, 0);
  const statuses = files.map((f) => f.status || (dir === 'out' ? 'sent' : 'waiting'));
  const some = (status) => statuses.includes(status);
  const all = (status) => statuses.every((s) => s === status);
  let status = statuses[0] || 'sent';
  if (dir === 'out') {
    if (some('sending')) status = 'sending';
    else if (statuses.every((s) => s === 'done' || s === 'received')) status = 'received';
    else if (
      statuses.every((s) => s === 'transferred' || s === 'done' || s === 'delivered' || s === 'received')
    ) {
      status = some('transferred') ? 'transferred' : 'delivered';
    }
    else if (some('rejected')) status = 'rejected';
    else if (some('cancelled')) status = 'cancelled';
    else if (some('failed')) status = 'failed';
    else status = 'sent';
  } else {
    if (some('waiting')) status = 'waiting';
    else if (some('downloading')) status = 'downloading';
    else if (all('done')) status = 'done';
    else if (some('failed')) status = 'failed';
    else if (some('rejected')) status = 'rejected';
    else if (some('cancelled')) status = 'cancelled';
    else if (all('blocked')) status = 'blocked';
  }
  return {
    ...files[0],
    id: null,
    transferId: '',
    name: folder,
    folder,
    isFolder: true,
    files,
    size: total,
    status,
    progress: total ? Math.min(100, Math.floor((transferred / total) * 100)) : 0,
    speed: files.reduce((sum, f) => sum + (Number(f.speed) || 0), 0),
    rejectedByPeer: files.some((f) => f.rejectedByPeer),
    cancelledByPeer: files.some((f) => f.cancelledByPeer),
    cancelledStarted: files.some((f) => f.cancelledStarted),
    path: folderPathOf(folder, files),
  };
}

function messageFileItems(msg) {
  const items = [];
  const folders = new Map();
  for (const file of msg.files || []) {
    const folder = fileFolderName(file);
    if (!folder) {
      items.push(file);
      continue;
    }
    if (!folders.has(folder)) {
      const item = { folder, files: [] };
      folders.set(folder, item);
      items.push(item);
    }
    folders.get(folder).files.push(file);
  }
  return items.map((item) =>
    item.files ? folderView(item.folder, item.files, msg.dir) : item
  );
}

function renderFileCard(file, msg, peer) {
  const card = document.createElement('div');
  card.className = 'file-card';
  card.dataset.transferId = file.transferId || '';
  card.dataset.fileId = file.id == null ? '' : String(file.id);
  card.dataset.fileName = file.name;
  card.dataset.status = file.status || '';
  card.dataset.dir = msg.dir;
  if (file.isFolder) card.dataset.folder = file.folder;

  const icon = document.createElement('div');
  icon.className = 'file-icon';
  icon.appendChild(iconSvg(file.isFolder ? 'folder' : 'file-doc'));
  card.appendChild(icon);

  const main = document.createElement('div');
  main.className = 'file-main';

  const name = document.createElement('div');
  name.className = 'file-name';
  name.textContent = file.name;
  name.title = file.name;
  main.appendChild(name);

  const info = document.createElement('div');
  info.className = 'file-info';
  const size = document.createElement('span');
  size.textContent = sizeText(file.size);
  info.appendChild(size);
  const status = document.createElement('span');
  status.className = 'file-status';
  status.textContent = fileStatusText(file, msg && msg.dir === 'in');
  info.appendChild(status);
  main.appendChild(info);

  // 「本次未加密」要说明原因：超大文件为提高传输效率，发送方选择了明文传输
  if (msg && msg.securityState === 'plain-once') {
    const plainNote = document.createElement('div');
    plainNote.className = 'file-plain-note';
    plainNote.textContent =
      msg.dir === 'in'
        ? '因文件较大，为提高传输效率，发送方选择了本次不加密；内容可能被同一局域网内的其他设备截获'
        : '你选择了本次不加密（文件较大时为提高传输效率）；内容可能被同一局域网内的其他设备截获';
    main.appendChild(plainNote);
  }

  if (file.status === 'downloading' || file.status === 'sending') {
    const progress = document.createElement('div');
    progress.className = 'progress';
    const bar = document.createElement('div');
    bar.className = 'progress-bar';
    bar.style.width = `${file.progress || 0}%`;
    progress.appendChild(bar);
    main.appendChild(progress);
  }

  const actions = document.createElement('div');
  actions.className = 'file-actions';
  const incoming = msg.dir === 'in';
  // 用消息自身的会话键，避免用户切换会话后“停止发送”作用到当前打开的另一位联系人
  const chatKey = msg.peerKey || (peer && peer.key) || state.currentKey;
  const inGroupChat = isGroupKey(chatKey || '');
  // 可执行类文件给出风险提示，避免误双击；文件夹内包含此类文件时同样提示
  const risky = file.isFolder
    ? file.files.some((f) => RISKY_FILE_RE.test(f.name))
    : RISKY_FILE_RE.test(file.name);
  if (incoming && risky) {
    const warn = document.createElement('div');
    warn.className = 'file-warn';
    warn.textContent = '可执行文件，请确认来源后再打开';
    main.appendChild(warn);
  }
  // blocked / unsupported 原先没有任何说明和按钮，是死路；这里补解释与引导
  if (incoming && (file.status === 'blocked' || file.status === 'unsupported')) {
    const hint = document.createElement('div');
    hint.className = 'file-dead-hint';
    if (file.status === 'blocked') {
      hint.textContent = '安全策略已拦截：当前仅接收白名单联系人的文件';
      const go = document.createElement('button');
      go.className = 'mini-btn ghost';
      go.textContent = '前往设置';
      go.addEventListener('click', () => {
        openSettings();
        switchSettingsSection('notify');
      });
      actions.appendChild(go);
    } else {
      hint.textContent = '该文件类型当前版本暂不支持接收，请让对方压缩后重发';
    }
    main.appendChild(hint);
    if (actions.children.length) main.appendChild(actions);
    card.appendChild(main);
    return card;
  }
  if (file.isFolder) {
    const members = file.files;
    if (incoming) {
      if (file.status === 'waiting') {
        const accept = document.createElement('button');
        accept.className = 'mini-btn primary';
        accept.textContent = '接收文件夹';
        accept.addEventListener('click', async () => {
          await Promise.all(
            members
              .filter((f) => f.status === 'waiting' && f.transferId)
              .map((f) => acceptIncomingFile(msg, f, chatKey, false))
          );
        });
        actions.appendChild(accept);

        const reject = document.createElement('button');
        reject.className = 'mini-btn ghost';
        reject.textContent = '拒绝';
        reject.addEventListener('click', async () => {
          await Promise.all(
            members
              .filter((f) => f.status === 'waiting' && f.transferId)
              .map((f) => bridge.rejectTransfer(f.transferId))
          );
        });
        actions.appendChild(reject);
      } else if (file.status === 'downloading') {
        const stop = document.createElement('button');
        stop.className = 'mini-btn danger';
        stop.textContent = '停止接收';
        stop.addEventListener('click', async () => {
          await Promise.all(
            members
              .filter((f) => (f.status === 'waiting' || f.status === 'downloading') && f.transferId)
              .map((f) => bridge.cancelTransfer(f.transferId))
          );
        });
        actions.appendChild(stop);
      } else if (file.status === 'done' && file.path) {
        const open = document.createElement('button');
        open.className = 'mini-btn primary';
        open.textContent = '打开文件夹';
        open.addEventListener('click', () => bridge.openPath(file.path));
        actions.appendChild(open);
      }
    } else if ((file.status === 'sent' || file.status === 'sending') && !inGroupChat) {
      const stop = document.createElement('button');
      stop.className = 'mini-btn danger';
      stop.textContent = '停止发送';
      stop.addEventListener('click', async () => {
        await Promise.all(
          members
            .filter((f) => f.status === 'sent' || f.status === 'sending')
            .map((f) => bridge.cancelSend(chatKey, msg.packetNo, f.id))
        );
      });
      actions.appendChild(stop);
    } else if (file.path) {
      if (file.status === 'failed' && !inGroupChat) {
        const resend = document.createElement('button');
        resend.className = 'mini-btn primary';
        resend.textContent = '重新发送';
        resend.addEventListener('click', () => resendFailedFile(msg, file, chatKey));
        actions.appendChild(resend);
      }
      const reveal = document.createElement('button');
      reveal.className = 'mini-btn';
      reveal.textContent = revealFileLabel();
      reveal.addEventListener('click', () => bridge.showItem(file.path));
      actions.appendChild(reveal);
    }
  } else if (incoming) {
    if (file.status === 'waiting') {
      const accept = document.createElement('button');
      accept.className = 'mini-btn primary';
      accept.textContent = '接收';
      accept.addEventListener('click', async () => {
        if (file.transferId) await acceptIncomingFile(msg, file, chatKey);
      });
      actions.appendChild(accept);

      const reject = document.createElement('button');
      reject.className = 'mini-btn ghost';
      reject.textContent = '拒绝';
      reject.addEventListener('click', async () => {
        if (file.transferId) await bridge.rejectTransfer(file.transferId);
      });
      actions.appendChild(reject);
    } else if (file.status === 'downloading') {
      const stop = document.createElement('button');
      stop.className = 'mini-btn danger';
      stop.textContent = '停止接收';
      stop.addEventListener('click', async () => {
        if (file.transferId) await bridge.cancelTransfer(file.transferId);
      });
      actions.appendChild(stop);
    } else if (file.status === 'done') {
      const open = document.createElement('button');
      open.className = 'mini-btn primary';
      open.textContent = '打开';
      open.addEventListener('click', () => file.path && bridge.openPath(file.path));
      actions.appendChild(open);
      const reveal = document.createElement('button');
      reveal.className = 'mini-btn';
      reveal.textContent = revealFileLabel();
      reveal.addEventListener('click', () => file.path && bridge.showItem(file.path));
      actions.appendChild(reveal);
    } else if (file.status === 'failed') {
      const label = document.createElement('span');
      label.className = 'file-info';
      label.style.color = '#c96a6a';
      label.textContent = file.error || '传输中断';
      actions.appendChild(label);
      // 历史永久保留：超时/中断后可从聊天记录请求对方重新建立连接，无需对方重发整条消息
      const revivePeer = chatKey ? state.peers.get(chatKey) : null;
      if (
        !inGroupChat &&
        revivePeer &&
        revivePeer.app === 'qiuhong' &&
        chatKey &&
        msg.packetNo != null &&
        file.id != null
      ) {
        const revive = document.createElement('button');
        revive.className = 'mini-btn primary';
        revive.textContent = '重新接收';
        revive.addEventListener('click', () => reviveIncomingFile(msg, file, chatKey));
        actions.appendChild(revive);
      }
    }
  } else if ((file.status === 'sent' || file.status === 'sending') && !inGroupChat) {
    const stop = document.createElement('button');
    stop.className = 'mini-btn danger';
    stop.textContent = '停止发送';
    stop.addEventListener('click', async () => {
      await bridge.cancelSend(chatKey, msg.packetNo, file.id);
    });
    actions.appendChild(stop);
  } else if (file.path) {
    if (file.status === 'failed' && !inGroupChat) {
      const resend = document.createElement('button');
      resend.className = 'mini-btn primary';
      resend.textContent = '重新发送';
      resend.addEventListener('click', () => resendFailedFile(msg, file, chatKey));
      actions.appendChild(resend);
    }
    const reveal = document.createElement('button');
    reveal.className = 'mini-btn';
    reveal.textContent = revealFileLabel();
    reveal.addEventListener('click', () => bridge.showItem(file.path));
    actions.appendChild(reveal);
  }
  if (actions.children.length) main.appendChild(actions);
  card.appendChild(main);
  return card;
}

// 接收文件：内存里的传输记录不存在时（应用重启过），主进程会按历史包号自动复活
async function acceptIncomingFile(msg, file, chatKey, notify = true) {
  let ok = false;
  try {
    ok = await bridge.acceptTransfer(file.transferId, {
      peerKey: chatKey,
      packetNo: msg.packetNo,
      fileId: file.id,
      name: file.name,
      size: file.size,
    });
  } catch (e) {
    ok = false;
  }
  if (!ok && notify) toast('无法开始接收：对方可能已离线，或原文件已失效', 3200);
  return ok;
}

// 文件发送失败后按原文件重新发送（不添加推广语，也不把文件名当文字发出去）
async function resendFailedFile(msg, file, chatKey) {
  if (!chatKey || !file.path) {
    toast('原文件已被移动或删除，请重新选择文件', 3000);
    return;
  }
  let entry;
  try {
    entry = await bridge.sendFiles(chatKey, [file.path], msg.text || '', {});
  } catch (e) {
    entry = null;
  }
  if (!entry) {
    toast('重新发送失败', 2200);
    return;
  }
  if (entry.error) {
    toast(entry.error, 4000);
    return;
  }
  entry.status = 'sent';
  const list = state.messages.get(chatKey) || [];
  list.push(entry);
  state.messages.set(chatKey, list);
  state.msgPage = null;
  renderMessages(true);
}

// 连接中断后的入站文件：请求发送方重新登记，成功后文件卡回到“等待接收”
async function reviveIncomingFile(msg, file, chatKey) {
  let res;
  try {
    res = await bridge.reviveTransfer(chatKey, msg.packetNo, file.id, {
      name: file.name,
      size: file.size,
    });
  } catch (e) {
    res = { ok: false, error: '请求失败' };
  }
  if (!res || !res.ok) {
    toast((res && res.error) || '无法请求对方重新建立连接', 2600);
    return;
  }
  toast('已请求对方重新建立连接，收到确认后即可接收', 2800);
}

function messageById(chatKey, entryId) {
  if (!chatKey || !entryId) return null;
  const list = state.messages.get(chatKey) || [];
  return list.find((m) => m.id === entryId) || null;
}

// 出站文件事件统一解析：优先用主进程给出的 entryId + 文件序号，兜底按“方向 + 包号 + 文件号”
function outgoingFileTarget(payload) {
  const key = payload.chatKey || payload.peerKey;
  const msg = messageById(key, payload.entryId);
  if (msg) {
    const files = msg.files || [];
    let file = null;
    if (payload.fileIndex != null && payload.fileIndex >= 0) file = files[payload.fileIndex] || null;
    if (!file) file = files.find((f) => f.id === payload.fileId) || null;
    if (file) return { file, msg, key };
  }
  const fallback = findMessageFile(payload.peerKey, payload.fileId, {
    dir: 'out',
    packetNo: payload.packetNo,
  });
  return fallback ? { ...fallback, key: payload.peerKey } : null;
}

// 根据文件号在本地消息中定位文件（发送方文件没有 transferId，必须按 fileId）。
// 收发两个方向的文件号都从 1 开始，packetNo 也可能撞号，所以必须带上方向（以及包号/消息 id）匹配，
// 否则会把 A 文件的状态更新到 B 文件上。
function findMessageFile(peerKey, fileId, opts = {}) {
  const list = state.messages.get(peerKey) || [];
  const { dir, packetNo, entryId } = opts;
  for (let i = list.length - 1; i >= 0; i--) {
    const msg = list[i];
    if (!msg.files) continue;
    if (dir && msg.dir !== dir) continue;
    if (entryId && msg.id && msg.id !== entryId) continue;
    if (packetNo != null && msg.packetNo !== packetNo) continue;
    const file = msg.files.find((f) => f.id === fileId);
    if (file) return { file, msg };
  }
  return null;
}

// 入站文件以 transferId 为准定位，只在文件名唯一时兜底
function findFileByTransfer(t) {
  const list = state.messages.get(t.peerKey) || [];
  for (const msg of list) {
    if (msg.dir !== 'in' || !msg.files) continue;
    if (msg.packetNo !== t.packetNo) continue;
    const file = msg.files.find((f) => t.id && f.transferId === t.id);
    if (file) return { file, msg };
    const named = msg.files.filter((f) => f.name === t.name);
    if (named.length === 1) return { file: named[0], msg };
  }
  return null;
}

function messageRowOf(msg) {
  const wrap = $('messages');
  if (!wrap || !msg) return null;
  let row = null;
  if (msg.id) row = wrap.querySelector(`.msg-row[data-entry-id="${msg.id}"]`);
  if (!row && msg.packetNo != null) {
    const dirCls = msg.dir === 'out' ? 'out' : 'in';
    row = wrap.querySelector(`.msg-row.${dirCls}[data-packet-no="${msg.packetNo}"]`);
  }
  return row;
}

// 只在指定消息内找对应文件卡片，避免串到其他消息/其他方向的同名文件
function findFileCard(msg, file) {
  const row = messageRowOf(msg);
  if (!row) return null;
  const cards = Array.from(row.querySelectorAll('.file-card'));
  if (file.transferId) {
    const byTransfer = cards.find((c) => c.dataset.transferId === file.transferId);
    if (byTransfer) return byTransfer;
  }
  if (file.id != null) {
    const byId = cards.find(
      (c) => !c.dataset.transferId && String(c.dataset.fileId) === String(file.id)
    );
    if (byId) return byId;
  }
  const byName = cards.filter((c) => c.dataset.fileName === file.name);
  return byName.length === 1 ? byName[0] : null;
}

function updateFileCard(file, msg) {
  const folder = fileFolderName(file);
  if (folder) {
    const row = messageRowOf(msg);
    if (!row) return;
    const card = Array.from(row.querySelectorAll('.file-card[data-folder]')).find(
      (el) => el.dataset.folder === folder
    );
    const view = messageFileItems(msg).find((item) => item.isFolder && item.folder === folder);
    if (card && view) card.replaceWith(renderFileCard(view, msg, state.peers.get(state.currentKey)));
    return;
  }
  const card = findFileCard(msg, file);
  if (!card) return;

  // 状态变化会改变按钮（接收/拒绝 → 停止，或出现“打开”），需要重建这张卡片
  if (card.dataset.status !== (file.status || '')) {
    card.replaceWith(renderFileCard(file, msg, state.peers.get(state.currentKey)));
    return;
  }

  const statusEl = card.querySelector('.file-status');
  if (statusEl) statusEl.textContent = fileStatusText(file, msg && msg.dir === 'in');
  let progress = card.querySelector('.progress');
  if (file.status === 'downloading' || file.status === 'sending') {
    if (!progress) {
      progress = document.createElement('div');
      progress.className = 'progress';
      const bar = document.createElement('div');
      bar.className = 'progress-bar';
      progress.appendChild(bar);
      const info = card.querySelector('.file-info');
      if (info) info.after(progress);
    }
    const bar = progress.querySelector('.progress-bar');
    if (bar) bar.style.width = `${file.progress || 0}%`;
  } else if (progress) {
    progress.remove();
  }
}

// ---------------- 发送 ----------------
async function sendText() {
  const input = $('msgInput');
  const text = input.value.trim();
  if (!text || !state.currentKey) return;
  const needRead = $('readReceipt').checked;
  const key = state.currentKey;
  const groupChat = isGroupKey(key);
  let entry;
  if (groupChat) {
    entry = await bridge.sendGroupText(groupIdFromKey(key), text, needRead);
  } else {
    entry = await bridge.sendText(key, text, needRead);
  }
  if (!entry) {
    toast(groupChat ? '发送失败，群成员可能都不在线' : '对方已下线，消息无法发送');
    return;
  }
  if (entry.error) toast(entry.error, 5000);

  if (entry.status !== 'failed') {
    if (groupChat) {
      entry.status = 'sending';
      const pending = state.pendingGroupStatus.get(entry.id);
      if (pending) {
        Object.assign(entry, {
          status: pending.status,
          deliveredCount: pending.deliveredCount,
          readCount: pending.readCount,
          groupTotal: pending.groupTotal,
        });
        state.pendingGroupStatus.delete(entry.id);
      }
    } else {
      entry.status = 'sending';
      const pending = state.pendingStatus.get(`${key}:${entry.packetNo}`);
      if (pending) {
        entry.status = pending;
        state.pendingStatus.delete(`${key}:${entry.packetNo}`);
      }
    }
  }

  const list = state.messages.get(key) || [];
  list.push(entry);
  state.messages.set(key, list);
  input.value = '';
  input.focus();
  state.msgPage = null;
  renderMessages(true);
  if (entry.sendWarning) toast(entry.sendWarning, 5000);
}

const LARGE_FILE_BYTES = 10 * 1024 * 1024 * 1024;

// 大文件发送方式选择：返回 encrypt / plain / cancel
function askBigFileChoice(total) {
  return new Promise((resolve) => {
    const mask = $('bigFileMask');
    if (!mask) {
      resolve('encrypt');
      return;
    }
    $('bigFileSize').textContent = `本次文件共 ${sizeText(total)}，超过 10 GB`;
    const onEncrypt = () => finish('encrypt');
    const onPlain = () => finish('plain');
    const onCancel = () => finish('cancel');
    const onMask = (e) => {
      if (e.target === mask) finish('cancel');
    };
    const finish = (value) => {
      mask.classList.add('hidden');
      $('bigFileEncrypt').removeEventListener('click', onEncrypt);
      $('bigFilePlain').removeEventListener('click', onPlain);
      $('bigFileCancel').removeEventListener('click', onCancel);
      $('bigFileClose').removeEventListener('click', onCancel);
      mask.removeEventListener('click', onMask);
      resolve(value);
    };
    $('bigFileEncrypt').addEventListener('click', onEncrypt);
    $('bigFilePlain').addEventListener('click', onPlain);
    $('bigFileCancel').addEventListener('click', onCancel);
    $('bigFileClose').addEventListener('click', onCancel);
    mask.addEventListener('click', onMask);
    mask.classList.remove('hidden');
  });
}

// 超过 10GB 且对端是加密联系人时，先询问本次是否加密；返回 null 表示用户取消
async function prepareFileSend(key, paths) {
  if (isGroupKey(key)) return { plainOnce: false };
  const peer = state.peers.get(key);
  if (!peer || !peer.security || !peer.security.enabled) return { plainOnce: false };
  let total = 0;
  try {
    total = await bridge.fileTotalSize(paths);
  } catch (e) {
    total = 0;
  }
  if (!(total > LARGE_FILE_BYTES)) return { plainOnce: false };
  const choice = await askBigFileChoice(total);
  if (choice === 'cancel') return null;
  return { plainOnce: choice === 'plain' };
}

async function pickAndSendFiles(kind) {
  if (!state.currentKey) return;
  if (kind === 'folder') {
    const picked = await bridge.chooseFolder();
    if (picked && picked.error) {
      toast(picked.error, 4500);
      return;
    }
    const paths = (picked && picked.paths) || [];
    addStagedFiles(
      paths.map((p) => ({ path: p, name: baseNameOf(p), size: 0, isDir: true }))
    );
    return;
  }
  const paths = await bridge.chooseFiles();
  if (!paths || !paths.length) return;
  await sendPaths(paths);
}

async function sendPaths(paths, caption = '') {
  if (!state.currentKey || !paths.length) return false;
  const key = state.currentKey;
  const options = await prepareFileSend(key, paths);
  if (!options) return false;
  const entry = isGroupKey(key)
    ? await bridge.sendGroupFiles(groupIdFromKey(key), paths, caption)
    : await bridge.sendFiles(key, paths, caption, options);
  if (!entry) {
    toast('对方已下线，文件无法发送');
    return false;
  }
  if (entry.error) {
    toast(entry.error, 5000);
    return false;
  }
  entry.status = 'sent';
  const list = state.messages.get(key) || [];
  list.push(entry);
  state.messages.set(key, list);
  state.msgPage = null;
  renderMessages(true);
  if (entry.sendWarning) toast(entry.sendWarning, 5000);
  return true;
}

function baseNameOf(p) {
  const s = String(p || '');
  const i = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
  return i >= 0 ? s.slice(i + 1) : s;
}

function clearStagedFiles() {
  if (!state.stagedFiles.length) return;
  state.stagedFiles = [];
  renderStagedFiles();
}

function addStagedFiles(files) {
  const seen = new Set(state.stagedFiles.map((f) => f.path));
  for (const f of files) {
    const p = f.path;
    if (!p || seen.has(p)) continue;
    seen.add(p);
    state.stagedFiles.push({
      path: p,
      name: f.name || baseNameOf(p),
      size: Number(f.size) || 0,
      isDir: !!f.isDir,
    });
  }
  renderStagedFiles();
}

function renderStagedFiles() {
  const box = $('stagedFiles');
  if (!box) return;
  const items = state.stagedFiles;
  box.innerHTML = '';
  box.classList.toggle('hidden', !items.length);
  const composer = $('composer');
  if (composer) composer.classList.toggle('has-staged', !!items.length);
  for (const item of items) {
    const chip = document.createElement('div');
    chip.className = 'staged-file';
    const icon = document.createElement('span');
    icon.className = 'staged-file-icon';
    icon.appendChild(iconSvg(item.isDir ? 'folder' : 'file-doc'));
    chip.appendChild(icon);
    const name = document.createElement('span');
    name.className = 'staged-file-name';
    name.textContent = item.name;
    name.title = item.path;
    chip.appendChild(name);
    if (item.isDir) {
      const kind = document.createElement('span');
      kind.className = 'staged-file-size';
      kind.textContent = '文件夹';
      chip.appendChild(kind);
    } else if (item.size > 0) {
      const size = document.createElement('span');
      size.className = 'staged-file-size';
      size.textContent = sizeText(item.size);
      chip.appendChild(size);
    }
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'staged-file-remove';
    remove.title = '移除';
    remove.textContent = '×';
    remove.addEventListener('click', () => {
      state.stagedFiles = state.stagedFiles.filter((f) => f.path !== item.path);
      renderStagedFiles();
    });
    chip.appendChild(remove);
    box.appendChild(chip);
  }
}

// 发送按钮/回车：有暂存文件就先发文件（输入的文字作为文件说明），否则发文字
async function sendComposer() {
  const input = $('msgInput');
  if (!state.stagedFiles.length) {
    await sendText();
    return;
  }
  if (!state.currentKey) return;
  const items = state.stagedFiles.slice();
  const caption = input.value.trim();
  const ok = await sendPaths(
    items.map((f) => f.path),
    caption
  );
  if (!ok) return;
  state.stagedFiles = [];
  renderStagedFiles();
  input.value = '';
  input.focus();
}

// ---------------- 设置 ----------------
function switchSettingsSection(name) {
  document.querySelectorAll('#settingsNav .settings-nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.section === name);
  });
  document.querySelectorAll('#settingsContent .settings-section').forEach((section) => {
    section.classList.toggle('active', section.dataset.section === name);
  });
}

async function openSettings() {
  if (!state.config) return;
  switchSettingsSection('profile');
  $('cfgName').value = state.config.userName || '';
  $('cfgDevice').value = state.config.deviceName || state.config.hostName || '';
  $('cfgGroup').value = state.config.groupName || '';
  $('cfgStatus').value = (state.config.status === '工作中' ? '在线' : state.config.status) || '在线';
  $('cfgRefresh').value = state.config.refreshInterval || 5;
  $('cfgScan').value = state.config.scanSubnets || '';
  $('cfgPort').value = state.config.port || 2425;
  updatePortWarning();
  $('cfgDir').value = state.config.downloadDir || '';
  $('cfgAutoAccept').checked = !!state.config.autoAccept;
  $('cfgCloseToTray').checked = state.config.closeToTray !== false;
  $('cfgSound').checked = state.config.sound !== false;
  $('cfgOnlyTrusted').checked = !!state.config.onlyTrusted;
  $('cfgEmojiCompat').checked = !!state.config.emojiCompat;
  const cfgTheme = $('cfgTheme');
  if (cfgTheme) cfgTheme.value = ['light', 'dark', 'system'].includes(state.config.theme) ? state.config.theme : 'system';
  $('settingsMask').classList.remove('hidden');
  $('cfgName').focus();
  await refreshKeyProtection();
}

// macOS 可选：手动把本机私钥存入系统钥匙串
async function refreshKeyProtection() {
  const row = $('keyProtectRow');
  const isMac = state.platform === 'darwin';
  row.classList.toggle('hidden', !isMac);
  if (!isMac) return;
  let local = null;
  try {
    const info = await bridge.getSecurityInfo('');
    local = info && info.local;
  } catch (e) {
    local = null;
  }
  const protectedNow = !!(local && local.privateKeyProtected);
  $('protectKeyBtn').classList.toggle('hidden', protectedNow);
  $('unprotectKeyBtn').classList.toggle('hidden', !protectedNow);
  $('keyProtectDesc').textContent = protectedNow
    ? '本机私钥已存入 macOS 系统钥匙串，由系统加密保护。之后每次启动系统可能要求你授权一次；不想被提示可以点“移除钥匙串保护”改回本地文件。'
    : '本机私钥目前只保存在秋鸿的数据文件里，只有这台电脑的登录账户能读取。存进系统钥匙串后，会由 macOS 再加密一层，更安全；点击时系统才会要求你输入一次登录密码。';
}

async function protectLocalIdentity() {
  if (!window.confirm(
    '将本机私钥存入 macOS 系统钥匙串？\n\n' +
    '存入后由系统再加密一层，安全性更高；更新软件后系统可能需要你授权一次。\n\n' +
    '只有确认存入成功、能正常读回后，才会删掉原来那份私钥；存入失败会保留原文件，不影响现有加密通信。'
  )) return;
  const btn = $('protectKeyBtn');
  btn.disabled = true;
  try {
    const res = await bridge.protectIdentity();
    if (res && res.ok) {
      toast(res.already ? '私钥已在系统钥匙串中' : '私钥已存入系统钥匙串');
      await refreshKeyProtection();
    } else {
      toast((res && res.error) || '存入系统钥匙串失败');
    }
  } catch (e) {
    toast('存入系统钥匙串失败');
  } finally {
    btn.disabled = false;
  }
}

async function unprotectLocalIdentity() {
  if (!window.confirm(
    '把本机私钥改回保存在秋鸿的数据文件？\n\n' +
    '改回后程序不再读取 macOS 系统钥匙串，以后启动就不会再弹出钥匙串授权提示。\n\n' +
    '私钥仍然只有这台电脑的登录账户能读取，不会影响现有加密通信。'
  )) return;
  const btn = $('unprotectKeyBtn');
  btn.disabled = true;
  try {
    const res = await bridge.unprotectIdentity();
    if (res && res.ok) {
      toast(res.already ? '本机私钥本来就在本地文件中' : '已改回本地文件保存');
      await refreshKeyProtection();
    } else {
      toast((res && res.error) || '移除钥匙串保护失败');
    }
  } catch (e) {
    toast('移除钥匙串保护失败');
  } finally {
    btn.disabled = false;
  }
}

function closeSettings() {
  $('settingsMask').classList.add('hidden');
}

// ---------------- 弹窗可访问性：ARIA + 焦点陷阱 + 焦点归还 ----------------
let modalLastFocus = null;
const openModalStack = [];
function onModalOpen(mask) {
  if (!openModalStack.length) modalLastFocus = document.activeElement;
  if (!openModalStack.includes(mask)) openModalStack.push(mask);
  const modal = mask.querySelector('.modal');
  if (modal) {
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
  }
  // 若弹窗自己已经把焦点移到内部输入框，则不覆盖
  if (!mask.contains(document.activeElement)) {
    const target =
      mask.querySelector('.modal-header h2') ||
      modal ||
      mask.querySelector('button, input, [href], [tabindex]');
    if (target) {
      target.setAttribute('tabindex', '-1');
      target.focus({ preventScroll: true });
    }
  }
}
function onModalClose(mask) {
  const i = openModalStack.indexOf(mask);
  if (i >= 0) openModalStack.splice(i, 1);
  if (!openModalStack.length && modalLastFocus && typeof modalLastFocus.focus === 'function') {
    modalLastFocus.focus({ preventScroll: true });
    modalLastFocus = null;
  }
}
function initModalA11y() {
  // 静态弹窗：监听 class 变化自动管理焦点（异步，不会抢在显式 focus 之前）
  document.querySelectorAll('.modal-mask').forEach((mask) => {
    let hidden = mask.classList.contains('hidden');
    const ob = new MutationObserver(() => {
      const now = mask.classList.contains('hidden');
      if (hidden && !now) onModalOpen(mask);
      else if (!hidden && now) onModalClose(mask);
      hidden = now;
    });
    ob.observe(mask, { attributes: true, attributeFilter: ['class'] });
  });
  // Tab 焦点陷阱：只在最上层弹窗内循环
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || !openModalStack.length) return;
    const mask = openModalStack[openModalStack.length - 1];
    const nodes = mask.querySelectorAll(
      'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
    );
    if (!nodes.length) {
      e.preventDefault();
      return;
    }
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });
}

// ---------------- 关于 ----------------
function openAboutModal() {
  $('aboutVersion').textContent = `v${state.version}`;
  $('aboutMask').classList.remove('hidden');
}

// 关于弹窗内查看随包分发的许可协议全文
async function toggleLicenseText() {
  const box = $('aboutLicenseText');
  if (!box) return;
  if (!box.classList.contains('hidden')) {
    box.classList.add('hidden');
    return;
  }
  if (!box.textContent) {
    try {
      const text = await bridge.readLicense();
      box.textContent = text || '未找到许可协议文件。';
    } catch (e) {
      box.textContent = '读取许可协议失败。';
    }
  }
  box.classList.remove('hidden');
}

function closeAboutModal() {
  $('aboutMask').classList.add('hidden');
}

// ---------------- 联系人信息 ----------------
function securityTextOfPeer(peer) {
  const sec = peer && peer.security;
  if (!sec || sec.state === 'plain') return '明文兼容';
  if (sec.state === 'paired') return '私密配对';
  if (sec.state === 'key-changed') return '指纹已变更（明文）';
  if (sec.state === 'key-changed-local') return '对方检测到指纹变更';
  if (sec.state === 'key-changed-blocked') {
    return sec.changedSide ? '我方密钥变更 · 通信已阻止' : '对方密钥变更 · 通信已阻止';
  }
  if (sec.state === 'capability-revoked') return '加密已关闭 · 已阻止';
  return sec.enabled ? (sec.unverified ? '已加密 · 未验证身份' : '已加密') : '安全状态已阻止';
}

function infoRow(label, value) {
  const tr = document.createElement('tr');
  const th = document.createElement('th');
  th.textContent = label;
  const td = document.createElement('td');
  td.textContent = value === undefined || value === null || value === '' ? '—' : String(value);
  tr.appendChild(th);
  tr.appendChild(td);
  return tr;
}

function openContactInfoModal(peer) {
  if (!peer) return;
  const table = $('contactInfoTable');
  table.innerHTML = '';
  table.appendChild(infoRow('昵称', peerName(peer)));
  table.appendChild(infoRow('设备名称', peer.deviceName));
  table.appendChild(infoRow('系统账号', peer.userName));
  table.appendChild(infoRow('部门 / 分组', peer.group || '未分组'));
  table.appendChild(infoRow('IP 地址', peer.ip));
  table.appendChild(infoRow('端口', peer.port));
  table.appendChild(
    infoRow('客户端', peer.app === 'qiuhong' ? '秋鸿' : '兼容客户端（内网通 / 飞鸽 / 飞秋）')
  );
  table.appendChild(
    infoRow('在线状态', peer.online === false ? '离线' : peerStatusText(peer) || '在线')
  );
  table.appendChild(infoRow('通信安全', securityTextOfPeer(peer)));
  $('contactInfoMask').classList.remove('hidden');
}

function closeContactInfoModal() {
  $('contactInfoMask').classList.add('hidden');
}

// ---------------- 群信息 ----------------
function openGroupInfoModal() {
  const key = state.currentKey;
  if (!key || !isGroupKey(key)) return;
  const group = state.groups.get(groupIdFromKey(key));
  if (!group) return;
  $('groupInfoName').textContent = group.name;
  const onlineCount = groupOnlinePeers(group).length;
  $('groupInfoCount').textContent = `${groupMemberCount(group)} 人 · ${onlineCount} 人在线`;
  const tbody = $('groupInfoMembers');
  tbody.innerHTML = '';
  const ids = new Set(group.members || []);
  const byId = new Map();
  for (const p of state.peers.values()) byId.set(peerIdentity(p), p);
  const rows = [];
  for (const id of ids) rows.push({ id, peer: byId.get(id) });
  rows.sort((a, b) => {
    const ao = a.peer && a.peer.online !== false;
    const bo = b.peer && b.peer.online !== false;
    if (ao !== bo) return ao ? -1 : 1;
    const an = a.peer ? peerName(a.peer) : a.id;
    const bn = b.peer ? peerName(b.peer) : b.id;
    return an.localeCompare(bn, 'zh-Hans-CN');
  });
  for (const r of rows) {
    const tr = document.createElement('tr');
    const nameTd = document.createElement('td');
    nameTd.textContent = r.peer ? peerName(r.peer) : r.id;
    const stTd = document.createElement('td');
    if (r.peer && r.peer.online !== false) {
      stTd.textContent = '在线';
      stTd.className = 'online-cell';
    } else {
      stTd.textContent = '离线';
      stTd.className = 'offline-cell';
    }
    const secTd = document.createElement('td');
    secTd.textContent = r.peer ? securityTextOfPeer(r.peer) : '未知';
    tr.appendChild(nameTd);
    tr.appendChild(stTd);
    tr.appendChild(secTd);
    tbody.appendChild(tr);
  }
  $('groupInfoMask').classList.remove('hidden');
}

function closeGroupInfoModal() {
  $('groupInfoMask').classList.add('hidden');
}

async function dissolveCurrentGroup() {
  const key = state.currentKey;
  if (!key || !isGroupKey(key)) return;
  const group = state.groups.get(groupIdFromKey(key));
  if (!group) return;
  const ok = window.confirm(
    `群聊「${group.name}」共 ${groupMemberCount(group)} 人。\n\n确定解散该群聊并删除本机聊天记录吗？`
  );
  if (!ok) return;
  await bridge.removeGroup(group.id);
  state.groups.delete(group.id);
  state.messages.delete(key);
  state.currentKey = null;
  state.msgPage = null;
  clearStagedFiles();
  closeGroupInfoModal();
  renderContacts();
  updateChatHeader();
  renderMessages();
  toast('群聊已解散');
}

// ---------------- 通信安全与私密配对 ----------------
function securityStateText(sec, peer) {
  if (!sec) return '正在读取安全状态…';
  if (sec.state === 'plain') {
    return peer && peer.app !== 'qiuhong'
      ? '对方不是秋鸿，仅支持明文通信'
      : '当前使用 IPMsg 明文兼容模式';
  }
  if (sec.state === 'key-changed') return '对方加密指纹已变更，已降级为明文';
  if (sec.state === 'key-changed-local') return '你的设备指纹已被对方检测到变更';
  if (sec.state === 'key-changed-blocked') {
    // 文案由主进程统一给出：变更方与未变更方看到的提示不同
    return sec.blockedReason || '对端安全状态已变化，需与对方重新配对才能恢复。';
  }
  if (sec.state === 'capability-revoked') return '对方已关闭加密能力，通信已阻止';
  if (sec.state === 'paired') return '私密配对已生效';
  if (sec.enabled) {
    return sec.unverified
      ? '已加密 · 未验证身份（不影响正常使用，重要数据推荐进行手动配对，实现身份验证）'
      : '已加密';
  }
  return '安全状态已阻止';
}

function renderSecurityInfo(info) {
  if (!info) return;
  const local = info.local || {};
  const peer = info.peer;
  const sec = (peer && peer.security) || { enabled: false, state: 'plain' };
  const pairing = sec.pairing || null;
  const keyChanged = sec.state === 'key-changed';
  const keyChangedLocal = sec.state === 'key-changed-local';
  const keyChangedBlocked = sec.state === 'key-changed-blocked';
  const paired = sec.state === 'paired';
  const danger = keyChanged || keyChangedLocal || keyChangedBlocked || sec.state === 'capability-revoked';

  $('securityStateLine').textContent = securityStateText(sec, peer);
  $('securityStateLine').className = `security-state-line ${
    sec.state === 'plain' ? 'plain' : danger ? 'danger' : paired ? 'paired' : 'secure'
  }`;

  const showCode = !!(pairing && pairing.code && !pairing.activated);
  $('pairBlock').classList.toggle('hidden', !showCode);
  if (showCode) {
    $('pairCode').textContent = pairing.code;
    $('pairTip').textContent = pairing.confirmedLocal
      ? pairing.confirmedRemote
        ? '双方均已确认，正在生效…'
        : '你已确认，等待对方确认'
      : '请通过电话或当面核对确认码，一致即说明没有中间人冒充；双方都点击确认后生效，之后对方换设备或被冒充会自动阻断。';
  }

  let desc;
  if (sec.state === 'plain') {
    if (peer && peer.app !== 'qiuhong') {
      desc =
        '对方不是秋鸿客户端，只能使用 IPMsg 明文通信，无法开启配对或加密。\n' +
        '若想开启加密，请让对方使用秋鸿；获取方式见“关于”。\n' +
        '明文消息可能被同一局域网内的其他人看到，请注意不要发送敏感内容。';
    } else {
      desc = '尚未获取到对方的加密信息，请确认双方都在线并刷新联系人或重启秋鸿。';
    }
  } else if (keyChanged) {
    desc =
      '对方加密指纹已变更，无法继续加密，已临时降级为明文。\n' +
      '可能原因：对方重装了秋鸿、更换了电脑、恢复了系统，或被冒充。\n' +
      '明文可能被同一局域网内的人看到；忽略变更会信任新指纹，若为攻击者伪装，后续通信可能被窃听。\n' +
      '建议手动配对。';
  } else if (keyChangedLocal) {
    desc =
      '对方检测到你的设备指纹已变更，已临时降级为明文。\n' +
      '可能原因：你重装了秋鸿、更换了电脑或恢复了系统。\n' +
      '请手动配对，或让对方在确认窗口选择“忽略变更”；明文可能被同一局域网内的人看到。';
  } else if (keyChangedBlocked) {
    // 变更方：是我方密钥变了，对方因此拒绝通信；未变更方：检测到对方密钥变了，我方拒绝通信
    desc = sec.changedSide
      ? '我方的加密密钥已变化，对方检测到变更后已拒绝通信，此前的私密配对已失效。\n' +
        '可能原因：你重装了秋鸿、更换了电脑或恢复了系统。\n' +
        '需与对方重新配对才能恢复；期间不会发送任何消息，也不会降级为明文。'
      : '检测到对方的加密密钥已变化，此前的私密配对已失效，通信已被完全阻止。\n' +
        '可能原因：对方重装、换电脑、恢复系统，或被冒充。\n' +
        '需与对方重新配对才能恢复；期间不会发送任何消息，也不会降级为明文。';
  } else if (sec.state === 'capability-revoked') {
    desc =
      '对方此前支持加密，但现在关闭了加密能力。\n' +
      '为防止降级攻击，已停止向对方发送消息；对方重新开启加密后会自动恢复。';
  } else if (paired) {
    desc =
      '双方已通过确认码完成私密配对，对方设备身份已固定在本机。\n' +
      '对方设备指纹一旦变化，会立即阻止通信并要求重新配对；重新配对会生成新的私密指纹。';
  } else {
    desc =
      '首次通信已自动交换设备指纹并启用加密，适合日常聊天和普通文件。\n' +
      '当前身份未经带外验证（未验证身份）：同一局域网内有人冒充该昵称时，也可能被自动信任。\n' +
      '手动配对更安全：双方核对 6 位确认码后，对方身份会固定在本机；之后对方重装、换电脑或被冒充都会立即阻止通信。';
  }
  // 对方系统时间偏差只做非阻塞提示，不影响加密与收发
  if (sec.stale) {
    desc += '\n提示：对方电脑系统时间偏差较大（超过 10 分钟），不影响通信；建议校准对方电脑时间。';
  }
  $('securityDescription').textContent = desc;

  if (local.privateKeyProtected) {
    if (state.platform === 'win32' && info.systemProtection === false) {
      $('privateKeyProtection').textContent =
        '警告：Windows 系统加密（DPAPI）当前不可用，本机私钥实际没有得到系统级保护，请检查系统账户与凭据服务。';
      $('privateKeyProtection').classList.add('warn');
    } else {
      $('privateKeyProtection').textContent =
        state.platform === 'darwin'
          ? '本机私钥已存入 macOS 系统钥匙串，由系统加密保护。'
          : '本机私钥已由 Windows 系统加密保护，只有这台电脑的登录账户能读取。';
      $('privateKeyProtection').classList.remove('warn');
    }
  } else if (state.platform === 'darwin') {
    $('privateKeyProtection').textContent =
      '本机私钥保存在秋鸿的数据文件里，只有这台电脑的登录账户能读取。为避免更新后反复弹出钥匙串授权，macOS 默认不使用系统钥匙串；可在设置里手动开启。';
  } else {
    $('privateKeyProtection').textContent =
      '警告：系统加密不可用，本机私钥没有额外的系统保护。';
  }
  const dpapiBroken = state.platform === 'win32' && info.systemProtection === false;
  $('privateKeyProtection').classList.toggle(
    'warn',
    (!local.privateKeyProtected && state.platform !== 'darwin') || dpapiBroken
  );

  const canPair = !!peer && peer.app === 'qiuhong' && !!sec.deviceId;
  const canIgnore = sec.state === 'key-changed' && !!sec.canIgnore;
  $('pairBenefit').classList.toggle('hidden', !canPair || paired || showCode);
  $('securityIgnoreChange').classList.toggle('hidden', !canIgnore);
  $('securityPairStart').classList.toggle('hidden', showCode || !canPair);
  $('securityPairStart').textContent =
    paired || keyChangedBlocked ? '重新配对' : '手动配对（更安全）';
  $('securityPairConfirm').classList.toggle(
    'hidden',
    !showCode || !!(pairing && pairing.confirmedLocal)
  );
  $('securityPairAbort').classList.toggle('hidden', !showCode);
}

async function openSecurityModal() {
  const key = state.currentKey;
  if (!key || isGroupKey(key)) return;
  state.securityPeerKey = key;
  $('securityMask').classList.remove('hidden');
  const info = await bridge.getSecurityInfo(key);
  if (state.securityPeerKey === key) renderSecurityInfo(info);
}

function closeSecurityModal() {
  const key = state.securityPeerKey;
  // 配对进行中关闭窗口，视为取消配对并通知对端
  const pairing = !!key && !$('securityPairAbort').classList.contains('hidden');
  $('securityMask').classList.add('hidden');
  state.securityPeerKey = null;
  if (!pairing) return;
  bridge
    .cancelPairing(key)
    .then(() => bridge.getSecurityInfo(key))
    .then((info) => {
      if (!info || !info.peer) return;
      state.peers.set(key, { ...state.peers.get(key), security: info.peer.security });
      scheduleContactsRender();
      updateChatHeader();
    })
    .catch(() => {});
  toast('已取消配对');
}

function applySecurityResult(key, info) {
  if (!info || !info.peer) return;
  state.peers.set(key, { ...state.peers.get(key), security: info.peer.security });
  renderSecurityInfo(info);
  renderContacts();
  updateChatHeader();
}

// ---------------- 新建群聊 ----------------
function openGroupDialog() {
  $('groupName').value = '';
  const listEl = $('memberList');
  listEl.innerHTML = '';
  const peers = Array.from(state.peers.values())
    .filter((p) => p.online !== false)
    .sort((a, b) => peerName(a).localeCompare(peerName(b), 'zh-Hans-CN'));

  if (!peers.length) {
    const empty = document.createElement('div');
    empty.className = 'member-empty';
    empty.textContent = '当前没有在线联系人，请确认同事已打开秋鸿后刷新。';
    listEl.appendChild(empty);
  }

  for (const peer of peers) {
    const item = document.createElement('label');
    item.className = 'member-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = peerIdentity(peer);
    // 带自签名的设备 id 与 members 逐位对齐传给主进程，后续按稳定身份匹配群成员
    cb.dataset.deviceId = peer.securitySigned && peer.deviceId ? peer.deviceId : '';
    item.appendChild(cb);
    item.appendChild(createAvatar(peerName(peer), 'xs', false));
    const main = document.createElement('div');
    main.className = 'member-main';
    const nm = document.createElement('div');
    nm.className = 'member-name';
    nm.textContent = peerName(peer);
    const sub = document.createElement('div');
    sub.className = 'member-sub';
    sub.textContent = [peer.group, peer.ip].filter(Boolean).join(' · ');
    main.appendChild(nm);
    main.appendChild(sub);
    item.appendChild(main);
    listEl.appendChild(item);
  }

  $('groupCreate').disabled = peers.length === 0;
  $('groupMask').classList.remove('hidden');
  $('groupName').focus();
}

function closeGroupDialog() {
  $('groupMask').classList.add('hidden');
}

async function createGroupFromDialog() {
  const name = $('groupName').value.trim();
  if (!name) {
    toast('请输入群名称');
    $('groupName').focus();
    return;
  }
  const boxes = Array.from(
    document.querySelectorAll('#memberList input[type="checkbox"]:checked')
  );
  const members = boxes.map((cb) => cb.value);
  const ids = boxes.map((cb) => cb.dataset.deviceId || '');
  if (!members.length) {
    toast('请至少选择一位群成员');
    return;
  }
  if (members.length >= GROUP_MEMBER_LIMIT) {
    toast(`群成员上限 ${GROUP_MEMBER_LIMIT} 人（含自己），请减少成员`, 4000);
    return;
  }
  const group = await bridge.createGroup(name, members, ids);
  if (!group) {
    toast('创建群聊失败');
    return;
  }
  state.groups.set(group.id, group);
  state.messages.set(groupKeyOf(group.id), []);
  closeGroupDialog();
  state.activeTab = 'groups';
  document.querySelectorAll('.tab').forEach((t) => {
    t.classList.toggle('active', t.dataset.tab === 'groups');
  });
  await selectGroup(group.id);
  toast(`群聊「${group.name}」已创建`);
}

function updatePortWarning() {
  const port = Number($('cfgPort').value);
  $('portWarn').classList.toggle('hidden', !port || port === 2425);
}

async function saveSettings() {
  const name = $('cfgName').value.trim();
  const deviceName = $('cfgDevice').value.trim();
  const group = $('cfgGroup').value.trim();
  const status = $('cfgStatus').value.trim() || '在线';
  const refresh = Number($('cfgRefresh').value);
  const scanSubnets = $('cfgScan').value.trim();
  const port = Number($('cfgPort').value);
  const dir = $('cfgDir').value.trim();
  const themeSel = $('cfgTheme');
  const theme = themeSel && ['light', 'dark', 'system'].includes(themeSel.value) ? themeSel.value : 'system';
  if (!name) {
    toast('昵称不能为空');
    $('cfgName').focus();
    return;
  }
  if (!refresh || refresh < 1 || refresh > 60) {
    toast('自动刷新需在 1 - 60 分钟之间');
    $('cfgRefresh').focus();
    return;
  }
  if (!port || port < 1 || port > 65535) {
    toast('端口需在 1 - 65535 之间');
    $('cfgPort').focus();
    return;
  }
  const patch = {
    userName: name,
    deviceName,
    groupName: group,
    status,
    refreshInterval: Math.round(refresh),
    scanSubnets,
    port,
    downloadDir: dir,
    autoAccept: $('cfgAutoAccept').checked,
    closeToTray: $('cfgCloseToTray').checked,
    sound: $('cfgSound').checked,
    onlyTrusted: $('cfgOnlyTrusted').checked,
    emojiCompat: $('cfgEmojiCompat').checked,
    theme,
  };
  const portChanged = port !== state.config.port;
  state.config = normalizeConfig({ ...state.config, ...patch });
  applyTheme(theme);
  await bridge.saveConfig(patch);
  if (bridge.setTheme) bridge.setTheme(theme).catch(() => {});
  closeSettings();
  renderSelf();
  toast(
    portChanged
      ? `端口已改为 ${port}，请让同事也改成同一端口，否则互相发现不了`
      : '设置已保存，正在重新加入局域网…',
    portChanged ? 6000 : 2400
  );
  try {
    await bridge.restartNetwork();
  } catch (e) {
    toast('网络重启失败，请检查端口是否被占用', 4000);
  }
  setTimeout(async () => {
    try {
      const peers = await bridge.listPeers();
      state.peers.clear();
      (peers || []).forEach((p) => state.peers.set(p.key, { ...p, online: true }));
      renderContacts();
    } catch (e) {
      /* ignore */
    }
  }, 1200);
}

// ---------------- 事件绑定 ----------------
function setWindowMaximized(maximized) {
  const btn = $('winMaximize');
  if (!btn) return;
  btn.classList.toggle('is-maximized', !!maximized);
  const label = maximized ? '还原' : '最大化';
  btn.title = label;
  btn.setAttribute('aria-label', label);
}

// A10：给仅含图标的按钮同步 title → aria-label（静态 + 动态创建）
function enhanceIconButtonLabels() {
  document.querySelectorAll('button, [role="button"]').forEach((el) => {
    if (el.getAttribute('aria-label')) return;
    const text = (el.textContent || '').trim();
    if (text) return;
    const title = el.getAttribute('title');
    if (title) el.setAttribute('aria-label', title);
  });
}

function bindEvents() {
  initModalA11y();
  wireContactKeyboard();
  enhanceIconButtonLabels();

  // Windows 自绘窗口按钮（样式按平台控制显隐）
  $('winMinimize').addEventListener('click', () => bridge.minimize());
  $('winMaximize').addEventListener('click', async () => {
    setWindowMaximized(await bridge.toggleMaximize());
  });
  $('winClose').addEventListener('click', () => bridge.closeWindow());
  bridge.on('app:maximized', setWindowMaximized);

  $('searchInput').addEventListener('input', (e) => {
    state.filter = e.target.value;
    $('searchClear').classList.toggle('hidden', !state.filter);
    renderContacts();
  });

  $('searchClear').addEventListener('click', () => {
    state.filter = '';
    $('searchInput').value = '';
    $('searchClear').classList.add('hidden');
    renderContacts();
  });

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      state.activeTab = tab.dataset.tab;
      state.collapsed.clear();
      renderContacts();
    });
  });

  $('refreshBtn').addEventListener('click', async () => {
    const beforeOnline = Array.from(state.peers.values()).filter((p) => p.online !== false).length;
    toast('正在刷新局域网联系人…');
    try {
      // 主进程会主动探测每个联系人：没有响应的会被判定为已下线并从在线集合移除
      const peers = await bridge.refreshPeers();
      (peers || []).forEach((p) => state.peers.set(p.key, { ...p, online: true }));
      renderContacts();
      const all = Array.from(state.peers.values());
      const online = all.filter((p) => p.online !== false).length;
      const offline = all.length - online;
      const dropped = Math.max(0, beforeOnline - online);
      if (dropped > 0) {
        toast(`刷新完成：${online} 人在线，${dropped} 人已下线`, 3200);
      } else {
        toast(`刷新完成：${online} 人在线${offline ? `，${offline} 人离线` : ''}`, 2600);
      }
    } catch (e) {
      toast('刷新联系人失败');
    }
  });

  $('aboutLicenseBtn').addEventListener('click', toggleLicenseText);
  $('settingsBtn').addEventListener('click', openSettings);
  $('profileMoreBtn').addEventListener('click', openSettings);
  $('protectKeyBtn').addEventListener('click', protectLocalIdentity);
  $('unprotectKeyBtn').addEventListener('click', unprotectLocalIdentity);

  // 侧栏状态快捷切换菜单
  const statusMenu = $('statusMenu');
  const toggleStatusMenu = () => {
    const anchor = $('selfStatus').getBoundingClientRect();
    const profile = document.querySelector('.profile');
    const profileRect = profile ? profile.getBoundingClientRect() : anchor;
    statusMenu.classList.toggle('hidden');
    if (!statusMenu.classList.contains('hidden')) {
      // 菜单放到整个侧栏头部下方，避免压在窗口拖拽区上导致 Windows 点不到
      const top = Math.max(anchor.bottom + 6, profileRect.bottom + 4);
      const left = Math.min(anchor.left, window.innerWidth - 140);
      statusMenu.style.top = `${top}px`;
      statusMenu.style.left = `${Math.max(8, left)}px`;
      renderSelf(); // 刷新当前选中高亮
    }
  };
  $('selfStatus').addEventListener('click', (e) => {
    e.stopPropagation();
    toggleStatusMenu();
  });
  const nameRow = document.querySelector('.profile-name-row');
  if (nameRow) {
    nameRow.addEventListener('click', (e) => {
      e.stopPropagation();
      toggleStatusMenu();
    });
  }
  window.addEventListener('focus', markActiveChatReadIfNeeded);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') markActiveChatReadIfNeeded();
  });

  document.addEventListener('click', (e) => {
    if (!statusMenu.classList.contains('hidden') && !statusMenu.contains(e.target) && e.target.id !== 'selfStatus') {
      statusMenu.classList.add('hidden');
    }
  });
  statusMenu.querySelectorAll('.status-item').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const value = btn.dataset.status;
      try {
        const next = await bridge.saveConfig({ status: value });
        state.config = normalizeConfig(next || state.config);
        renderSelf();
        toast(`状态已切换为「${value}」`);
      } catch (err) {
        toast('状态保存失败');
      }
      statusMenu.classList.add('hidden');
    });
  });
  $('settingsClose').addEventListener('click', closeSettings);
  document.querySelectorAll('#settingsNav .settings-nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchSettingsSection(btn.dataset.section));
  });
  $('settingsCancel').addEventListener('click', closeSettings);
  $('settingsSave').addEventListener('click', saveSettings);
  $('cfgPort').addEventListener('input', updatePortWarning);
  $('cfgPortDefault').addEventListener('click', () => {
    $('cfgPort').value = '2425';
    updatePortWarning();
  });
  $('settingsMask').addEventListener('click', (e) => {
    if (e.target === $('settingsMask')) closeSettings();
  });

  $('newGroupBtn').addEventListener('click', openGroupDialog);
  $('groupClose').addEventListener('click', closeGroupDialog);
  $('groupCancel').addEventListener('click', closeGroupDialog);
  $('groupCreate').addEventListener('click', createGroupFromDialog);
  $('groupMask').addEventListener('click', (e) => {
    if (e.target === $('groupMask')) closeGroupDialog();
  });

  // 关于窗口事件
  $('aboutClose').addEventListener('click', closeAboutModal);
  $('aboutClose2').addEventListener('click', closeAboutModal);
  $('aboutMask').addEventListener('click', (e) => {
    if (e.target === $('aboutMask')) closeAboutModal();
  });
  $('aboutRepoGitee').addEventListener('click', async (e) => {
    e.preventDefault();
    try { await bridge.openExternal('https://gitee.com/gw-tools/qiuhong'); } catch (_) {}
  });
  $('aboutRepoGithub').addEventListener('click', async (e) => {
    e.preventDefault();
    try { await bridge.openExternal('https://github.com/gaowcn/qiuhong'); } catch (_) {}
  });
  $('aboutEmail').addEventListener('click', async (e) => {
    e.preventDefault();
    try { await bridge.openExternal('mailto:gaow_tools@163.com'); } catch (_) {}
  });

  $('contactInfoClose').addEventListener('click', closeContactInfoModal);
  $('contactInfoClose2').addEventListener('click', closeContactInfoModal);
  $('contactInfoMask').addEventListener('click', (e) => {
    if (e.target === $('contactInfoMask')) closeContactInfoModal();
  });

  $('securityBtn').addEventListener('click', () => {
    if (state.currentKey && isGroupKey(state.currentKey)) {
      toast(`${$('securityBtn').querySelector('span').textContent}；群聊按成员分别加密，受阻成员不会明文补发`, 4500);
      return;
    }
    openSecurityModal();
  });
  $('securityClose').addEventListener('click', closeSecurityModal);
  $('securityCancel').addEventListener('click', closeSecurityModal);
  $('securityMask').addEventListener('click', (e) => {
    if (e.target === $('securityMask')) closeSecurityModal();
  });
  $('securityIgnoreChange').addEventListener('click', async () => {
    const key = state.securityPeerKey;
    if (!key) return;
    const ok = window.confirm(
      '忽略变更后，将继续信任对方的新设备指纹并恢复加密通信。\n\n' +
        '如果对方并没有重装、换电脑或恢复系统，这次指纹变化可能是网络攻击。\n' +
        '忽略后消息仍可能被窃听。\n\n' +
        '确定要忽略本次变更吗？'
    );
    if (!ok) return;
    const res = await bridge.ignorePeerChange(key);
    if (!res || !res.ok) {
      toast((res && res.error) || '忽略变更失败', 5000);
      return;
    }
    applySecurityResult(key, res.security);
    toast('已忽略本次指纹变更；如非本人操作，请尽快核对对方设备', 6000);
  });
  $('securityPairStart').addEventListener('click', async () => {
    const key = state.securityPeerKey;
    if (!key) return;
    const res = await bridge.beginPairing(key);
    if (!res || !res.ok) {
      toast((res && res.error) || '发起配对失败', 4000);
      return;
    }
    applySecurityResult(key, res.security);
    toast('已发起私密配对，请与对方核对确认码', 4000);
  });
  $('securityPairConfirm').addEventListener('click', async () => {
    const key = state.securityPeerKey;
    if (!key) return;
    const res = await bridge.confirmPairing(key);
    if (!res || !res.ok) {
      toast((res && res.error) || '确认配对失败', 4000);
      return;
    }
    applySecurityResult(key, res.security);
  });
  $('securityPairAbort').addEventListener('click', async () => {
    const key = state.securityPeerKey;
    if (!key) return;
    await bridge.cancelPairing(key);
    const info = await bridge.getSecurityInfo(key);
    applySecurityResult(key, info);
    toast('已取消配对');
  });
  $('groupName').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      createGroupFromDialog();
    }
  });

  $('chooseDirBtn').addEventListener('click', async () => {
    const dir = await bridge.chooseDir();
    if (dir) $('cfgDir').value = dir;
  });

  $('soundBtn').addEventListener('click', async () => {
    state.config.sound = !state.config.sound;
    await bridge.saveConfig({ sound: state.config.sound });
    renderSelf();
    toast(state.config.sound ? '已开启新消息提示音' : '已关闭新消息提示音');
  });

  $('filesBtn').addEventListener('click', () => {
    if (state.config.downloadDir) bridge.openPath(state.config.downloadDir);
  });

  $('aboutBtn').addEventListener('click', () => {
    openAboutModal();
  });

  $('openLogsBtn').addEventListener('click', () => {
    bridge.openLogs();
  });

  $('sendBtn').addEventListener('click', sendComposer);
  $('closeChatBtn').addEventListener('click', () => {
    state.currentKey = null;
    $('msgInput').value = '';
    clearStagedFiles();
    renderContacts();
    updateChatHeader();
    renderMessages();
  });

  $('infoBtn').addEventListener('click', () => {
    if (!state.currentKey) return;
    if (isGroupKey(state.currentKey)) {
      openGroupInfoModal();
      return;
    }
    const peer = state.peers.get(state.currentKey);
    if (!peer) return;
    openContactInfoModal(peer);
  });
  $('groupInfoClose').addEventListener('click', closeGroupInfoModal);
  $('groupInfoClose2').addEventListener('click', closeGroupInfoModal);
  $('groupInfoDissolve').addEventListener('click', dissolveCurrentGroup);

  $('historyBtn').addEventListener('click', () => {
    if (!state.currentKey) return;
    const n = (state.messages.get(state.currentKey) || []).length;
    toast(`本机已保存 ${n} 条聊天记录（保存在电脑本地）`);
  });

  $('clearBtn').addEventListener('click', async () => {
    if (!state.currentKey) return;
    if (isGroupKey(state.currentKey)) {
      const group = state.groups.get(groupIdFromKey(state.currentKey));
      if (!group) return;
      if (!window.confirm(`确定清空群聊「${group.name}」的聊天记录吗？`)) return;
      await bridge.clearGroupHistory(group.id);
      state.messages.set(state.currentKey, []);
      state.msgPage = null;
      renderMessages();
      toast('聊天记录已清空');
      return;
    }
    const peer = state.peers.get(state.currentKey);
    if (!window.confirm(`确定清空与「${peerName(peer)}」的聊天记录吗？`)) return;
    await bridge.clearHistory(state.currentKey);
    state.messages.set(state.currentKey, []);
    state.msgPage = null;
    renderMessages();
    toast('聊天记录已清空');
  });

  $('msgInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      sendComposer();
    }
  });

  document.querySelectorAll('.composer-tools [data-tool]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      const tool = btn.dataset.tool;
      if (tool === 'emoji') toggleEmoji(btn);
      else if (tool === 'file' || tool === 'image' || tool === 'folder') pickAndSendFiles(tool);
      void e;
    });
  });

  // 拖拽发送：整个窗口都可接收，输入框、消息区和空状态都生效
  const dropOverlay = $('dropOverlay');
  const dropSub = $('dropSub');
  let dragDepth = 0;

  function dragHasFiles(e) {
    const dt = e.dataTransfer;
    return !!dt && Array.from(dt.types || []).indexOf('Files') >= 0;
  }

  function showDropOverlay(show) {
    if (!dropOverlay) return;
    if (show) {
      dropSub.textContent = state.currentKey
        ? `松开后添加到待发送列表`
        : '请先在左侧选择联系人或群聊';
      dropSub.classList.toggle('warn', !state.currentKey);
    }
    dropOverlay.classList.toggle('hidden', !show);
  }

  document.addEventListener('dragenter', (e) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    dragDepth += 1;
    showDropOverlay(true);
  });
  document.addEventListener('dragover', (e) => {
    if (!dragHasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = state.currentKey ? 'copy' : 'none';
  });
  document.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null) {
      dragDepth = 0;
      showDropOverlay(false);
      return;
    }
    if (!dragHasFiles(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) showDropOverlay(false);
  });
  document.addEventListener('drop', (e) => {
    e.preventDefault();
    dragDepth = 0;
    showDropOverlay(false);
    if (!dragHasFiles(e)) return;
    const items = Array.from(e.dataTransfer.items || []);
    const files = Array.from(e.dataTransfer.files || []).map((file, index) => {
      let isDir = false;
      try {
        const item = items[index];
        const entry = item && item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
        isDir = !!(entry && entry.isDirectory);
      } catch (err) {
        // 无法读取拖放项时仍按普通文件处理，发送阶段会再次检查真实类型
      }
      return { path: file.path, name: file.name, size: file.size, isDir };
    });
    if (!files.length) {
      toast(
        state.platform === 'darwin'
          ? '未识别到可发送的文件，请从访达重新拖入'
          : '未识别到可发送的文件，请从资源管理器重新拖入'
      );
      return;
    }
    if (!state.currentKey) {
      toast('请先在左侧选择联系人或群聊');
      return;
    }
    addStagedFiles(files);
  });

  document.addEventListener('click', (e) => {
    const pop = $('emojiPop');
    if (pop.classList.contains('hidden')) return;
    if (!pop.contains(e.target) && !e.target.closest('[data-tool="emoji"]')) {
      pop.classList.add('hidden');
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeSettings();
      closeGroupDialog();
      closeSecurityModal();
      closeAboutModal();
      closeContactInfoModal();
      const big = $('bigFileMask');
      if (big && !big.classList.contains('hidden')) {
        const cancel = $('bigFileCancel');
        if (cancel) cancel.click();
      }
      $('emojiPop').classList.add('hidden');
      return;
    }
    if (!(e.metaKey || e.ctrlKey) || e.altKey) return;
    const key = String(e.key || '').toLowerCase();
    if (key === 'f') {
      e.preventDefault();
      const input = $('searchInput');
      input.focus();
      input.select();
    } else if (key === 'r') {
      e.preventDefault();
      $('refreshBtn').click();
    }
  });

  // 初始渲染表情面板
  const pop = $('emojiPop');
  for (const emoji of EMOJIS) {
    const b = document.createElement('button');
    b.textContent = emoji;
    b.addEventListener('click', () => {
      const input = $('msgInput');
      if (input.disabled) return;
      const start = input.selectionStart || input.value.length;
      const end = input.selectionEnd || input.value.length;
      input.value = input.value.slice(0, start) + emoji + input.value.slice(end);
      input.selectionStart = input.selectionEnd = start + emoji.length;
      input.focus();
    });
    pop.appendChild(b);
  }
}

function toggleEmoji(anchor) {
  const pop = $('emojiPop');
  if (!pop.classList.contains('hidden')) {
    pop.classList.add('hidden');
    return;
  }
  const rect = anchor.getBoundingClientRect();
  pop.style.left = `${Math.min(rect.left, window.innerWidth - 310)}px`;
  pop.style.top = `${Math.max(10, rect.top - 250)}px`;
  pop.classList.remove('hidden');
}

if (preloadMissing) {
  console.error('[init failed] preload 未加载，window.api 缺失');
  showInitFailure();
} else {
  init().catch((err) => {
    console.error('[init failed]', err && err.stack ? err.stack : String(err));
  });
}
