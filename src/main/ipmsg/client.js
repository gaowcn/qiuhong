'use strict';

const dgram = require('dgram');
const net = require('net');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const P = require('./protocol');
const {
  SecurityManager,
  FILE_CHUNK_SIZE,
  BLOCK_REASON_PEER_CHANGED,
  BLOCK_REASON_LOCAL_CHANGED,
} = require('./security');
const { atomicJsonSync } = require('./atomic');
const { ensureDiskSpace } = require('./disk-space');

const { CMD, OPT, FILE_TYPE } = P;

// 秋鸿自己的客户端标识，避免把自己发的 ENTRY 误判成内网通
const APP_TAG = 'qiuhong';

// ---- 安全限制：只接受内网来源、限制包长与速率，防止被公网扫描或洪水攻击 ----
// IPv4 UDP 载荷上限是 65507 字节，留出余量压到 60KB，避免 dgram.send 抛 ERR_SOCKET_TOO_LARGE
const MAX_UDP_PACKET = 60 * 1024;
const MAX_TEXT_LENGTH = 64 * 1024;
const RATE_LIMIT_PER_SEC = 50;
// TCP 文件服务同样需要限流：每 IP 每秒最多 30 次连接，同时最多 64 条连接、16 个正在发送的传输
const TCP_RATE_LIMIT_PER_SEC = 30;
const MAX_TCP_CONNECTIONS = 64;
const MAX_TCP_TRANSFERS = 16;
// 出站传输超过 10 分钟没有字节推进即判定超时，避免对端崩溃后一直卡在“发送中”；
// 超时只中断本次连接，聊天记录与文件仍然保留，可由接收方发起“重新接收”复活。
const SEND_IDLE_TIMEOUT_MS = 10 * 60 * 1000;
// 接收端长时间没有数据同样中断，文案提示可重试，而不是让用户等到 30 分钟
const RECV_IDLE_TIMEOUT_MS = 10 * 60 * 1000;
// 单个 UDP 报文上限 60KB：文本再留出头部、安全扩展与群扩展的空间
const MAX_OUTGOING_TEXT_BYTES = 40 * 1024;
// sharedFiles 的安全硬上限只用于极端内存保护；达到上限时也必须经过活动宽限，
// 绝不按普通 300 条级别淘汰仍可能被接收/取消/回执引用的文件。
const MAX_SHARED_FILES = 20000;
const SHARED_EVICT_GRACE_MS = 60 * 1000;

function isLanAddress(ip, extraNets) {
  const s = String(ip || '').replace(/^::ffff:/i, '');
  if (!s) return false;
  if (s === '::1' || s === 'localhost') return true;
  if (/^fe80:/i.test(s)) return true; // IPv6 链路本地
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  // 用户在设置里显式添加的扫描网段同样视为内网
  if (ipInNets(s, extraNets)) return true;
  if (a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

// ---- 状态预设：在线 / 离开 / 忙碌（历史值「工作中」自动归一成「在线」） ----
const ONLINE_STATUSES = new Set(['在线']);
const STATUS_COMPAT = { 工作中: '在线' };

function normalizeStatus(status) {
  let s = String(status == null ? '' : status)
    .replace(/[\r\n]/g, ' ')
    .trim()
    .slice(0, 16);
  if (STATUS_COMPAT[s]) s = STATUS_COMPAT[s];
  return s;
}

function statusIsAbsent(status) {
  const s = normalizeStatus(status);
  return !!s && !ONLINE_STATUSES.has(s);
}

function normalizeRefreshMinutes(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 5;
  return Math.max(1, Math.min(60, Math.round(n)));
}

// ---- 扫描网段：支持 192.168.2.0/24、192.168.2.*、192.168.2、192.168.2.255 ----
const MAX_SCAN_TARGETS = 32;

function ipv4ToInt(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || ''));
  if (!m) return null;
  const nums = m.slice(1).map(Number);
  if (nums.some((n) => n > 255)) return null;
  return (((nums[0] << 24) >>> 0) + (nums[1] << 16) + (nums[2] << 8) + nums[3]) >>> 0;
}

function intToIpv4(n) {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
}

function ipInNets(ip, nets) {
  if (!nets || !nets.length) return false;
  const n = ipv4ToInt(String(ip || '').replace(/^::ffff:/i, ''));
  if (n == null) return false;
  return nets.some((net) => ((n & net.mask) >>> 0) === net.network);
}

// 返回 { targets: 广播地址列表, nets: 用于放行入站报文的网段 }
function parseScanSubnets(input) {
  const targets = new Set();
  const nets = [];
  const text = Array.isArray(input) ? input.join(',') : String(input || '');
  const items = text
    .split(/[\s,，;；]+/)
    .filter(Boolean)
    .slice(0, MAX_SCAN_TARGETS);
  for (const raw of items) {
    const item = raw.trim();
    if (!item) continue;
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(item);
    if (cidr) {
      const ipNum = ipv4ToInt(cidr[1]);
      const bits = Number(cidr[2]);
      if (ipNum == null || bits < 8 || bits > 32) continue;
      const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
      const network = (ipNum & mask) >>> 0;
      targets.add(bits === 32 ? intToIpv4(ipNum) : intToIpv4((network | (~mask >>> 0)) >>> 0));
      nets.push({ network, mask });
      continue;
    }
    const c24 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.(\*|255))?$/.exec(item);
    if (c24) {
      const a = Number(c24[1]);
      const b = Number(c24[2]);
      const c = Number(c24[3]);
      if (a > 255 || b > 255 || c > 255) continue;
      targets.add(`${a}.${b}.${c}.255`);
      nets.push({ network: ipv4ToInt(`${a}.${b}.${c}.0`), mask: 0xffffff00 });
      continue;
    }
    if (ipv4ToInt(item) != null) {
      targets.add(item);
      nets.push({ network: ipv4ToInt(item), mask: 0xffffffff });
    }
  }
  return { targets: Array.from(targets), nets };
}

// 内网通 / 飞秋 把用户在客户端设置的名字放在 hostName 段，userName 是系统账号；
// ENTRY 的 extra 与 UTF-8 扩展也可能明确携带昵称，由解析器写入 pkt.nick。
function pickDisplayName(pkt) {
  if (pkt.nick) return pkt.nick;
  // 秋鸿自己：hostName 段放昵称
  if (pkt.app === APP_TAG) return pkt.hostName || pkt.userName;
  // 内网通 / 飞秋：userName 是系统账号，hostName 是昵称，分组在独立分段
  if (pkt.group && pkt.hostName && pkt.hostName !== pkt.userName) {
    return pkt.hostName;
  }
  return pkt.userName;
}

function now() {
  return Date.now();
}

// 通信被安全策略阻止时的提示：必须与本机所处的位置一致。
// 变更方（我方密钥变了，对端因此拒绝通信）与未变更方（对端密钥变了，我方拒绝通信）文案不同。
function blockedSendReason(sec) {
  if (sec && sec.blockedReason) return sec.blockedReason;
  if (sec && sec.state === 'key-changed-blocked') return BLOCK_REASON_PEER_CHANGED;
  return '对端安全状态已变化，通信已被阻止。';
}

function isLocalIp(ip) {
  if (!ip) return false;
  if (ip === '127.0.0.1' || ip === '::1') return true;
  for (const list of Object.values(os.networkInterfaces())) {
    for (const info of list || []) {
      if (info.address === ip) return true;
    }
  }
  return false;
}

function broadcastAddresses() {
  const out = new Set(['255.255.255.255']);
  for (const list of Object.values(os.networkInterfaces())) {
    for (const info of list || []) {
      if (info.family !== 'IPv4' || info.internal) continue;
      const ip = info.address.split('.').map(Number);
      const mask = info.netmask.split('.').map(Number);
      if (ip.length !== 4 || mask.length !== 4) continue;
      out.add(ip.map((n, i) => (n | (~mask[i] & 255)) >>> 0).join('.'));
    }
  }
  return Array.from(out);
}

function safeFileName(name) {
  const base = path.basename(String(name || 'file')).replace(/[\\/:*?"<>|\0]/g, '_');
  return base.trim() || 'file';
}

// 秋鸿之间文件名中的冒号用 :: 转义（与协议解析对应）；其他客户端仍替换成 _
function wireFileName(name, qiuhong) {
  const text = String(name == null ? '' : name).replace(/[\r\n\x07]/g, '_');
  return qiuhong ? text.replace(/:/g, '::') : text.replace(/:/g, '_');
}

function uniquePath(dir, name) {
  let target = path.join(dir, name);
  if (!fs.existsSync(target)) return target;
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  for (let i = 1; i < 10000; i++) {
    target = path.join(dir, `${stem} (${i})${ext}`);
    if (!fs.existsSync(target)) return target;
  }
  return path.join(dir, `${stem}-${Date.now()}${ext}`);
}

// 并发安全地占位一个目标文件名：exists+rename 之间存在 TOCTOU，
// 两个同名文件同时下载会算出同一个目标路径，后完成的 rename 直接覆盖先完成的文件。
// 这里用 O_EXCL 原子创建占位文件，失败（已存在）就试下一个候选名；成功返回的路径由调用方负责最终写入。
const reservationMarkers = new Map();

function reservationIdentity(stat) {
  return {
    dev: Number(stat.dev) || 0,
    ino: Number(stat.ino) || 0,
    size: Number(stat.size) || 0,
  };
}

function reservationIdentityMatches(value, stat) {
  if (value.dev == null || value.ino == null) return false;
  return (
    Number(value.dev) === Number(stat.dev) &&
    Number(value.ino) === Number(stat.ino) &&
    Number(value.size) === 0 &&
    Number(stat.size) === 0
  );
}

function reserveUniquePath(dir, name) {
  const ext = path.extname(name);
  const stem = name.slice(0, name.length - ext.length);
  const tryReserve = (target) => {
    const fd = fs.openSync(target, 'wx');
    fs.closeSync(fd);
    const stat = fs.statSync(target);
    // 最终文件名上的 0 字节占位用于 O_EXCL 并发互斥；旁边再写一个隐藏标记，
    // 标记同时记录占位文件的 inode，启动时只删除“同一个占位文件”，
    // 不会误删后来由用户创建的空文件，也不会误删已经完成落盘的空文件。
    const marker = path.join(
      dir,
      `.${path.basename(target)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.reserve`
    );
    try {
      fs.writeFileSync(
        marker,
        JSON.stringify({ target: path.basename(target), createdAt: Date.now(), ...reservationIdentity(stat) }),
        { encoding: 'utf8', mode: 0o600, flag: 'wx' }
      );
    } catch (markerError) {
      try {
        fs.unlinkSync(target);
      } catch (e) {
        /* ignore */
      }
      throw markerError;
    }
    reservationMarkers.set(target, marker);
    return target;
  };
  for (let i = 0; i < 10000; i++) {
    const target = i === 0 ? path.join(dir, name) : path.join(dir, `${stem} (${i})${ext}`);
    try {
      return tryReserve(target);
    } catch (e) {
      if (e && e.code === 'EEXIST') continue;
      throw e;
    }
  }
  return tryReserve(path.join(dir, `${stem}-${Date.now()}${ext}`));
}

function releaseUniquePath(target, removeTarget) {
  const marker = reservationMarkers.get(target);
  if (removeTarget) {
    try {
      if (fs.statSync(target).size === 0) fs.unlinkSync(target);
    } catch (e) {
      // 目标已被 rename 或已删除
    }
  }
  if (marker) {
    try {
      fs.unlinkSync(marker);
    } catch (e) {
      // 已删除
    }
    reservationMarkers.delete(target);
  }
}

// 清理进程崩溃时留下的隐藏占位标记和对应的 0 字节目标文件。
function cleanupReservations(root, depth = 0, keepPaths) {
  if (!root || depth > 16) return 0;
  let items;
  try {
    items = fs.readdirSync(root, { withFileTypes: true });
  } catch (e) {
    return 0;
  }
  let cleaned = 0;
  for (const item of items) {
    const full = path.join(root, item.name);
    if (item.isDirectory()) {
      cleaned += cleanupReservations(full, depth + 1, keepPaths);
      continue;
    }
    if (!item.name.startsWith('.') || !item.name.endsWith('.reserve')) continue;
    try {
      const value = JSON.parse(fs.readFileSync(full, 'utf8')) || {};
      const targetName = String(value.target || '');
      if (!targetName || targetName !== path.basename(targetName)) throw new Error('invalid reservation');
      const target = path.join(root, targetName);
      // 周期清理时跳过仍在等待/下载中的目标，避免长传输超过一小时被误删占位，
      // 进而让另一个同名下载抢到同一路径。
      if (keepPaths && keepPaths.has(path.resolve(target))) continue;
      try {
        const stat = fs.statSync(target);
        // inode 匹配才能确认它仍是崩溃前创建的 0 字节占位，而不是用户文件
        // 或已经 rename 完成的合法空文件。
        if (reservationIdentityMatches(value, stat)) fs.unlinkSync(target);
      } catch (e) {
        // 目标已经完成、改名或被用户删除
      }
      fs.unlinkSync(full);
      reservationMarkers.delete(target);
      cleaned += 1;
    } catch (e) {
      // 非本应用格式或暂时无法访问的标记不处理
    }
  }
  return cleaned;
}

// 把底层网络/文件错误映射成用户能理解、且能指导下一步操作的文案
function describeTransferError(err, incoming) {
  const code = err && err.code ? String(err.code) : '';
  const msg = String((err && (err.message || err)) || '');
  if (code === 'ECONNREFUSED') {
    return incoming ? '对方未在接收文件或已离线，可稍后重试' : '对方已离线，可稍后重试';
  }
  if (code === 'ETIMEDOUT' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH') {
    return '网络不通或对方离线，可稍后重试';
  }
  if (code === 'ENOENT') return '文件已被移动或删除，已无法继续传输';
  if (code === 'ENOSPC') return '磁盘空间不足，无法保存文件';
  if (code === 'EACCES' || code === 'EPERM') return '没有权限写入目标文件夹';
  if (msg) return msg;
  return '传输失败，可重试';
}

// 文件夹发送时用 “文件夹/子目录/文件” 形式的相对路径；逐段清理，拒绝 .. 和非法字符
function safeRelativePath(name) {
  const parts = String(name || '').split(/[\\/]+/).filter(Boolean);
  const clean = [];
  for (const part of parts) {
    if (part === '.' || part === '..') return '';
    clean.push(safeFileName(part));
  }
  if (!clean.length || clean.length > 16) return '';
  return clean.join('/');
}

// 等待 udp socket / tcp server 真正关闭；带超时兜底，避免退出或改端口时被永久挂起
function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function waitClosed(target) {
  return new Promise((resolve) => {
    if (!target) return resolve();
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    try {
      target.once('close', finish);
    } catch (e) {
      /* ignore */
    }
    try {
      target.close();
    } catch (e) {
      finish();
    }
    const timer = setTimeout(finish, 800);
    // 不让兜底定时器拖住进程退出
    if (timer.unref) timer.unref();
  });
}

class IpmsgClient extends EventEmitter {
  constructor(options = {}) {
    super();
    this.userName = options.userName || 'Mac 用户';
    this.hostName = (options.hostName || os.hostname()).replace(/\.local$/, '');
    // 发送时沿用内网通的字段习惯：userName 段放系统账号，hostName 段放昵称
    this.accountName = options.accountName || os.userInfo().username || 'user';
    this.groupName = options.groupName || '';
    this.port = Number(options.port) || P.DEFAULT_PORT;
    this.downloadDir = options.downloadDir || path.join(os.homedir(), 'Downloads');
    this.autoAccept = !!options.autoAccept;
    // 当前状态：除「在线」外，其余状态对内网通等客户端广播为“离开”
    this.status = normalizeStatus(options.status) || '在线';
    this.absence = statusIsAbsent(this.status);
    // 自定义扫描网段（可发现其他网段的同事）
    const scan = parseScanSubnets(options.scanSubnets);
    this.scanTargets = scan.targets;
    this.scanNets = scan.nets;
    // 自动刷新间隔（分钟），默认 1 分钟
    this.refreshIntervalMs = normalizeRefreshMinutes(options.refreshInterval) * 60000;
    // 测试与受限平台可注入可用空间查询函数；生产默认使用 statfs/df 自动探测。
    this.availableBytes = typeof options.availableBytes === 'function' ? options.availableBytes : null;

    this.udp = null;
    this.tcp = null;
    this.peers = new Map();
    this.inbox = new Map();
    this.sharedFiles = new Map(); // fileId -> {path, size, mtime, packetNo, peerKey, ip}
    // 旧客户端拒收不带文件号：记录最近一次无号通知时间，避免重发通知误伤同联系人其他文件
    this.tokenlessReleaseAt = new Map();
    this.transfers = new Map(); // transferId -> record
    this.activeServes = new Map(); // `${peerKey}#${fileId}` -> Set<{socket, stream}>，同一文件可有多个并发请求
    // 包号用随机数播种：墙上时钟回拨（NTP 校正 / 改系统时间 / 虚拟机快照）后不会与历史包号重合，
    // 否则接收端去重窗口会把新消息当成重复包静默丢弃。
    this.packetCounter = crypto.randomBytes(4).readUInt32BE(0) % 0x3fffffff;
    this.entryTimer = null;
    this.started = false;
    this.seenPackets = new Map();
    this.seenPacketOrder = [];
    this.rate = new Map(); // ip -> {ts, count}，UDP 速率限制
    this.tcpRate = new Map(); // ip -> {ts, count}，TCP 连接速率限制
    this.tcpConns = 0; // 当前占用的 TCP 连接数（含尚未发出请求的半包连接）
    const dataDir = options.securityDir || options.dataDir || path.join(os.homedir(), '.qiuhong');
    this.fileIdStateFile = path.join(dataDir, 'file-ids.json');
    this.fileSeq = 0;
    try {
      const state = JSON.parse(fs.readFileSync(this.fileIdStateFile, 'utf8'));
      if (state && Number.isInteger(state.last) && state.last > 0 && state.last <= 0xffffffff) {
        this.fileSeq = state.last;
      }
    } catch (e) {
      // 首次升级或状态损坏时从随机位置开始，避免与旧版本已经发出的 1、2、3... 文件号碰撞
      this.fileSeq = crypto.randomBytes(4).readUInt32BE(0);
      if (!this.fileSeq) this.fileSeq = 1;
    }
    // 诊断开关：--trace-packets 时把收到的 SENDMSG 原始报文写入日志（排障用）
    this.tracePackets = process.argv.includes('--trace-packets');
    this.appVersion = String(options.appVersion || '');
    this.security = new SecurityManager({
      enabled: options.security !== false,
      dataDir: options.securityDir || path.join(os.homedir(), '.qiuhong'),
      appVersion: this.appVersion,
      protect: options.protectPrivateKey,
      unprotect: options.unprotectPrivateKey,
    });
    // 文件复活：发送方根据聊天记录重新登记共享文件（主进程注入，避免 client 直接依赖历史数据结构）
    this.reviveLookup = typeof options.reviveLookup === 'function' ? options.reviveLookup : null;
    // 等待复活确认后自动开始下载（应用重启后文件卡仍显示“等待接收”时使用）
    this.reviveAutoAccept = new Map();
  }

  updateOptions(options = {}) {
    if (options.autoAccept !== undefined) this.autoAccept = !!options.autoAccept;
    // 设备名称：设置里改过之后要真正生效（广告里的 hn 会跟着变，对端才能看到新名字）
    const deviceName = String(
      options.deviceName !== undefined ? options.deviceName : options.hostName || ''
    )
      .replace(/[\r\n]/g, ' ')
      .trim()
      .slice(0, 64);
    if (deviceName && deviceName !== this.hostName) {
      this.hostName = deviceName;
      // 立刻广播一次，让对方尽快看到新的设备名称
      if (this.started) this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
    }
    if (options.downloadDir) this.downloadDir = options.downloadDir;
    if (options.groupName !== undefined) this.groupName = options.groupName;
    if (options.scanSubnets !== undefined) {
      const scan = parseScanSubnets(options.scanSubnets);
      this.scanTargets = scan.targets;
      this.scanNets = scan.nets;
    }
    if (options.refreshInterval !== undefined) {
      const ms = normalizeRefreshMinutes(options.refreshInterval) * 60000;
      if (ms !== this.refreshIntervalMs) {
        this.refreshIntervalMs = ms;
        this._restartEntryTimer();
      }
    }
    if (options.status !== undefined && normalizeStatus(options.status) !== this.status) {
      this.setStatus(options.status);
    }
  }

  nextPacketNo() {
    this.packetCounter = (this.packetCounter + 1) >>> 0;
    return this.packetCounter;
  }

  // 文件号跨进程持久化，避免应用重启后再次从 1 开始，把旧文件消息的取消/拒收误配到新文件。
  nextFileId() {
    let candidate = 0;
    do {
      this.fileSeq = (this.fileSeq + 1) >>> 0;
      if (!this.fileSeq) this.fileSeq = 1;
      candidate = this.fileSeq;
    } while (this.sharedFiles.has(candidate));
    try {
      atomicJsonSync(this.fileIdStateFile, { last: candidate });
    } catch (e) {
      // 写盘失败时仍保持本次进程内唯一；下次启动会走随机起点，碰撞概率仍极低
    }
    return candidate;
  }

  peerKey(ip, port) {
    return `${ip}:${port}`;
  }

  _activeServeCount() {
    let count = 0;
    for (const serves of this.activeServes.values()) count += serves.size;
    return count;
  }

  _beginActiveServe(shared, socket, stream) {
    if (this._activeServeCount() >= MAX_TCP_TRANSFERS) return null;
    const key = `${shared.peerKey}#${shared.id}`;
    let serves = this.activeServes.get(key);
    if (!serves) {
      serves = new Set();
      this.activeServes.set(key, serves);
    }
    const active = { socket, stream };
    serves.add(active);
    return { key, active };
  }

  _endActiveServe(handle) {
    if (!handle) return;
    const serves = this.activeServes.get(handle.key);
    if (!serves) return;
    serves.delete(handle.active);
    if (!serves.size) this.activeServes.delete(handle.key);
  }

  // 只删除本记录拥有的隐藏 .part 和目标占位文件，绝不会碰用户同名文件。
  // 断点续传等待期间保留它们；明确拒收、取消或真实失败时才调用这里。
  _discardDownloadArtifacts(rec, resetProgress = false) {
    if (!rec) return;
    if (rec.partialPath) {
      try {
        fs.unlinkSync(rec.partialPath);
      } catch (e) {
        // 文件可能尚未创建或已经改名
      }
      rec.partialPath = '';
    }
    const reserved = rec.reservedPath || rec.path;
    if (reserved) releaseUniquePath(reserved, true);
    rec.reservedPath = '';
    rec.resumeOffset = 0;
    if (resetProgress) rec.received = 0;
  }

  // 安全广告里绑定昵称/主机名/分组（v2 签名），防止中途篡改显示名冒充同事
  _advertisement() {
    return this.security.advertisement({
      nick: this.userName,
      hostName: this.hostName,
      group: this.groupName,
    });
  }

  async start() {
    if (this.started) return;
    await this.security.ready;
    if (this.started) return;
    this.started = true;

    return new Promise((resolve, reject) => {
      let pending = 2;
      const done = () => {
        pending -= 1;
        if (pending === 0) {
          this._scheduleEntry();
          this.emit('started', { port: this.port });
          resolve();
        }
      };

      this.udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.udp.on('error', (err) => {
        this.emit('error', err);
        if (pending > 0) {
          pending = 0;
          reject(err);
        }
      });
      this.udp.on('message', (msg, rinfo) => {
        try {
          this._handleUdp(msg, rinfo);
        } catch (err) {
          this.emit('error', err);
        }
      });
      this.udp.bind(this.port, '0.0.0.0', () => {
        try {
          this.udp.setBroadcast(true);
        } catch (e) {
          // 某些网络环境不允许广播，忽略即可
        }
        done();
      });

      this.tcp = net.createServer((socket) => this._handleTcp(socket));
      this.tcp.on('error', (err) => {
        this.emit('error', err);
        if (pending > 0) {
          pending = 0;
          reject(err);
        }
      });
      this.tcp.listen(this.port, '0.0.0.0', done);
    });
  }

  stop() {
    if (!this.started) return Promise.resolve();
    this.started = false;
    if (this.entryTimer) {
      clearInterval(this.entryTimer);
      this.entryTimer = null;
    }
    if (this.entryBurst) {
      this.entryBurst.forEach(clearTimeout);
      this.entryBurst = null;
    }
    this.broadcastEntry(CMD.BR_EXIT);
    for (const t of this.transfers.values()) {
      if (t.socket) {
        try {
          t.socket.destroy();
        } catch (e) {
          /* ignore */
        }
      }
    }
    this.transfers.clear();
    this.peers.clear();
    this.inbox.clear();
    // udp/tcp 的 close 是异步的；返回 Promise 让调用方（改端口重启）等端口真正释放后再 bind
    const udpClosing = waitClosed(this.udp);
    const tcpClosing = waitClosed(this.tcp);
    this.udp = null;
    this.tcp = null;
    return Promise.all([udpClosing, tcpClosing]);
  }

  setAbsence(absence) {
    this.setStatus(absence ? '离开' : '在线');
  }

  setStatus(status) {
    this.status = normalizeStatus(status) || '在线';
    this.absence = statusIsAbsent(this.status);
    if (this.started) {
      this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
    }
  }

  _entryExt() {
    const st = normalizeStatus(this.status);
    return `${st ? `\nST:${st}` : ''}${P.buildSecurityExt(this._advertisement())}`;
  }

  _scheduleEntry() {
    this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
    this._restartEntryTimer();

    // 首次运行时系统弹“本地网络”授权，最早的广播会被丢弃，
    // 启动后短间隔补发几次，避免必须手动刷新才能看到联系人。
    if (this.entryBurst) this.entryBurst.forEach(clearTimeout);
    this.entryBurst = [1500, 4000, 8000, 15000, 30000].map((ms) =>
      setTimeout(() => {
        if (!this.started) return;
        this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
      }, ms)
    );
  }

  _restartEntryTimer() {
    if (this.entryTimer) {
      clearInterval(this.entryTimer);
      this.entryTimer = null;
    }
    if (!this.started) return;
    this.entryTimer = setInterval(() => {
      this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
      this._expirePeers();
      this._pruneMaps();
    }, this.refreshIntervalMs);
  }

  // 限制长期驻留的集合大小，避免长时间运行内存持续增长
  _trimMap(map, max, keep) {
    if (map.size <= max) return;
    for (const [k, v] of map) {
      if (map.size <= max) break;
      if (keep && keep(v)) continue;
      map.delete(k);
    }
  }

  _pruneMaps() {
    const t = now();
    for (const [k, v] of this.transfers) {
      const finished = v.status === 'done' || v.status === 'failed' || v.status === 'blocked';
      if (finished && t - (v.createdAt || 0) > 30 * 60 * 1000) this.transfers.delete(k);
    }
    for (const [k, v] of this.sharedFiles) {
      // 10 分钟没有新的下载请求就释放内存；聊天记录与磁盘文件永久保留，
      // 接收方之后仍可通过 QR1/QR2 复活并按原包号重新拉取。
      if (t - (v.at || 0) > 10 * 60 * 1000 && !this.activeServes.has(`${v.peerKey}#${v.id}`)) {
        this.sharedFiles.delete(k);
      }
    }
    if (this.sharedFiles.size > MAX_SHARED_FILES) {
      const evictBefore = t - SHARED_EVICT_GRACE_MS;
      for (const [k, v] of this.sharedFiles) {
        if (this.sharedFiles.size <= MAX_SHARED_FILES) break;
        if ((v.at || 0) > evictBefore) continue;
        if (this.activeServes.has(`${v.peerKey}#${v.id}`)) continue;
        this.sharedFiles.delete(k);
      }
    }
    this._trimMap(
      this.transfers,
      300,
      (v) => v.status !== 'done' && v.status !== 'failed' && v.status !== 'blocked'
    );
    // sharedFiles 不能按固定条数裁剪：200 人以上群聊连续发送文件时，较早但仍可取的
    // 文件会被误删，导致取消/拒收/落盘确认和新文件号错配。这里只依赖上面的 10 分钟
    // 空闲 TTL；正在发送的记录由 activeServes 保护，不在这里淘汰。
    this._trimMap(this.inbox, 500);
  }

  _expirePeers() {
    // 刷新间隔越长，联系人保留时间越长，避免对方还没到下次广播就被判定离线
    const ttl = Math.max(10 * 60 * 1000, this.refreshIntervalMs * 3);
    const t = now();
    for (const [key, peer] of this.peers.entries()) {
      if (t - (peer.lastSeen || 0) > ttl) {
        this.peers.delete(key);
        this.emit('peer-offline', { ...peer, key });
      }
    }
  }

  /**
   * 主动探测联系人在线状态。
   * 之前只有两种下线判定：对端正常退出时广播 BR_EXIT，以及 ≥10 分钟的 TTL。
   * 对端崩溃、断网或直接结束进程时既收不到 BR_EXIT 也收不到广播，
   * 刷新列表完全识别不到离线，只能等 15 秒 ACK 超时后提示“未收到对方确认”。
   *
   * 这里对每个已知联系人单播一次上线请求并给出响应窗口；窗口内没有回应的判定为已下线，
   * 立即移出在线集合并广播 peer-offline 事件。
   * 为降低 UDP 丢包造成的误判，探测分两轮：首轮没回应的再补一次，仍无回应才判离线。
   */
  async probePeers(timeoutMs = 1600) {
    if (!this.udp) return this.getPeers();
    const seenAt = new Map();
    for (const [key, peer] of this.peers.entries()) seenAt.set(key, peer.lastSeen || 0);

    const probeOnce = (targets) => {
      for (const peer of targets) {
        try {
          this._sendToPeer(peer, CMD.BR_ENTRY | OPT.UTF8 | OPT.CAP_UTF8, {
            extra: this.userName,
            group: this.groupName,
            ext: this._entryExt(),
            app: APP_TAG,
            utf8: true,
          });
        } catch (e) {
          // 单个目标探测失败不影响其他联系人
        }
      }
    };

    const silent = () =>
      Array.from(this.peers.values()).filter(
        (peer) => (peer.lastSeen || 0) <= (seenAt.get(peer.key) || 0)
      );

    // 首轮：单播 + 广播，覆盖只监听广播的老客户端
    probeOnce(Array.from(this.peers.values()));
    this.broadcastEntry(CMD.BR_ENTRY);
    await delay(Math.max(200, Math.floor(timeoutMs / 2)));

    // 二轮：给上一轮没回应的联系人补一次探测，抵消 UDP 丢包
    const missed = silent();
    if (missed.length) {
      probeOnce(missed);
      await delay(Math.max(200, Math.floor(timeoutMs / 2)));
    }

    // 仍然没有任何回应：判定为已下线
    const offline = [];
    for (const peer of silent()) {
      if (!this.peers.has(peer.key)) continue; // 期间已收到 BR_EXIT
      this.peers.delete(peer.key);
      offline.push({ ...peer, key: peer.key });
    }
    for (const peer of offline) this.emit('peer-offline', peer);
    return this.getPeers();
  }

  broadcastEntry(mode) {
    if (!this.udp) return;
    const cmd =
      mode |
      OPT.UTF8 |
      OPT.CAP_UTF8 |
      (this.absence && mode !== CMD.BR_EXIT ? OPT.ABSENCE : 0);
    const buf = this._build(cmd, {
      extra: this.userName,
      group: this.groupName,
      ext: this._entryExt(),
      app: APP_TAG,
      utf8: true,
    });
    const targets = new Set(broadcastAddresses());
    for (const addr of this.scanTargets || []) targets.add(addr);
    for (const addr of targets) {
      this.udp.send(buf, 0, buf.length, this.port, addr, () => {});
    }
  }

  // 窗口恢复、系统唤醒、网络恢复时立即广播一次，避免等待下一个刷新周期
  announcePresence() {
    if (!this.started) return;
    this.broadcastEntry(this.absence ? CMD.BR_ABSENCE : CMD.BR_ENTRY);
    this._restartEntryTimer();
  }

  sendEntryTo(ip, port) {
    if (!this.udp) return;
    const cmd =
      CMD.BR_ENTRY |
      OPT.UTF8 |
      OPT.CAP_UTF8 |
      (this.absence ? OPT.ABSENCE : 0);
    const buf = this._build(cmd, {
      extra: this.userName,
      group: this.groupName,
      ext: this._entryExt(),
      app: APP_TAG,
      utf8: true,
    });
    this.udp.send(buf, 0, buf.length, port, ip, () => {});
  }

  _build(cmd, { extra = '', group = '', fileList = '', ext = '', app = '', utf8 = true, packetNo } = {}) {
    return P.buildPacket({
      packetNo: packetNo || this.nextPacketNo(),
      userName: this.accountName,
      hostName: this.userName,
      command: cmd,
      extra,
      group,
      fileList,
      ext,
      app,
      encodingUtf8: utf8,
    });
  }

  _sendToPeer(peer, cmd, opts = {}) {
    if (!this.udp || !peer) return null;
    const packetNo = this.nextPacketNo();
    const buf = this._build(cmd, { ...opts, packetNo });
    this.udp.send(buf, 0, buf.length, peer.port, peer.ip, () => {});
    return packetNo;
  }

  // 去重窗口：保留最近 10 分钟、最多 5000 个包摘要。
  // 用 Map(key -> 时间戳) 而不是无限 Set，长时间运行也不会把内存吃满。
  _markSeen(key) {
    if (this.seenPackets.has(key)) return false;
    const t = now();
    this.seenPackets.set(key, t);
    this.seenPacketOrder.push(key);
    while (this.seenPacketOrder.length > 5000) {
      const old = this.seenPacketOrder.shift();
      this.seenPackets.delete(old);
    }
    const cutoff = t - 10 * 60 * 1000;
    while (this.seenPacketOrder.length) {
      const head = this.seenPacketOrder[0];
      const ts = this.seenPackets.get(head);
      if (ts != null && ts >= cutoff) break;
      this.seenPacketOrder.shift();
      if (ts != null) this.seenPackets.delete(head);
    }
    return true;
  }

  // 每源 IP 每秒最多 limit 个包；map 区分 UDP / TCP 两套计数
  _allowRate(ip, map = this.rate, limit = RATE_LIMIT_PER_SEC) {
    const t = now();
    let rec = map.get(ip);
    if (!rec || t - rec.ts >= 1000) {
      rec = { ts: t, count: 0 };
      map.set(ip, rec);
    }
    rec.count += 1;
    if (map.size > 512) {
      for (const [k, v] of map) {
        if (t - v.ts > 5000) map.delete(k);
      }
    }
    return rec.count <= limit;
  }

  _peerAdvertisement(peer) {
    const sec = peer && peer.security;
    if (!sec || !sec.deviceId || !sec.publicKey) return null;
    return { v: 1, d: sec.deviceId, k: sec.publicKey, c: sec.capabilities || 'mf', av: sec.appVersion || '' };
  }

  _sendPairing(peer, payload) {
    this._sendToPeer(peer, CMD.PAIR | OPT.UTF8, {
      ext: `${this._entryExt()}${P.buildPairingExt(payload)}`,
      utf8: true,
      app: APP_TAG,
    });
  }

  // 同一 deviceId 换了 ip:port：把安全路由和在线联系人迁到新键，主进程再迁移历史。
  _migratePeerIdentity(key, deviceId, pkt, rinfo) {
    if (!deviceId || !this.peers.size) return;
    const adKey = pkt.security && pkt.security.k ? String(pkt.security.k) : '';
    let oldKey = '';
    let oldPeer = null;
    for (const [k, p] of this.peers) {
      if (k === key || !p || p.deviceId !== deviceId) continue;
      // 同一 deviceId 但公钥已变属于“指纹变更”，不能当成换 IP 迁移
      if (adKey && p.publicKey && p.publicKey !== adKey) continue;
      oldKey = k;
      oldPeer = p;
      break;
    }
    if (!oldKey || !oldPeer) return;
    this.peers.delete(oldKey);
    if (this.security && typeof this.security.migrateRoute === 'function') {
      this.security.migrateRoute(oldKey, key);
    }
    this.emit('peer-migrated', {
      oldKey,
      newKey: key,
      deviceId,
      peer: {
        key,
        ip: rinfo.address,
        port: rinfo.port,
        userName: pkt.userName,
        hostName: pkt.hostName,
        name: pickDisplayName(pkt),
        nick: pkt.nick || oldPeer.nick || '',
        group: pkt.group || oldPeer.group || '',
        status: pkt.status || oldPeer.status || '',
        absence: !!oldPeer.absence,
        utf8: pkt.utf8,
        app: pkt.app || oldPeer.app || '',
        self: false,
        lastSeen: now(),
      },
    });
  }

  // 接收方落盘成功后回 ACK；发送方收到才把状态从“已送达”升级为“对方已接收”
  _handleFileAck(pkt, key, rinfo) {
    const ack = pkt.fileAck;
    const shared = ack ? this.sharedFiles.get(ack.f) : null;
    if (!shared) return;
    if (shared.packetNo !== ack.p) return;
    if (shared.peerKey !== key && shared.ip !== rinfo.address) return;
    if (ack.ok) {
      if (shared.acked) return;
      shared.acked = true;
      // 落盘确认后不再需要继续共享该文件；也避免后续重复的“停止/拒收”通知误配到它
      this.sharedFiles.delete(shared.id);
      this.emit('file-received', {
        peerKey: shared.peerKey,
        packetNo: shared.packetNo,
        fileId: shared.id,
        name: shared.name,
        ok: true,
      });
      return;
    }
    if (shared.ackFailed) return;
    shared.ackFailed = true;
    this.emit('file-received', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
      ok: false,
      reason: ack.r || '对方保存文件失败',
    });
  }

  _sendFileAck(rec, ok, reason) {    if (!rec) return;
    if (ok && rec.ackSent === 'ok') return;
    if (!ok && rec.ackSent) return;
    rec.ackSent = ok ? 'ok' : 'fail';
    const peer = rec.peer || this.peers.get(rec.peerKey);
    if (!peer || !peer.ip) return;
    const payload = {
      p: rec.packetNo,
      f: rec.fileId,
      s: rec.sessionId || '',
      ok: ok ? 1 : 0,
      r: reason ? String(reason).slice(0, 120) : '',
    };
    const ext = P.buildFileAckExt(payload);
    // UDP 会丢包。ACK 只对应一条已完成文件，重复发送的放大量很小；发送三次提高
    // “接收方已落盘”确认到达发送方的概率，发送方侧也会按 fileId/packetNo 去重。
    const send = () => {
      try {
        this._sendToPeer(peer, CMD.SENDINFO | OPT.UTF8, { ext, utf8: true });
      } catch (e) {
        // ACK 丢失不影响本地已落盘状态
      }
    };
    send();
    for (const wait of [400, 1200]) {
      const timer = setTimeout(send, wait);
      if (timer.unref) timer.unref();
    }
  }

  // 接收方发起复活：请求发送方按原包号重新登记共享文件。
  // 只有秋鸿之间使用；旧客户端收到未知命令会直接忽略。
  requestRevive(peerKey, packetNo, fileId, meta = {}) {
    const peer = this.peers.get(peerKey);
    if (!peer || !peer.ip) return { ok: false, error: '对方当前离线，无法重新接收' };
    const localDevice =
      this.security && this.security.identity ? this.security.identity.deviceId : '';
    const ext = P.buildReviveRequestExt({
      p: packetNo >>> 0,
      f: fileId >>> 0,
      d: localDevice,
      s: Number.isFinite(meta.size) ? meta.size : -1,
      n: String(meta.name || ''),
    });
    try {
      this._sendToPeer(peer, CMD.REVIVE_REQ | OPT.UTF8, { ext, utf8: true, app: APP_TAG });
    } catch (e) {
      return { ok: false, error: '发送重新接收请求失败' };
    }
    if (meta.autoAccept) {
      const key = `${peerKey}:${packetNo >>> 0}:${fileId >>> 0}`;
      this.reviveAutoAccept.set(key, true);
      if (this.reviveAutoAccept.size > 200) {
        const first = this.reviveAutoAccept.keys().next();
        if (!first.done) this.reviveAutoAccept.delete(first.value);
      }
    }
    return { ok: true };
  }

  _handleReviveRequest(pkt, key, rinfo) {
    const req = pkt.reviveRequest;
    const peer = this.peers.get(key) || { ip: rinfo.address, port: rinfo.port };
    if (!req) return;
    const reply = (ok, reason, file) => {
      const ext = P.buildReviveResponseExt({
        p: req.p,
        f: req.f,
        ok: ok ? 1 : 0,
        r: reason || '',
        n: file ? file.name : '',
        s: file ? file.size : -1,
      });
      try {
        this._sendToPeer(peer, CMD.REVIVE_RES | OPT.UTF8, { ext, utf8: true });
      } catch (e) {
        // 回复失败由接收方超时提示
      }
    };
    let shared = this.sharedFiles.get(req.f);
    if (shared && shared.packetNo !== req.p) shared = null;
    if (shared && shared.peerKey !== key && shared.ip !== rinfo.address) shared = null;
    if (!shared && this.reviveLookup) {
      try {
        const meta = this.reviveLookup(key, req.p, req.f);
        if (meta && meta.path) {
          shared = {
            id: req.f,
            path: meta.path,
            name: meta.name || req.n || '文件',
            size: Number.isFinite(meta.size) ? meta.size : req.s,
            mtime: meta.mtime || 0,
            peerKey: key,
            ip: peer.ip || rinfo.address,
            packetNo: req.p,
            secure: false,
            sessionId: '',
            security: null,
            recipientDeviceId: meta.recipientDeviceId || '',
            at: now(),
          };
        }
      } catch (e) {
        shared = null;
      }
    }
    if (!shared) {
      reply(false, '原文件已被移动或删除');
      return;
    }
    // 只允许原接收设备复活，避免同网段其他机器凭文件号冒领
    const expectedDevice = shared.recipientDeviceId || '';
    if (expectedDevice && req.d !== expectedDevice) {
      reply(false, '发起方与原始接收设备不一致');
      return;
    }
    if (shared.secure) {
      reply(false, '加密文件需要对方重新发送');
      return;
    }
    let stat;
    try {
      stat = fs.statSync(shared.path);
    } catch (e) {
      reply(false, '原文件已被移动或删除');
      return;
    }
    if (!stat.isFile() || stat.size !== shared.size) {
      reply(false, '原文件已发生变化');
      return;
    }
    shared.size = stat.size;
    shared.at = now();
    shared.peerKey = key;
    shared.ip = peer.ip || rinfo.address;
    this.sharedFiles.set(shared.id, shared);
    reply(true, '', shared);
  }

  // 接收方来拉取文件但发送方找不到原文件：用 QR2 失败回执告知“文件已失效”
  _notifyServeInvalid(remote, packetNo, fileId, reason) {
    const peer = Array.from(this.peers.values()).find((p) => p.ip === remote);
    if (!peer) return;
    const ext = P.buildReviveResponseExt({
      p: packetNo,
      f: fileId,
      ok: 0,
      r: reason || '原文件已被移动或删除',
    });
    try {
      this._sendToPeer(peer, CMD.REVIVE_RES | OPT.UTF8, { ext, utf8: true });
    } catch (e) {
      // 通知失败时接收方会按断开处理
    }
  }

  _handleReviveResponse(pkt, key, rinfo) {    const res = pkt.reviveResponse;
    if (!res) return;
    const peer = this.peers.get(key) || { key, ip: rinfo.address, port: rinfo.port };
    let rec = null;
    for (const item of this.transfers.values()) {
      if (item.packetNo === res.p && item.fileId === res.f && item.peerKey === key) {
        rec = item;
        break;
      }
    }
    if (!res.ok) {
      const reason = res.r || '对方无法重新建立连接';
      this.reviveAutoAccept.delete(`${key}:${res.p >>> 0}:${res.f >>> 0}`);
      if (rec) {
        rec.status = 'failed';
        rec.revived = false;
        rec.error = reason;
        this._emitTransfer(rec);
      }
      this.emit('file-revive-failed', {
        peerKey: key,
        packetNo: res.p,
        fileId: res.f,
        reason,
      });
      return;
    }
    if (!rec) {
      rec = {
        id: `${key}:${res.p}:${res.f}:revive`,
        peerKey: key,
        peer,
        packetNo: res.p,
        fileId: res.f,
        name: res.n || '文件',
        relative: '',
        size: res.s >= 0 ? res.s : 0,
        received: 0,
        status: 'waiting',
        dir: false,
        secure: false,
        sessionId: '',
        security: null,
        createdAt: now(),
        revived: true,
      };
      this.transfers.set(rec.id, rec);
    }
    rec.status = 'waiting';
    rec.revived = true;
    rec.error = '';
    rec.received = 0;
    if (res.n) rec.name = res.n;
    if (res.s >= 0) rec.size = res.s;
    this._emitTransfer(rec);
    // 应用重启后用户点“接收”会走复活流程；确认成功后自动开始下载
    const autoKey = `${key}:${res.p >>> 0}:${res.f >>> 0}`;
    if (this.reviveAutoAccept.has(autoKey)) {
      this.reviveAutoAccept.delete(autoKey);
      if (rec.status === 'waiting') this.acceptTransfer(rec.id);
    }
  }

  _handlePairingPacket(pkt, rinfo, key, known) {
    if (!pkt.pairing) return;
    let peer = known;
    if (!peer) {
      peer = {
        key,
        ip: rinfo.address,
        port: rinfo.port,
        userName: pkt.userName,
        hostName: pkt.hostName,
        name: pickDisplayName(pkt),
        nick: pkt.nick || '',
        group: pkt.group || '',
        status: pkt.status || '',
        absence: false,
        utf8: pkt.utf8,
        app: pkt.app || '',
        self: false,
        lastSeen: now(),
      };
      this.peers.set(key, peer);
      this.emit('peer-online', peer);
    }
    peer.lastSeen = now();
    if (pkt.pairing.t === 'notice') {
      const knownSec = known && known.security;
      if (!knownSec || !knownSec.deviceId || !knownSec.publicKey) return;
      const remoteAd = {
        v: 1,
        d: knownSec.deviceId,
        k: knownSec.publicKey,
        c: knownSec.capabilities || 'mf',
        av: knownSec.appVersion || '',
      };
      if (
        String(pkt.pairing.d || '') !== remoteAd.d ||
        String(pkt.pairing.k || '') !== remoteAd.k
      ) {
        return;
      }
      const next = this.security.handleNotice(key, remoteAd, pkt.pairing);
      if (!next) return;
      const previousState = knownSec.state;
      peer.security = { ...next, pairing: this.security.pairingInfo(key) };
      peer.deviceId = next.deviceId || peer.deviceId || '';
      peer.publicKey = next.publicKey || peer.publicKey || '';
      peer.fingerprint = next.fingerprint || peer.fingerprint || '';
      peer.securitySigned = !!(next.signed || peer.securitySigned);
      if (previousState !== next.state) {
        this._securityEvent(peer, next.state, next.reason);
        this.emit('peer-online', peer);
      }
      return;
    }
    const sec = this._updatePeerSecurity(peer, pkt, known);
    if (!sec || !sec.deviceId) return;
    const result = this.security.handlePairing(key, sec, pkt.pairing);
    if (!result) return;
    if (result.cancelled) {
      if (peer.security) peer.security = { ...peer.security, pairing: null };
      this._pairingEvent(peer, 'cancelled-remote', result.session);
      return;
    }
    if (result.reply) this._sendPairing(peer, result.reply);
    const session = result.session;
    if (!session) return;
    // 配对会话的确认码在上面才生成，需回写到 peer.security 供界面读取
    peer.security = { ...peer.security, pairing: this.security.pairingInfo(key) };
    if (
      session.role === 'responder' &&
      pkt.pairing.t === 'req' &&
      !session.confirmedLocal &&
      !session.activated
    ) {
      this._pairingEvent(peer, 'request', session);
    } else if (session.role === 'initiator' && pkt.pairing.t === 'ack' && session.code) {
      this._pairingEvent(peer, 'code', session);
    }
    if (result.activated) {
      const next = this.security.observe(key, this._peerAdvertisement(peer));
      peer.security = { ...next, pairing: this.security.pairingInfo(key) };
      peer.securitySigned = !!next.signed;
      this._pairingEvent(peer, 'done', session);
      this._securityEvent(peer, 'paired', '私密配对已生效');
      this.emit('peer-online', peer);
    }
  }

  _securityEvent(peer, state, reason) {
    const sec = (peer && peer.security) || null;
    const changedSide = !!(sec && sec.changedSide);
    const messages = {
      default: '已启用端到端加密，使用默认设备指纹',
      paired: '私密配对已生效，通信更安全',
      'key-changed': '对端加密指纹已变更，已临时降级为明文通信；可忽略变更或手动配对',
      'key-changed-local': '对端检测到你的设备指纹已变更，已临时降级为明文通信；请手动配对或联系对方忽略变更',
      'key-changed-blocked': changedSide
        ? BLOCK_REASON_LOCAL_CHANGED
        : BLOCK_REASON_PEER_CHANGED,
      'capability-revoked': '对端已关闭加密能力，通信已阻止',
      'authentication-failed': '加密消息认证失败，已丢弃',
      'plaintext-downgrade': '收到应加密联系人的明文消息，已阻止降级',
    };
    this.emit('security-event', {
      peerKey: peer ? peer.key : '',
      peer: peer || null,
      state: state || 'unknown',
      reason: reason || '',
      message: messages[state] || reason || '安全状态已变化',
      time: now(),
    });
  }

  _pairingEvent(peer, type, session) {
    this.emit('pairing-event', {
      peerKey: peer ? peer.key : '',
      peer: peer
        ? { key: peer.key, name: peer.name || peer.userName || '', ip: peer.ip, port: peer.port }
        : null,
      type,
      code: (session && session.code) || '',
      role: (session && session.role) || '',
      confirmedLocal: !!(session && session.confirmedLocal),
      confirmedRemote: !!(session && session.confirmedRemote),
      time: now(),
    });
  }

  _updatePeerSecurity(peer, pkt, previousPeer) {
    const previous = previousPeer && previousPeer.security;
    let next;
    if (pkt.security) next = this.security.observe(peer.key, pkt.security);
    else if (pkt.encrypted && previous && previous.enabled) next = previous;
    else if (pkt.mode === CMD.PAIR && previous && previous.enabled) next = previous;
    else next = this.security.observe(peer.key, null);
    if (pkt.mode === CMD.PAIR && previous) {
      next = { ...next, pairing: this.security.pairingInfo(peer.key) };
    }
    peer.security = next;
    peer.deviceId = next.deviceId || '';
    peer.publicKey = next.publicKey || '';
    peer.fingerprint = next.fingerprint || '';
    // 对端的设备名称来自已验签广告；没有则保留上一次收到的值
    if (next.deviceName) peer.deviceName = next.deviceName;
    // 只有带自签名广告的 deviceId 才视为“可证明的设备身份”，用于信任/群成员匹配
    peer.securitySigned = !!next.signed;
    peer.app = pkt.app || peer.app || '';
    const before = previous ? `${previous.state}:${previous.fingerprint}:${previous.verified}` : '';
    const after = `${next.state}:${next.fingerprint}:${next.verified}`;
    if (before !== after && next.state !== 'plain') this._securityEvent(peer, next.state, next.reason);
    // 检测到对端指纹变更时，主动通知对端，让变更方知道需要手动配对或请求忽略
    if (pkt.mode !== CMD.PAIR) this._sendChangeNoticeIfNeeded(peer);
    return next;
  }

  _sendChangeNoticeIfNeeded(peer) {
    const sec = peer && peer.security;
    if (!sec) return;
    const ad = this._peerAdvertisement(peer);
    if (!ad) return;
    if (sec.state === 'key-changed' || sec.state === 'key-changed-blocked') {
      const payload = this.security.changeNotice(peer.key, ad);
      if (payload) this._sendPairing(peer, payload);
    } else if (sec.state === 'default') {
      // 忽略变更后对端可能没收到通知，这里按节流自动补发
      const payload = this.security.ignoreNotice(peer.key, ad);
      if (payload) this._sendPairing(peer, payload);
    }
  }

  _blockedResult(peer, error, reason) {
    this._securityEvent(peer, (peer.security && peer.security.state) || 'blocked', reason || error);
    return { blocked: true, error, peerKey: peer.key };
  }

  _handleUdp(msg, rinfo) {
    // 只处理内网来源（含用户配置的扫描网段），公网地址一律丢弃（防止被公网扫描和伪造）
    if (!isLanAddress(rinfo.address, this.scanNets)) return;
    if (msg.length > MAX_UDP_PACKET) return;
    if (!this._allowRate(rinfo.address)) return;

    const pkt = P.parsePacket(msg);
    if (!pkt) return;
    if (!pkt.userName) return;
    // 安全扩展（QH1/QP1/QE1/QF1/QX1）解析失败说明报文被破坏或伪造：
    // 整包丢弃并记日志，避免攻击者靠剥离/损坏扩展把加密会话静默降级成明文。
    if (pkt.securityError) {
      this.emit('security-event', {
        peerKey: `${rinfo.address}:${rinfo.port}`,
        peer: null,
        state: 'malformed-security',
        reason: '安全扩展解析失败，报文已丢弃',
        message: '安全扩展解析失败，报文已丢弃',
        time: now(),
      });
      return;
    }

    if (this.tracePackets && (pkt.mode === CMD.SENDMSG || pkt.mode === 0)) {
      this.emit('trace', {
        from: `${rinfo.address}:${rinfo.port}`,
        packetNo: pkt.packetNo,
        command: `0x${(pkt.command >>> 0).toString(16)}`,
        text: pkt.text,
        raw: msg.toString('latin1').replace(/\x00/g, '\\0').slice(0, 500),
      });
    }
    // 不再仅凭「账号+昵称」丢弃报文：同账号同昵称的同事是合法联系人。
    // 自己的广播只按来源判断：同端口 + 本机地址，或携带与本机相同的设备标识。
    if (rinfo.port === this.port && isLocalIp(rinfo.address)) return;
    const localDeviceId =
      this.security && this.security.identity ? this.security.identity.deviceId : '';
    if (
      localDeviceId &&
      pkt.security &&
      (pkt.security.sg || pkt.security.sg2) &&
      pkt.security.d === localDeviceId
    ) {
      return;
    }

    const key = this.peerKey(rinfo.address, rinfo.port);
    // 同一台设备换了 IP（DHCP 续租 / 切换网卡）时迁移联系人、历史与安全路由，
    // 避免界面上出现两个同名联系人，旧会话的消息也能延续。
    // 只对带签名的广告做迁移，避免伪造一个 deviceId 就把本地联系人挤掉。
    const deviceId =
      pkt.security && (pkt.security.sg || pkt.security.sg2) ? pkt.security.d : '';
    if (deviceId) this._migratePeerIdentity(key, deviceId, pkt, rinfo);
    // 部分客户端把「文字」和「文件列表」拆成同包号的两条 SENDMSG，去重键必须包含载荷内容，
    // 否则后一条会被当成重复包静默丢弃（表现为对方发了文件但界面不出现）。
    // 用整包哈希而不是「长度:文件数」：避免包号回拨后短消息撞键被误判成重复。
    const fingerprint = crypto.createHash('sha1').update(msg).digest('hex').slice(0, 12);
    const dedupeKey = `${key}#${pkt.packetNo}#${pkt.mode}#${fingerprint}`;
    // 加密包只有在认证和上下文校验通过后才进入安全重放窗口。
    if (!pkt.encrypted && !this._markSeen(dedupeKey)) return;

    const known = this.peers.get(key);
    // 文件落盘确认（秋鸿之间的 QA1 扩展）：不影响旧客户端，旧版收不到也保持“已送达”
    if (pkt.fileAck) {
      this._handleFileAck(pkt, key, rinfo);
      return;
    }
    if (pkt.reviveRequest) {
      this._handleReviveRequest(pkt, key, rinfo);
      return;
    }
    if (pkt.reviveResponse) {
      this._handleReviveResponse(pkt, key, rinfo);
      return;
    }
    if (pkt.mode === CMD.PAIR) {
      this._handlePairingPacket(pkt, rinfo, key, known);
      return;
    }
    if (pkt.mode === CMD.BR_EXIT) {
      if (known) {
        this.peers.delete(key);
        this.emit('peer-offline', { key, ...known });
      }
      return;
    }

    if (
      pkt.mode === CMD.BR_ENTRY ||
      pkt.mode === CMD.ANS_ENTRY ||
      pkt.mode === CMD.BR_ABSENCE
    ) {
      const peer = {
        key,
        ip: rinfo.address,
        port: rinfo.port,
        userName: pkt.userName,
        hostName: pkt.hostName,
        name: pickDisplayName(pkt),
        nick: pkt.nick || '',
        group: pkt.group || '',
        status: pkt.status || '',
        absence: pkt.mode === CMD.BR_ABSENCE || !!(pkt.options & OPT.ABSENCE),
        utf8: !!(pkt.options & OPT.CAP_UTF8) || pkt.utf8,
        app: pkt.app || '',
        self: false,
        lastSeen: now(),
      };
      this._updatePeerSecurity(peer, pkt, known);
      this.peers.set(key, peer);
      this.emit('peer-online', peer);
      if (pkt.mode === CMD.BR_ENTRY) {
        // 回应广播，让对方也发现我们（带上状态与离开标记）
        this._sendToPeer(
          peer,
          CMD.ANS_ENTRY | OPT.UTF8 | OPT.CAP_UTF8 | (this.absence ? OPT.ABSENCE : 0),
          {
            extra: this.userName,
            group: this.groupName,
            ext: this._entryExt(),
            app: APP_TAG,
            utf8: true,
          }
        );
      }
      return;
    }

    if (pkt.mode === CMD.SENDMSG) {
      let peer = known;
      if (!peer) {
        peer = {
          key,
          ip: rinfo.address,
          port: rinfo.port,
          userName: pkt.userName,
          hostName: pkt.hostName,
          name: pickDisplayName(pkt),
          nick: pkt.nick || '',
          group: pkt.group || '',
          status: pkt.status || '',
          absence: false,
          utf8: pkt.utf8,
          app: pkt.app || '',
          self: false,
          lastSeen: now(),
        };
      }
      this._updatePeerSecurity(peer, pkt, known);
      if (!known) {
        this.peers.set(key, peer);
        this.emit('peer-online', peer);
      }
      peer.lastSeen = now();

      let incomingText = pkt.text;
      let incomingFiles = pkt.files;
      let incomingGroup = pkt.groupInfo || null;
      let sessionId = '';
      const encrypted = !!pkt.encrypted;
      if (encrypted) {
        if (!peer.security || !peer.security.enabled) {
          this._securityEvent(peer, peer.security ? peer.security.state : 'authentication-failed', '对端安全状态已阻止');
          return;
        }
        try {
          const opened = this.security.openMessage(peer.security, pkt.encrypted, {
            packetNo: pkt.packetNo,
            command: pkt.command,
          });
          incomingText = opened.text;
          incomingFiles = opened.files.map((f) => ({
            ...f,
            // 加密消息由秋鸿接收，文件名里的 :: 需要还原成冒号
            name: String(f.name || '').replace(/::/g, ':'),
            type: f.attr & 0xff,
          }));
          incomingGroup = opened.group;
          sessionId = opened.sessionId;
          // 收到对端新指纹的加密消息，说明此前发出的「忽略变更」通知已生效，停止重发
          if (peer.security && peer.security.state === 'default') {
            this.security.confirmIgnore(peer.key);
          }
        } catch (err) {
          this._securityEvent(peer, 'authentication-failed', String(err.message || err));
          return;
        }
      } else if (peer.security && peer.security.enabled) {
        // 只有对方显式声明「本次传输不加密」时才放行，防止静默降级
        if (!pkt.plaintextOnce) {
          this._securityEvent(peer, 'plaintext-downgrade', '加密联系人发送了明文消息');
          return;
        }
      } else if (peer.security && peer.security.state !== 'plain' && !peer.security.allowPlain) {
        this._securityEvent(peer, peer.security.state, '对端处于安全阻止状态');
        return;
      }

      // 加密消息必须先完成认证，成功后才允许发送 IPMsg 回执。
      if (pkt.options & OPT.SEND_CHECK) {
        this._sendToPeer(peer, CMD.RECVMSG | OPT.UTF8, {
          extra: String(pkt.packetNo),
          utf8: true,
        });
      }

      const message = {
        peerKey: key,
        peer,
        packetNo: pkt.packetNo,
        text:
          incomingText && incomingText.length > MAX_TEXT_LENGTH
            ? `${incomingText.slice(0, MAX_TEXT_LENGTH)}\n……（内容过长，已截断）`
            : incomingText,
        files: [],
        group: incomingGroup,
        encrypted,
        securityState: encrypted
          ? peer.security.state
          : pkt.plaintextOnce
            ? 'plain-once'
            : peer.security && peer.security.allowPlain
              ? peer.security.state
              : 'plain',
        time: now(),
        requiresRead: !!(pkt.options & OPT.READ_CHECK),
      };

      // 同一报文内重复的文件号一律只保留第一条：否则 transfers 会互相覆盖，
      // 后一个 GETFILEDATA 可能取到前一个文件的数据。
      const seenFileIds = new Set();
      for (let fileIndex = 0; fileIndex < incomingFiles.length; fileIndex++) {
        const f = incomingFiles[fileIndex];
        const fid = f.id;
        if (!Number.isInteger(fid) || fid < 0 || fid > 0xffffffff) continue;
        if (seenFileIds.has(fid)) continue;
        seenFileIds.add(fid);
        if (f.type === FILE_TYPE.DIR) {
          message.files.push({
            id: fid,
            name: f.name,
            size: f.size,
            dir: true,
            status: 'unsupported',
            progress: 0,
          });
          continue;
        }
        if (f.type !== FILE_TYPE.REGULAR && f.type !== 0) {
          message.files.push({
            id: fid,
            name: f.name,
            size: f.size,
            status: 'unsupported',
            progress: 0,
          });
          continue;
        }
        // transferId 只在本地使用；加入报文内索引，避免同包同号时互相覆盖
        const transferId = `${key}:${pkt.packetNo}:${fileIndex}:${fid}`;
        const rec = {
          id: transferId,
          peerKey: key,
          peer,
          packetNo: pkt.packetNo,
          fileId: fid,
          name: f.name,
          // 仅秋鸿发来的相对路径才建立子目录（冒号已还原，安全化交给 safeRelativePath）
          relative: pkt.app === 'qiuhong' ? safeRelativePath(f.name) : '',
          size: f.size,
          received: 0,
          status: 'waiting',
          dir: false,
          secure: encrypted,
          sessionId,
          security: encrypted ? { ...peer.security } : null,
          createdAt: now(),
        };
        this.transfers.set(transferId, rec);
        message.files.push({
          id: fid,
          transferId,
          name: f.name,
          size: f.size,
          status: 'waiting',
          progress: 0,
        });
      }

      if (message.requiresRead) {
        this.inbox.set(`${key}:${pkt.packetNo}`, {
          peerKey: key,
          peer,
          packetNo: pkt.packetNo,
        });
      }
      this.emit('message', message);

      if (this.autoAccept) {
        for (const f of message.files) {
          if (f.transferId && f.status === 'waiting') {
            this.acceptTransfer(f.transferId);
          }
        }
      }
      return;
    }

    if (pkt.mode === CMD.RECVMSG) {
      const acked = parseInt(pkt.text, 10);
      if (!Number.isNaN(acked)) {
        this.emit('ack', {
          peerKey: key,
          packetNo: acked,
          peer: known || { ip: rinfo.address, port: rinfo.port },
        });
      }
      return;
    }

    if (pkt.mode === CMD.RELEASEFILES) {
      this._handleReleaseFiles(pkt, key, rinfo.address);
      return;
    }

    if (pkt.mode === CMD.READMSG) {
      const readNo = parseInt(pkt.text, 10);
      if (!Number.isNaN(readNo)) {
        const owner = known || this.peers.get(key);
        this.emit('read', {
          peerKey: key,
          packetNo: readNo,
          app: (owner && owner.app) || '',
          peer: owner || { ip: rinfo.address, port: rinfo.port },
        });
      }
      if (pkt.options & OPT.READ_CHECK) {
        this._sendToPeer(known || { ip: rinfo.address, port: rinfo.port }, CMD.ANSREADMSG | OPT.UTF8, {
          extra: String(pkt.packetNo),
          utf8: true,
        });
      }
      return;
    }

    if (pkt.mode === CMD.ANSREADMSG) {
      return;
    }

    if (pkt.mode === CMD.GETINFO) {
      this._sendToPeer(known || { ip: rinfo.address, port: rinfo.port }, CMD.SENDINFO, {
        extra: `${this.userName}`,
        group: this.groupName,
        utf8: true,
      });
    }
  }

  _handleTcp(socket) {
    // 文件请求只接受已发现联系人的内网 IP，其他来源直接断开
    const remote = String(socket.remoteAddress || '').replace(/^::ffff:/i, '');
    const known = remote && [...this.peers.values()].some((p) => p.ip === remote);
    if (!known || !isLanAddress(remote, this.scanNets)) {
      socket.destroy();
      return;
    }
    // TCP 侧同样限流：每 IP 每秒连接次数 + 当前连接总数，避免内网任意主机瞬间占满 fd
    if (!this._allowRate(remote, this.tcpRate, TCP_RATE_LIMIT_PER_SEC)) {
      socket.destroy();
      return;
    }
    if (this.tcpConns >= MAX_TCP_CONNECTIONS) {
      socket.destroy();
      return;
    }
    this.tcpConns += 1;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.tcpConns = Math.max(0, this.tcpConns - 1);
    };
    socket.on('close', release);
    socket.on('error', release);
    socket.setNoDelay(true);
    // 半包连接不能永久占用：30 秒无进展、或请求长度异常都直接断开
    socket.setTimeout(30000, () => socket.destroy());
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      if (buf.length === 0) socket.destroy();
    }, 3000);
    timer.unref && timer.unref();

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 4096) {
        clearTimeout(timer);
        socket.destroy();
        return;
      }
      const pkt = P.parsePacket(buf);
      if (!pkt) return;
      clearTimeout(timer);
      socket.removeListener('data', onData);
      if (pkt.mode === CMD.GETFILEDATA) {
        this._serveFile(socket, pkt, remote);
      } else if (pkt.mode === CMD.GETDIRFILES) {
        socket.destroy();
      } else {
        socket.destroy();
      }
    };
    socket.on('data', onData);
    socket.on('error', () => {});
  }

  _serveFile(socket, pkt, remote) {
    // 已进入实际文件发送阶段：关闭握手阶段的 30 秒空闲超时，改由字节进度看门狗判断失联
    socket.setTimeout(0);
    const request = P.parseGetFileDataExtra(pkt.text);
    if (!request || !Number.isInteger(request.packetNo) || !Number.isInteger(request.fileId)) {
      socket.destroy();
      return;
    }
    let shared = this.sharedFiles.get(request.fileId);
    if (!shared && this.reviveLookup) {
      // 共享记录 10 分钟无请求会被释放；只要聊天记录里的原文件还在，
      // 收到 GETFILEDATA 时自动重新登记，接收方无需先点“重新接收”。
      const byIp = Array.from(this.peers.values()).find((p) => p.ip === remote);
      if (byIp) {
        try {
          const meta = this.reviveLookup(byIp.key, request.packetNo, request.fileId);
          if (meta && meta.path) {
            shared = {
              id: request.fileId,
              path: meta.path,
              name: meta.name || '文件',
              size: meta.size,
              mtime: meta.mtime || 0,
              peerKey: byIp.key,
              ip: byIp.ip,
              packetNo: request.packetNo,
              secure: false,
              sessionId: '',
              security: null,
              expectFileAck: byIp.app === APP_TAG,
              recipientDeviceId: meta.recipientDeviceId || '',
              at: now(),
            };
          }
        } catch (e) {
          shared = null;
        }
      }
    }
    const peer = shared ? this.peers.get(shared.peerKey) : null;
    if (
      !shared ||
      !peer ||
      remote !== shared.ip ||
      !peer.ip ||
      peer.ip !== shared.ip ||
      request.packetNo !== shared.packetNo
    ) {
      // 文件已被移动/删除或共享记录不存在：明确告诉接收方“文件已失效”，
      // 否则对方只会看到连接被断开，一直停在“等待接收”。
      const reason = !shared
        ? '原文件已被移动或删除'
        : !peer || remote !== shared.ip || peer.ip !== shared.ip
          ? '网络地址已变化，请重新连接'
          : '文件请求已过期';
      this._notifyServeInvalid(remote, request.packetNo, request.fileId, reason);
      socket.destroy();
      return;
    }
    let stat;
    try {
      stat = fs.statSync(shared.path);
    } catch (e) {
      this._notifyServeInvalid(remote, request.packetNo, request.fileId);
      socket.destroy();
      return;
    }
    const offset = Math.max(0, Math.trunc(Number(request.offset) || 0));
    if (!Number.isFinite(offset) || offset > stat.size) {
      this._notifyServeInvalid(remote, request.packetNo, request.fileId, '续传位置无效');
      socket.destroy();
      return;
    }
    // 有新的下载请求就续期，避免长时间分块接收期间被后台清理误删
    shared.at = now();

    if (shared.secure) {
      const current = peer.security;
      if (
        !pkt.fileAuth ||
        stat.size !== shared.size ||
        !current ||
        !current.enabled ||
        !shared.security ||
        current.deviceId !== shared.security.deviceId ||
        current.fingerprint !== shared.security.fingerprint
      ) {
        this._securityEvent(peer, 'authentication-failed', '加密文件请求未通过身份或会话校验');
        socket.destroy();
        return;
      }
      try {
        this.security.openFileRequest(shared.security, pkt.fileAuth, {
          packetNo: pkt.packetNo,
          command: pkt.command,
          originalPacketNo: shared.packetNo,
          fileId: request.fileId,
          sessionId: shared.sessionId,
          offset,
        });
      } catch (err) {
        this._securityEvent(peer, 'authentication-failed', String(err.message || err));
        socket.destroy();
        return;
      }
      this._serveEncryptedFile(socket, shared, stat.size, offset);
      return;
    }

    const start = offset;
    if (this._activeServeCount() >= MAX_TCP_TRANSFERS) {
      socket.destroy();
      return;
    }
    const stream = fs.createReadStream(shared.path, { start });
    const handle = this._beginActiveServe(shared, socket, stream);
    if (!handle) {
      stream.destroy();
      socket.destroy();
      return;
    }
    let served = 0;
    let aborted = false;
    // 60 秒没有任何字节推进说明对端已失联，主动结束并标记发送失败
    const watchdog = setTimeout(() => {
      if (aborted || served >= stat.size) return;
      aborted = true;
      this._emitSendStalled(shared);
      try {
        socket.destroy();
      } catch (e) {
        /* ignore */
      }
      stream.destroy();
    }, SEND_IDLE_TIMEOUT_MS);
    if (watchdog.unref) watchdog.unref();
    stream.on('error', () => {
      aborted = true;
      clearTimeout(watchdog);
      socket.destroy();
    });
    stream.on('data', (chunk) => {
      served += chunk.length;
      if (start + served > stat.size) {
        aborted = true;
        clearTimeout(watchdog);
        socket.destroy();
        stream.destroy();
        return;
      }
      if (watchdog.refresh) watchdog.refresh();
      this._emitSendProgress(shared, start + served);
    });
    socket.on('error', () => {
      aborted = true;
      clearTimeout(watchdog);
      stream.destroy();
    });
    socket.on('close', (hadError) => {
      clearTimeout(watchdog);
      this._endActiveServe(handle);
      if (!aborted && !hadError && start + served === stat.size) {
        this._emitDelivered(shared, stat.size);
      }
    });
    stream.pipe(socket);
  }

  _emitSendProgress(shared, sent) {
    const t = now();
    if (sent < shared.size && t - (shared.progressAt || 0) < 400) return;
    const dt = (t - (shared.progressAt || 0)) / 1000;
    let speed = 0;
    if (dt > 0 && shared.progressSent != null) {
      speed = Math.max(0, (sent - shared.progressSent) / dt);
    }
    shared.progressAt = t;
    shared.progressSent = sent;
    this.emit('file-send-progress', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
      size: shared.size,
      sent,
      speed,
    });
  }

  _emitDelivered(shared, sent) {
    if (shared.delivered) return;
    shared.delivered = true;
    this.emit('file-send-progress', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
      size: shared.size,
      sent,
      speed: 0,
    });
    this.emit('file-delivered', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
      expectAck: !!shared.expectFileAck,
    });
  }

  _emitSendFailed(shared, reason) {
    if (!shared || shared.sendFailed) return;
    shared.sendFailed = true;
    this.emit('file-send-failed', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
      reason: reason || '发送失败',
    });
  }

  // 长时间无进展不是失败：对用户完全不可见，回到“等待对方接收”。
  // 接收方重新点“接收”时会再次发起 GETFILEDATA，发送方自动重新登记共享文件。
  _emitSendStalled(shared) {
    if (!shared) return;
    shared.progressAt = 0;
    shared.progressSent = null;
    this.emit('file-send-stalled', {
      peerKey: shared.peerKey,
      packetNo: shared.packetNo,
      fileId: shared.id,
      name: shared.name,
    });
  }

  _serveEncryptedFile(socket, shared, size, offset = 0) {
    if (this._activeServeCount() >= MAX_TCP_TRANSFERS) {
      socket.destroy();
      return;
    }
    const start = Math.max(0, Math.trunc(Number(offset) || 0));
    if (!Number.isFinite(start) || start > size) {
      socket.destroy();
      return;
    }
    let encryptor;
    try {
      encryptor = this.security.createFileEncryptor(
        shared.security,
        shared.sessionId,
        shared.id,
        start
      );
    } catch (e) {
      socket.destroy();
      return;
    }
    const stream = fs.createReadStream(shared.path, {
      highWaterMark: FILE_CHUNK_SIZE,
      ...(start > 0 ? { start } : {}),
    });
    const handle = this._beginActiveServe(shared, socket, stream);
    if (!handle) {
      stream.destroy();
      socket.destroy();
      return;
    }
    let sent = start;
    let finalWritten = false;
    let failed = false;
    const watchdog = setTimeout(() => {
      if (failed || finalWritten) return;
      this._emitSendStalled(shared);
      fail();
    }, SEND_IDLE_TIMEOUT_MS);
    if (watchdog.unref) watchdog.unref();
    const fail = () => {
      if (failed) return;
      failed = true;
      clearTimeout(watchdog);
      stream.destroy();
      socket.destroy();
    };
    const writeFrame = (chunk, final) => {
      const frame = encryptor.push(chunk, final);
      const length = Buffer.alloc(4);
      length.writeUInt32BE(frame.length, 0);
      finalWritten = final;
      const ok = socket.write(Buffer.concat([length, frame]));
      if (!ok) {
        stream.pause();
        socket.once('drain', () => {
          if (!failed) stream.resume();
        });
      }
    };
    socket.write(encryptor.header);
    stream.on('data', (chunk) => {
      if (failed) return;
      sent += chunk.length;
      if (sent > size) {
        fail();
        return;
      }
      if (watchdog.refresh) watchdog.refresh();
      try {
        writeFrame(chunk, sent === size);
      } catch (e) {
        fail();
        return;
      }
      this._emitSendProgress(shared, sent);
    });
    stream.on('end', () => {
      if (failed) return;
      try {
        // 续传位置恰好已到文件末尾时仍需发送一个空 FINAL 帧，
        // 让接收方能够完成 secretstream 认证并落盘。
        if (!finalWritten && sent === size) writeFrame(Buffer.alloc(0), true);
        if (!finalWritten || sent !== size) {
          fail();
          return;
        }
        clearTimeout(watchdog);
        socket.end();
      } catch (e) {
        fail();
      }
    });
    stream.on('error', fail);
    socket.on('error', fail);
    socket.on('close', (hadError) => {
      clearTimeout(watchdog);
      this._endActiveServe(handle);
      if (!failed && !hadError && finalWritten && sent === size) {
        this._emitDelivered(shared, size);
      }
      stream.destroy();
    });
  }

  // ---- 对外 API ----

  sendText(peerKey, text, options = {}) {
    const peer = this.peers.get(peerKey);
    if (!peer || !text) return null;
    // 先按 UTF-8 字节预检：中文一个字符占 3 字节，按字符数限制会放过超长文本，
    // 导致加密/GX 扩展后超过 60KB 单包上限，发送直接失败且用户不知道原因。
    const textBytes = Buffer.byteLength(String(text), 'utf8');
    if (textBytes > MAX_OUTGOING_TEXT_BYTES) {
      return this._blockedResult(
        peer,
        `消息过长（${textBytes} 字节，上限约 ${MAX_OUTGOING_TEXT_BYTES} 字节），请改用文件发送`
      );
    }
    const needRead = options.needRead !== false;
    // 只有秋鸿之间才请求已读回执；内网通等第三方客户端收到即回已读，无法反映真实阅读
    const wantRead = needRead && peer.app === 'qiuhong';
    const sec = peer.security || { enabled: false, state: 'plain' };
    if (!sec.enabled && !sec.allowPlain && sec.state !== 'plain') {
      return this._blockedResult(peer, blockedSendReason(sec));
    }
    const cmd =
      CMD.SENDMSG |
      OPT.SEND_CHECK |
      (wantRead ? OPT.READ_CHECK : 0) |
      (sec.enabled || peer.utf8 ? OPT.UTF8 : 0);

    if (sec.enabled) {
      const packetNo = this.nextPacketNo();
      let sealed;
      try {
        sealed = this.security.sealMessage(peer.security, packetNo, cmd, {
          text,
          files: [],
          group: options.group || null,
        });
      } catch (err) {
        return this._blockedResult(peer, `消息加密失败：${String(err.message || err)}`);
      }
      const ext = `${P.buildSecurityExt(this._advertisement())}${P.buildEncryptedExt('QE1', sealed.encrypted)}`;
      const buf = this._build(cmd, {
        extra: '',
        ext,
        app: APP_TAG,
        utf8: true,
        packetNo,
      });
      if (buf.length > MAX_UDP_PACKET) {
        return this._blockedResult(peer, '消息加密后超过 IPMsg 单包大小限制，请缩短消息');
      }
      this.udp.send(buf, 0, buf.length, peer.port, peer.ip, () => {});
      return { packetNo, time: now(), encrypted: true, securityState: sec.state };
    }

    const ext = options.group ? P.buildGroupExt(options.group) : '';
    const packetNo = this.nextPacketNo();
    // 明文路径同样要校验最终报文大小（头部 + 文本 + GX + AP），不能只依赖调用方的字数限制
    const buf = this._build(cmd, {
      extra: text,
      utf8: peer.utf8,
      ext,
      app: APP_TAG,
      packetNo,
    });
    if (buf.length > MAX_UDP_PACKET) {
      return this._blockedResult(peer, '消息超过 IPMsg 单包大小限制，请缩短消息或改用文件发送');
    }
    this.udp.send(buf, 0, buf.length, peer.port, peer.ip, () => {});
    return { packetNo, time: now(), encrypted: false, securityState: 'plain' };
  }

  sendFiles(peerKey, paths, text = '', options = {}) {
    const peer = this.peers.get(peerKey);
    if (!peer || !paths || !paths.length) return null;
    const sec = peer.security || { enabled: false, state: 'plain' };
    if (!sec.enabled && !sec.allowPlain && sec.state !== 'plain') {
      return this._blockedResult(peer, blockedSendReason(sec));
    }
    const files = [];
    for (const p of paths) {
      try {
        const stat = fs.statSync(p);
        if (!stat.isFile()) continue;
        const id = this.nextFileId();
        const rel = options.relativeNames && options.relativeNames[p];
        files.push({
          id,
          path: p,
          // 只要对端是秋鸿就保留文件夹结构；其他客户端仍用文件名，避免出现奇怪路径
          name: peer.app === 'qiuhong' && rel ? safeRelativePath(rel) || path.basename(p) : path.basename(p),
          size: stat.size,
          mtime: Math.floor(stat.mtimeMs / 1000),
          attr: FILE_TYPE.REGULAR,
        });
      } catch (e) {
        // 跳过无法读取的文件
      }
    }
    if (!files.length) return null;
    const cmd =
      CMD.SENDMSG |
      OPT.SEND_CHECK |
      (peer.app === 'qiuhong' ? OPT.READ_CHECK : 0) |
      OPT.FILE_ATTACH |
      (sec.enabled || peer.utf8 ? OPT.UTF8 : 0);
    const packetNo = this.nextPacketNo();
    let buf;
    let sessionId = '';
    // 用户只对本次大文件传输选择「不加密」：消息和文件都走明文，并带 QX1 显式标记，
    // 避免被对端当成静默降级拦截；下一次发送仍按默认加密处理。
    const plainOnce = !!(options.plainOnce && sec.enabled);
    if (sec.enabled && !plainOnce) {
      const wireFiles = files.map((f) => ({
        id: f.id,
        // 加密消息由秋鸿接收，文件名同样需要保留冒号
        name: wireFileName(f.name, true),
        size: f.size,
        mtime: f.mtime,
        attr: f.attr,
      }));
      try {
        const sealed = this.security.sealMessage(peer.security, packetNo, cmd, {
          text,
          files: wireFiles,
          group: options.group || null,
        });
        sessionId = sealed.sessionId;
        const ext = `${P.buildSecurityExt(this._advertisement())}${P.buildEncryptedExt('QE1', sealed.encrypted)}`;
        buf = this._build(cmd, {
          extra: '',
          ext,
          app: APP_TAG,
          utf8: true,
          packetNo,
        });
      } catch (err) {
        return this._blockedResult(peer, `附件加密失败：${String(err.message || err)}`);
      }
    } else {
      const ext = `${sec.enabled ? `${P.buildSecurityExt(this._advertisement())}\nQX1:1` : ''}${
        options.group ? P.buildGroupExt(options.group) : ''
      }`;
      buf = this._build(cmd, {
        extra: text,
        fileList: P.buildFileList(files, { colonEscape: peer.app === APP_TAG }),
        ext,
        app: APP_TAG,
        utf8: sec.enabled || peer.utf8,
        packetNo,
      });
    }
    if (buf.length > MAX_UDP_PACKET) {
      return this._blockedResult(peer, '附件信息加密后超过 IPMsg 单包大小限制，请减少文件数量或缩短文件名');
    }
    for (const f of files) {
      this.sharedFiles.set(f.id, {
        ...f,
        peerKey,
        ip: peer.ip,
        packetNo,
        secure: sec.enabled && !plainOnce,
        sessionId,
        security: sec.enabled && !plainOnce ? { ...peer.security } : null,
        plainOnce,
        expectFileAck: peer.app === APP_TAG,
        // 记录原始接收设备：复活请求必须来自同一台设备，避免同网段其他机器冒领文件
        recipientDeviceId: peer.deviceId || '',
        at: now(),
      });
    }
    this.udp.send(buf, 0, buf.length, peer.port, peer.ip, () => {});
    return {
      packetNo,
      time: now(),
      encrypted: sec.enabled && !plainOnce,
      securityState: plainOnce ? 'plain-once' : sec.enabled ? sec.state : 'plain',
      files: files.map((f) => ({ name: f.name, size: f.size, id: f.id, path: f.path })),
    };
  }

  acceptTransfer(transferId) {
    const rec = this.transfers.get(transferId);
    if (!rec || rec.status !== 'waiting') return false;
    this._download(rec);
    return true;
  }

  // 安全策略拦截：把该消息里尚未接收的文件标记为 blocked，底层拒绝下载
  blockMessageFiles(peerKey, packetNo) {
    let blocked = 0;
    for (const rec of this.transfers.values()) {
      if (rec.peerKey === peerKey && rec.packetNo === packetNo && rec.status === 'waiting') {
        rec.status = 'blocked';
        this._emitTransfer(rec);
        blocked++;
      }
    }
    return blocked;
  }

  acceptMessageFiles(peerKey, packetNo) {
    for (const rec of this.transfers.values()) {
      if (rec.peerKey === peerKey && rec.packetNo === packetNo) {
        if (rec.status === 'waiting') this._download(rec);
      }
    }
  }

  // 周期清理占位时保护本进程仍在等待或下载的目标路径。
  activeReservationPaths() {
    const out = new Set();
    for (const rec of this.transfers.values()) {
      if (!rec || !rec.reservedPath) continue;
      if (rec.status === 'waiting' || rec.status === 'downloading') {
        out.add(path.resolve(rec.reservedPath));
      }
    }
    return out;
  }

  rejectTransfer(transferId) {
    const rec = this.transfers.get(transferId);
    if (!rec || rec.status !== 'waiting') return false;
    this._discardDownloadArtifacts(rec, true);
    rec.status = 'rejected';
    this._emitTransfer(rec);
    this._notifyRelease(rec.peerKey, rec.fileId, false);
    return true;
  }

  // 接收方停止：等待中的直接取消；传输中的中断连接并删除半成品。
  // notify=false 用于“对方已经先停止”的场景，避免再回发一条停止通知形成回环。
  cancelTransfer(transferId, options = {}) {
    const rec = this.transfers.get(transferId);
    if (!rec) return false;
    const notify = options.notify !== false;
    if (rec.status === 'waiting') {
      this._discardDownloadArtifacts(rec, true);
      rec.cancelled = true;
      rec.status = 'cancelled';
      rec.error = rec.cancelledByPeer ? '对方取消发送' : '已取消接收';
      this._emitTransfer(rec);
      if (notify) this._notifyRelease(rec.peerKey, rec.fileId, true);
      return true;
    }
    if (rec.status !== 'downloading') return false;
    rec.cancelled = true;
    try {
      if (rec.socket) rec.socket.destroy();
    } catch (e) {
      // 连接可能已经结束
    }
    if (notify) this._notifyRelease(rec.peerKey, rec.fileId, true);
    return true;
  }

  // 发送方停止：中断正在发送的文件，并通知接收方
  cancelSend(peerKey, packetNo, fileId) {
    const shared = this.sharedFiles.get(fileId);
    if (shared && peerKey && shared.peerKey !== peerKey) return false;
    if (shared && packetNo && shared.packetNo !== packetNo) return false;
    // 共享记录 10 分钟无请求会被释放，但“停止发送”必须仍然可用：
    // 用调用方传入的包号/文件号通知对方，并同步本地状态。
    const key = (shared && shared.peerKey) || peerKey;
    const pktNo = (shared && shared.packetNo) || packetNo;
    if (!key || pktNo == null) return false;
    if (shared) {
      this.sharedFiles.delete(fileId);
      this._abortServe(key, fileId);
    }
    this.emit('file-send-cancelled', {
      peerKey: key,
      packetNo: pktNo,
      fileId,
      name: shared ? shared.name : '',
    });
    this._notifyRelease(key, fileId, true);
    return true;
  }

  _abortServe(peerKey, fileId) {
    const key = `${peerKey}#${fileId}`;
    const serves = this.activeServes.get(key);
    if (!serves) return;
    this.activeServes.delete(key);
    for (const active of serves) {
      try {
        active.stream.destroy();
      } catch (e) {
        // 已结束
      }
      try {
        active.socket.destroy();
      } catch (e) {
        // 已结束
      }
    }
  }

  // 通知对方释放该文件：cancel=true 表示“我这边停止了”，否则是拒收
  _notifyRelease(peerKey, fileId, cancel) {
    const peer = this.peers.get(peerKey);
    if (!peer || !peer.ip) return;
    const extra = `${(fileId >>> 0).toString(16)}${cancel ? ':!' : ''}`;
    // UDP 不可靠，通知连发几次，避免对方一直停在等待状态
    const send = () => {
      try {
        this._sendToPeer(peer, CMD.RELEASEFILES | OPT.UTF8, { extra, utf8: true });
      } catch (e) {
        // 通知失败不影响本地状态
      }
    };
    send();
    for (const wait of [400, 1200]) {
      const timer = setTimeout(send, wait);
      if (timer.unref) timer.unref();
    }
  }

  // 收到 RELEASEFILES：发送方侧是“拒收/停止”，接收方侧是“对方停止发送”
  _handleReleaseFiles(pkt, key, address) {
    const raw = String(pkt.text || '').trim();
    const stopped = raw.includes('!');
    const tokens = raw.split(/[^0-9a-fA-F]+/).filter(Boolean).reverse();
    // 没有文件号的旧客户端：同一通知会重发 3 次，短时间内只处理第一次，
    // 否则第一次删除文件后，后续通知可能按“唯一待取文件”误配到同联系人的另一个文件。
    if (!tokens.length) {
      const guardKey = `${key}|${address}`;
      const last = this.tokenlessReleaseAt.get(guardKey) || 0;
      if (now() - last < 1500) return;
      this.tokenlessReleaseAt.set(guardKey, now());
      if (this.tokenlessReleaseAt.size > 200) {
        const first = this.tokenlessReleaseAt.keys().next();
        if (!first.done) this.tokenlessReleaseAt.delete(first.value);
      }
    }
    let shared = null;
    // 秋鸿之间文件号一定是十六进制；只有第三方旧客户端才允许再按十进制解释，
    // 否则 "10"（十六进制 16）在找不到 16 时会误配到文件号 10。
    const peer = this.peers.get(key);
    const bases = peer && peer.app === APP_TAG ? [16] : [16, 10];
    // 先按联系人精确匹配；对端端口变化（重启、切换网卡）时退回同一内网 IP 匹配
    for (const exact of [true, false]) {
      for (const token of tokens) {
        for (const base of bases) {
          const fileId = parseInt(token, base);
          if (!Number.isInteger(fileId)) continue;
          const item = this.sharedFiles.get(fileId);
          if (!item || item.ip !== address) continue;
          if (exact && item.peerKey !== key) continue;
          shared = item;
          break;
        }
        if (shared) break;
      }
      if (shared) break;
    }
    if (!shared && !tokens.length) {
      // 只有旧客户端不带文件号时才允许“唯一待取文件”兜底；
      // 带号但没匹配上说明该文件已经处理过，绝不能顺手把同联系人另一个文件标成拒收。
      const pending = Array.from(this.sharedFiles.values()).filter(
        (item) => item.ip === address
      );
      const exact = pending.filter((item) => item.peerKey === key);
      const pool = exact.length ? exact : pending;
      if (pool.length === 1) shared = pool[0];
    }
    if (shared) {
      this.sharedFiles.delete(shared.id);
      this._abortServe(shared.peerKey, shared.id);
      this.emit('file-rejected', {
        peerKey: shared.peerKey,
        packetNo: shared.packetNo,
        fileId: shared.id,
        name: shared.name,
        cancelled: stopped,
      });
      return;
    }
    // 接收方：发送方主动停止，取消对应传输。
    // failed 也要纳入：传输中被打断时，socket 可能先一步把状态置为 failed，随后才收到停止通知。
    const candidates = Array.from(this.transfers.values()).filter(
      (item) =>
        (item.status === 'waiting' || item.status === 'downloading' || item.status === 'failed') &&
        (item.peerKey === key || (item.peer && item.peer.ip === address))
    );
    let pool;
    if (tokens.length) {
      pool = candidates.filter((item) =>
        tokens.some((token) => parseInt(token, 16) === item.fileId)
      );
    } else {
      // 无文件号时只处理仍在等待/接收中的传输，绝不猜测已经失败的传输
      const active = candidates.filter(
        (item) => item.status === 'waiting' || item.status === 'downloading'
      );
      pool = active.length === 1 ? active : [];
    }
    for (const rec of pool) {
      rec.cancelledByPeer = true;
      if (rec.status === 'failed') {
        this._discardDownloadArtifacts(rec, true);
        rec.cancelled = true;
        rec.status = 'cancelled';
        rec.error = '对方已停止发送';
        this._emitTransfer(rec);
      } else {
        this.cancelTransfer(rec.id, { notify: false });
      }
    }
  }

  _emitTransfer(rec, extra = {}) {
    this.emit('transfer', {
      id: rec.id,
      peerKey: rec.peerKey,
      packetNo: rec.packetNo,
      fileId: rec.fileId,
      name: rec.name,
      size: rec.size,
      received: rec.received,
      status: rec.status,
      path: rec.path || '',
      resumeOffset: Math.max(0, Number(rec.resumeOffset) || 0),
      error: rec.error || '',
      cancelledByPeer: !!rec.cancelledByPeer,
      started: !!rec.started,
      stalled: !!rec.stalled,
      revived: !!rec.revived,
      ...extra,
    });
  }

  _download(rec) {
    const dir = this.downloadDir;
    const secure = !!rec.secure;
    if (
      secure &&
      (!rec.security ||
        !rec.peer.security ||
        !rec.peer.security.enabled ||
        rec.peer.security.deviceId !== rec.security.deviceId ||
        rec.peer.security.fingerprint !== rec.security.fingerprint)
    ) {
      rec.status = 'failed';
      rec.error = '对端密钥或安全状态已变化，已阻止下载';
      this._emitTransfer(rec);
      return;
    }
    try {
      fs.mkdirSync(dir, { recursive: true });
    } catch (e) {
      rec.status = 'failed';
      rec.error = '无法创建下载目录';
      this._emitTransfer(rec);
      return;
    }

    // 秋鸿之间发送文件夹时，rec.relative 形如“文件夹/子目录/文件”，按层级建目录保留结构。
    // 首次接收使用 O_EXCL 占位目标名；续传时复用同一个占位，避免重试时改到“文件 (1)”。
    const relParts = String(rec.relative || '').split('/').filter(Boolean);
    let dest = '';
    let destDir = dir;
    try {
      if (rec.reservedPath && fs.existsSync(rec.reservedPath)) {
        dest = rec.reservedPath;
        destDir = path.dirname(dest);
      } else if (relParts.length > 1) {
        destDir = path.join(dir, ...relParts.slice(0, -1));
        fs.mkdirSync(destDir, { recursive: true });
        dest = reserveUniquePath(destDir, safeFileName(relParts[relParts.length - 1]));
      } else {
        dest = reserveUniquePath(dir, safeFileName(rec.name));
        destDir = path.dirname(dest);
      }
    } catch (e) {
      rec.status = 'failed';
      rec.error = `无法创建目标文件夹：${String(e.message || e)}`;
      this._emitTransfer(rec);
      return;
    }
    rec.reservedPath = dest;
    rec.path = dest;

    // 以磁盘上的 .part 实际长度为唯一续传偏移；仅依赖内存计数会在写流缓冲区
    // 尚未刷盘时向发送方多请求数据，造成断点后文件内容错位。
    let partial = rec.partialPath || '';
    let resumeOffset = 0;
    if (partial) {
      try {
        const stat = fs.statSync(partial);
        if (!stat.isFile() || stat.size > rec.size) throw new Error('续传临时文件无效');
        resumeOffset = stat.size;
      } catch (e) {
        // 不存在则从头开始；长度异常时删除损坏的半成品，不能在后半段混入旧数据。
        if (!e || e.code !== 'ENOENT') {
          try {
            fs.unlinkSync(partial);
          } catch (unlinkError) {
            // 文件可能已被清理
          }
        }
        resumeOffset = 0;
      }
    }
    // 旧版秋鸿虽有加密能力，但不支持带偏移的 secretstream。对它重试时必须从 0
    // 重新传输，不能把新密钥流追加到旧 .part 后面。
    const supportsResume = !secure || String(rec.security.capabilities || '').includes('r');
    if (secure && resumeOffset > 0 && !supportsResume) {
      if (partial) {
        try {
          fs.unlinkSync(partial);
        } catch (e) {
          // 忽略已删除
        }
      }
      partial = '';
      resumeOffset = 0;
    }
    if (!partial) {
      partial = path.join(
        destDir,
        `.${path.basename(dest)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.part`
      );
    }
    rec.partialPath = partial;
    rec.resumeOffset = resumeOffset;
    rec.received = resumeOffset;

    // 在建立 TCP 连接和写入任何数据前先预检磁盘：不足时保留半成品并回到等待，
    // 用户清理空间后可再次点击接收，不需要让发送方重发整条文件消息。
    const space = ensureDiskSpace(destDir, Math.max(0, rec.size - resumeOffset), {
      availableBytes: this.availableBytes || undefined,
    });
    if (!space.ok) {
      rec.status = 'waiting';
      rec.error = space.error;
      rec.started = false;
      rec.stalled = true;
      rec.socket = null;
      this._emitTransfer(rec);
      return;
    }

    rec.started = true;
    rec.stalled = false;
    rec.status = 'downloading';
    rec.error = '';
    this._emitTransfer(rec);

    let out = null;
    let socket = null;
    let finished = false;
    let connected = false;
    let lastEmit = 0;
    let input = Buffer.alloc(0);
    let decryptor = null;
    let sawFinal = false;
    const cleanupArtifacts = () => this._discardDownloadArtifacts(rec, true);

    const finish = () => {
      if (finished) return;
      if (secure && (!sawFinal || rec.received !== rec.size)) {
        fail(new Error('文件最终认证或长度校验失败'));
        return;
      }
      if (!secure && rec.received !== rec.size) {
        fail(new Error('文件长度校验失败'));
        return;
      }
      finished = true;
      try {
        if (socket) socket.end();
      } catch (e) {
        // 连接可能已关闭
      }
      out.end(() => {
        try {
          fs.renameSync(partial, dest);
          releaseUniquePath(dest, false);
        } catch (err) {
          cleanupArtifacts();
          rec.status = 'failed';
          rec.error = `保存文件失败：${String(err.message || err)}`;
          this._emitTransfer(rec);
          this._sendFileAck(rec, false, rec.error);
          return;
        }
        rec.status = 'done';
        rec.received = rec.size;
        rec.resumeOffset = rec.size;
        rec.partialPath = '';
        rec.reservedPath = '';
        rec.socket = null;
        this._emitTransfer(rec);
        // 文件名落定后才通知发送方“对方已接收”；旧版客户端不发也不影响。
        this._sendFileAck(rec, true);
      });
    };

    const fail = (err) => {
      if (finished) return;
      finished = true;
      try {
        if (socket) socket.destroy();
      } catch (e) {
        // 忽略
      }
      try {
        if (out) out.destroy();
      } catch (e) {
        // 忽略
      }
      cleanupArtifacts();
      rec.socket = null;
      rec.status = rec.cancelled ? 'cancelled' : 'failed';
      rec.error = rec.cancelled
        ? rec.cancelledByPeer
          ? '对方已停止发送'
          : '已停止接收'
        : err
          ? describeTransferError(err, true)
          : '传输失败，可重试';
      this._emitTransfer(rec);
      // 主动取消不回报失败；真实落盘失败要让发送方知道，而不是继续显示“已送达”。
      if (!rec.cancelled) this._sendFileAck(rec, false, rec.error);
    };

    const emitProgress = () => {
      const t = now();
      if (t - lastEmit > 150) {
        lastEmit = t;
        this._emitTransfer(rec);
      }
    };

    // 有字节进展的中断保留 .part 和占位，回到“等待接收”；下一次接收从文件实际长度继续。
    // 零字节中断则清理占位，不留下看似可续传但实际没有数据的临时文件。
    const stall = () => {
      if (finished) return;
      if (rec.status === 'failed') {
        finished = true;
        try {
          if (socket) socket.destroy();
        } catch (e) {
          // 忽略
        }
        return;
      }
      if (rec.cancelled) {
        fail();
        return;
      }
      finished = true;
      try {
        if (socket) socket.destroy();
      } catch (e) {
        // 忽略
      }
      let settled = false;
      const settle = () => {
        if (settled) return;
        settled = true;
        let bytes = 0;
        try {
          bytes = fs.statSync(partial).size;
        } catch (e) {
          bytes = 0;
        }
        if (bytes > rec.size) {
          cleanupArtifacts();
          rec.status = 'failed';
          rec.error = '续传临时文件超过文件声明大小';
          rec.socket = null;
          this._emitTransfer(rec);
          this._sendFileAck(rec, false, rec.error);
          return;
        }
        if (bytes > 0) {
          rec.partialPath = partial;
          rec.reservedPath = dest;
          rec.resumeOffset = bytes;
          rec.received = bytes;
          rec.error = '';
        } else {
          cleanupArtifacts();
        }
        rec.status = 'waiting';
        rec.progress = 0;
        rec.started = false;
        rec.stalled = true;
        rec.socket = null;
        this._emitTransfer(rec);
      };
      try {
        if (out && !out.destroyed) {
          out.once('close', settle);
          out.end(settle);
        } else {
          settle();
        }
      } catch (e) {
        settle();
      }
      const fallback = setTimeout(settle, 2000);
      if (fallback.unref) fallback.unref();
    };

    try {
      // append 模式让续传数据严格接在实际落盘长度之后；首次创建也使用同一个分支。
      out = fs.createWriteStream(partial, { flags: 'a' });
    } catch (e) {
      cleanupArtifacts();
      rec.status = 'failed';
      rec.error = e.message;
      this._emitTransfer(rec);
      return;
    }
    out.on('error', (err) => fail(err));

    socket = net.connect(rec.peer.port, rec.peer.ip);
    rec.socket = socket;
    socket.setNoDelay(true);
    socket.on('connect', () => {
      if (finished) return;
      connected = true;
      // 握手成功后改用 10 分钟空闲超时：大文件在慢速内网下不能被 30 秒误杀。
      socket.setTimeout(RECV_IDLE_TIMEOUT_MS);
      const cmd = CMD.GETFILEDATA | OPT.UTF8;
      const packetNo = this.nextPacketNo();
      let ext = '';
      if (secure) {
        try {
          const auth = this.security.sealFileRequest(rec.security, packetNo, cmd, {
            packetNo: rec.packetNo,
            fileId: rec.fileId,
            sessionId: rec.sessionId,
            offset: resumeOffset,
          });
          ext = `${P.buildSecurityExt(this._advertisement())}${P.buildEncryptedExt('QF1', auth)}`;
        } catch (err) {
          fail(new Error(`文件请求认证失败：${String(err.message || err)}`));
          return;
        }
      }
      const buf = P.buildPacket({
        packetNo,
        userName: this.accountName,
        hostName: this.userName,
        command: cmd,
        extra: P.makeGetFileDataExtra(rec.packetNo, rec.fileId, resumeOffset),
        ext,
        app: secure ? APP_TAG : '',
        encodingUtf8: true,
      });
      if (buf.length > 4096) {
        fail(new Error('文件认证请求过长'));
        return;
      }
      socket.write(buf);
    });

    socket.on('data', (chunk) => {
      if (finished) return;
      if (secure && sawFinal) {
        fail(new Error('FINAL 之后存在额外数据'));
        return;
      }
      let writeOk = true;
      if (!secure) {
        writeOk = out.write(chunk);
        rec.received += chunk.length;
        if (rec.received > rec.size) {
          fail(new Error('接收数据超过文件声明大小'));
          return;
        }
        emitProgress();
        if (rec.received === rec.size) {
          finish();
          return;
        }
      } else {
        input = Buffer.concat([input, chunk]);
        try {
          while (!finished) {
            if (!decryptor) {
              if (input.length < 24) break;
              const header = input.slice(0, 24);
              input = input.slice(24);
              decryptor = this.security.createFileDecryptor(
                rec.security,
                rec.sessionId,
                rec.fileId,
                header,
                resumeOffset
              );
            }
            if (input.length < 4) break;
            const frameLength = input.readUInt32BE(0);
            if (frameLength < 17 || frameLength > FILE_CHUNK_SIZE + 17) {
              throw new Error('加密文件帧长度无效');
            }
            if (input.length < frameLength + 4) break;
            const frame = input.slice(4, frameLength + 4);
            input = input.slice(frameLength + 4);
            const opened = decryptor.pull(frame);
            if (opened.tag !== decryptor.messageTag && opened.tag !== decryptor.finalTag) {
              throw new Error('加密文件帧标签无效');
            }
            if (sawFinal) throw new Error('FINAL 之后出现额外文件帧');
            if (rec.received + opened.message.length > rec.size) {
              throw new Error('解密数据超过文件声明大小');
            }
            if (opened.message.length) writeOk = out.write(opened.message) && writeOk;
            rec.received += opened.message.length;
            if (opened.tag === decryptor.finalTag) {
              if (rec.received !== rec.size) throw new Error('加密文件明文长度不符');
              if (input.length) throw new Error('FINAL 之后存在额外数据');
              sawFinal = true;
              break;
            }
          }
          emitProgress();
        } catch (err) {
          fail(err);
          return;
        }
      }
      if (!writeOk) {
        socket.pause();
        out.once('drain', () => {
          if (!finished) socket.resume();
        });
      }
    });

    socket.on('error', (err) => fail(err));
    socket.on('timeout', () => {
      // 连接阶段超时说明网络不通/对方离线，需要明确提示；已连上后的空闲超时
      // 属于传输中断，保留已接收数据并回到等待。
      if (connected) stall();
      else fail(new Error('网络不通或对方离线，请连通后再操作'));
    });
    socket.setTimeout(30000);
    socket.on('end', () => {
      if (!finished && rec.received === rec.size) finish();
    });
    socket.on('close', () => {
      if (!finished) {
        if (rec.received === rec.size) finish();
        else stall();
      }
    });
  }

  markRead(peerKey, packetNo) {
    const peer = this.peers.get(peerKey);
    const targets = [];
    for (const [key, item] of this.inbox.entries()) {
      if (item.peerKey !== peerKey) continue;
      if (packetNo != null && item.packetNo !== packetNo) continue;
      targets.push(item);
      this.inbox.delete(key);
    }
    for (const item of targets) {
      this._sendToPeer(item.peer || peer, CMD.READMSG | OPT.UTF8, {
        extra: String(item.packetNo),
        utf8: true,
      });
    }
    return targets.length;
  }

  getSecurityInfo(peerKey) {
    const peer = this.peers.get(peerKey);
    return {
      local: this.security.localInfo(),
      peer: peer
        ? {
            key: peer.key,
            name: peer.name,
            app: peer.app || '',
            security: peer.security || { enabled: false, state: 'plain' },
          }
        : null,
    };
  }

  beginPairing(peerKey) {
    const peer = this.peers.get(peerKey);
    if (!peer) return { ok: false, error: '联系人不在线' };
    const sec = peer.security || {};
    if (!sec.deviceId || !sec.publicKey) return { ok: false, error: '尚未获取对方设备指纹' };
    const payload = this.security.beginPairing(peerKey, sec);
    if (!payload) return { ok: false, error: '本机安全模块未就绪' };
    this._sendPairing(peer, payload);
    peer.security = { ...sec, pairing: this.security.pairingInfo(peerKey) };
    return { ok: true, security: this.getSecurityInfo(peerKey) };
  }

  confirmPairing(peerKey) {
    const peer = this.peers.get(peerKey);
    if (!peer) return { ok: false, error: '联系人不在线' };
    const payload = this.security.pairingConfirm(peerKey);
    if (!payload) return { ok: false, error: '没有待确认的配对' };
    this._sendPairing(peer, payload);
    const info = this.security.pairingInfo(peerKey);
    const next = this.security.observe(peerKey, this._peerAdvertisement(peer));
    peer.security = { ...next, pairing: info };
    peer.deviceId = next.deviceId || peer.deviceId || '';
    peer.publicKey = next.publicKey || peer.publicKey || '';
    if (next.state === 'paired') {
      this._pairingEvent(peer, 'done', info);
      this._securityEvent(peer, 'paired', '私密配对已生效');
      this.emit('peer-online', peer);
    } else {
      this._pairingEvent(peer, 'confirmed', info);
    }
    return { ok: true, security: this.getSecurityInfo(peerKey) };
  }

  cancelPairing(peerKey) {
    const peer = this.peers.get(peerKey);
    const payload = this.security.pairingCancel(peerKey);
    if (peer && payload) {
      // UDP 下取消通知可能丢失，短时间重复发送几次；对端按 nonce 去重
      this._sendPairing(peer, payload);
      const retry = (delay) => {
        const timer = setTimeout(() => this._sendPairing(peer, payload), delay);
        if (timer && typeof timer.unref === 'function') timer.unref();
      };
      retry(160);
      retry(420);
    }
    if (peer) {
      if (peer.security) peer.security = { ...peer.security, pairing: null };
      this._pairingEvent(peer, 'cancelled', null);
    }
    return { ok: true };
  }

  ignorePeerChange(peerKey) {
    const peer = this.peers.get(peerKey);
    if (!peer) return { ok: false, error: '联系人不在线' };
    const sec = peer.security || {};
    if (sec.state !== 'key-changed') {
      return {
        ok: false,
        error: sec.state === 'key-changed-blocked'
          ? '已私密配对，不能忽略变更，请重新配对'
          : '当前状态不允许忽略变更',
      };
    }
    const ad = this._peerAdvertisement(peer);
    if (!ad) return { ok: false, error: '尚未获取对方新的设备指纹' };
    const next = this.security.ignoreChange(peerKey, ad);
    if (!next) return { ok: false, error: '无法忽略该变更，请手动配对' };
    peer.security = { ...next, pairing: this.security.pairingInfo(peerKey) };
    peer.deviceId = next.deviceId || peer.deviceId || '';
    peer.publicKey = next.publicKey || peer.publicKey || '';
    peer.fingerprint = next.fingerprint || peer.fingerprint || '';
    const notice = this.security.ignoreNotice(peerKey, ad);
    if (notice) this._sendPairing(peer, notice);
    this._securityEvent(peer, 'default', '已忽略设备指纹变更，恢复加密通信');
    this.emit('peer-online', peer);
    return { ok: true, security: this.getSecurityInfo(peerKey) };
  }

  // 撤销系统密钥库保护（macOS 专用），把私钥改回本地文件
  unprotectIdentity(unprotect) {
    return this.security.unprotectIdentityWith(unprotect);
  }

  protectIdentity(protect) {
    if (!this.security) return { ok: false, error: '加密模块未启用' };
    return this.security.protectIdentityWith(protect);
  }

  getPeers() {
    return Array.from(this.peers.values());
  }
}

module.exports = {
  IpmsgClient,
  blockedSendReason,
  broadcastAddresses,
  parseScanSubnets,
  safeFileName,
  uniquePath,
  MAX_SHARED_FILES,
  reserveUniquePath,
  releaseUniquePath,
  cleanupReservations,
};
