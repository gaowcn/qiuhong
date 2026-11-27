'use strict';

const iconv = require('iconv-lite');
const crypto = require('crypto');

// IP Messenger / 飞鸽 / 飞秋 兼容协议常量
const CMD = {
  NOOP: 0x00000000,
  BR_ENTRY: 0x00000001,
  BR_EXIT: 0x00000002,
  ANS_ENTRY: 0x00000003,
  BR_ABSENCE: 0x00000004,
  SENDMSG: 0x00000020,
  RECVMSG: 0x00000021,
  READMSG: 0x00000030,
  DELMSG: 0x00000031,
  ANSREADMSG: 0x00000032,
  GETINFO: 0x00000040,
  SENDINFO: 0x00000041,
  GETFILEDATA: 0x00000060,
  RELEASEFILES: 0x00000061,
  GETDIRFILES: 0x00000062,
  // 秋鸿私密配对专用命令，其他 IPMsg 客户端会当作未知命令忽略
  PAIR: 0x00000070,
  // 秋鸿文件复活：接收方请求重新登记共享文件，发送方确认后按原包号重新提供下载
  REVIVE_REQ: 0x00000074,
  REVIVE_RES: 0x00000075,
};

const OPT = {
  SEND_CHECK: 0x00000100, // SENDMSG：需要回执
  ABSENCE: 0x00000100, // BR_ENTRY/ANSENTRY：离开状态
  SECRET: 0x00000200,
  BROADCAST: 0x00000400,
  MULTICAST: 0x00000800,
  AUTORET: 0x00002000,
  PASSWORD: 0x00008000,
  READ_CHECK: 0x00100000, // SENDMSG：需要已读回执
  FILE_ATTACH: 0x00200000,
  UTF8: 0x00800000,
  CAP_UTF8: 0x01000000,
};

const FILE_TYPE = {
  REGULAR: 0x01,
  DIR: 0x02,
  RETPARENT: 0x03,
  SYMLINK: 0x04,
  RESFORK: 0x10,
  CLIPBOARD: 0x20,
};

const SEP_FILE = 0x07; // '\a'
// 文件列表格式：fileId(hex):name:size(hex):mtime(hex):attr(hex)，文件名可能含 ::
const FILE_SEG_RE = /^[0-9a-fA-F]+:.+:[0-9a-fA-F]+:[0-9a-fA-F]+:[0-9a-fA-F]+/;
const SEP_NUL = 0x00;

const DEFAULT_PORT = 2425;

function sanitizeField(value) {
  return String(value == null ? '' : value)
    .replace(/[\r\n:]/g, ' ')
    .trim();
}

function decodeText(buf, utf8) {
  if (!buf || buf.length === 0) return '';
  if (utf8) return buf.toString('utf8');
  const asUtf8 = buf.toString('utf8');
  if (!asUtf8.includes('\uFFFD')) return asUtf8;
  try {
    return iconv.decode(buf, 'gbk');
  } catch (e) {
    return asUtf8;
  }
}

function encodeText(text, utf8) {
  if (utf8) return Buffer.from(String(text == null ? '' : text), 'utf8');
  try {
    return iconv.encode(String(text == null ? '' : text), 'gbk');
  } catch (e) {
    return Buffer.from(String(text == null ? '' : text), 'utf8');
  }
}

/**
 * 构造 IPMsg 报文
 * header: 1:packetNo:userName:hostName:command:extra
 * 之后可选 \0 group/fileList，再可选 \0 utf8 扩展信息
 */
function buildPacket({
  packetNo,
  userName,
  hostName,
  command,
  extra,
  group,
  fileList,
  ext,
  app,
  utf8 = true,
  encodingUtf8 = true,
}) {
  const user = sanitizeField(userName);
  const host = sanitizeField(hostName);
  const parts = [];

  parts.push(
    Buffer.concat([
      Buffer.from('1:', 'ascii'),
      Buffer.from(String(packetNo >>> 0), 'ascii'),
      Buffer.from(':', 'ascii'),
      encodeText(user, encodingUtf8),
      Buffer.from(':', 'ascii'),
      encodeText(host, encodingUtf8),
      Buffer.from(`:${String(command >>> 0)}:`, 'ascii'),
    ])
  );
  parts.push(encodeText(extra || '', encodingUtf8));

  if (group != null && group !== '') {
    parts.push(Buffer.from([SEP_NUL]));
    parts.push(encodeText(group, encodingUtf8));
  }

  if (fileList != null && fileList !== '') {
    parts.push(Buffer.from([SEP_NUL]));
    parts.push(encodeText(fileList, encodingUtf8));
  }

  // 扩展段：群信息（GX）与客户端标识（AP），其他 IPMsg 客户端会忽略
  let extStr = ext || '';
  if (app) extStr = `${extStr}\nAP:${app}`;
  if (extStr !== '') {
    parts.push(Buffer.from([SEP_NUL]));
    parts.push(encodeText(extStr, encodingUtf8));
  }

  void utf8;
  return Buffer.concat(parts);
}

// 群成员上限：远端群扩展与本地建群共用同一硬上限，避免被无限注入
const MAX_GROUP_MEMBERS = 256;
const MAX_GROUP_ID_LENGTH = 64;
const GROUP_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

// 群名单版本：成员或设备 id 任一变化都会得到新值，接收方据此判断是否需要同步全量名单
function groupRosterVersion(members, ids) {
  const list = Array.isArray(members) ? members.map(String) : [];
  const idList = Array.isArray(ids) ? ids.map((v) => String(v || '')) : [];
  while (idList.length < list.length) idList.push('');
  return crypto
    .createHash('sha1')
    .update(JSON.stringify([list, idList.slice(0, list.length)]))
    .digest('hex')
    .slice(0, 12);
}

// 群聊扩展：以 UTF-8 扩展段（\0 分隔，\nGX:base64）附带群 id/名称/成员，
// 其他 IPMsg 客户端会忽略未知扩展段，消息本身仍按普通文本/文件投递。
// slim=true 只带群 id/名称/名单版本，用于秋鸿之间的已同步会话，避免每条消息重复数百个成员。
function buildGroupExt(groupInfo) {
  if (!groupInfo || !groupInfo.id) return '';
  const slim = !!groupInfo.slim;
  // members 保持旧的「账号@昵称」以兼容旧客户端；ids 与之逐位对齐，承载稳定设备标识
  const members = Array.isArray(groupInfo.members)
    ? groupInfo.members.slice(0, MAX_GROUP_MEMBERS).map(String)
    : [];
  const ids = Array.isArray(groupInfo.ids)
    ? groupInfo.ids.slice(0, MAX_GROUP_MEMBERS).map((id) => String(id || ''))
    : [];
  while (ids.length < members.length) ids.push('');
  const payload = {
    id: String(groupInfo.id).slice(0, MAX_GROUP_ID_LENGTH),
    name: String(groupInfo.name || '群聊').slice(0, 64),
    v: String(groupInfo.version || groupRosterVersion(members, ids)),
  };
  if (!slim) {
    payload.members = members;
    payload.ids = ids.slice(0, members.length);
  }
  return `\nGX:${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64')}`;
}

function parseGroupExt(str) {
  const s = String(str || '');
  const idx = s.indexOf('GX:');
  if (idx === -1) return null;
  const b64 = s.slice(idx + 3).split('\n')[0].trim();
  if (!b64) return null;
  try {
    const info = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
    if (!info || !info.id) return null;
    const rawId = String(info.id);
    if (rawId.length > MAX_GROUP_ID_LENGTH) return null;
    const id = rawId;
    if (!GROUP_ID_RE.test(id)) return null;
    const members = Array.isArray(info.members)
      ? info.members.slice(0, MAX_GROUP_MEMBERS).map((m) => String(m).slice(0, 128))
      : [];
    // ids 与 members 逐位对齐；格式不合法的一律置空，避免伪造标识被写入本地群
    const rawIds = Array.isArray(info.ids) ? info.ids.slice(0, MAX_GROUP_MEMBERS) : [];
    const ids = members.map((_, i) => {
      const id = String(rawIds[i] || '');
      return /^[A-Za-z0-9_-]{16,64}$/.test(id) ? id : '';
    });
    return {
      id,
      name: String(info.name || '群聊').slice(0, 64),
      members,
      ids,
      version: String(info.v || '').slice(0, 64),
    };
  } catch (e) {
    return null;
  }
}

function buildSecurityExt(advertisement) {
  if (!advertisement) return '';
  return `\nQH1:${Buffer.from(JSON.stringify(advertisement), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

function buildPairingExt(payload) {
  if (!payload) return '';
  return `\nQP1:${Buffer.from(JSON.stringify(payload), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

function buildEncryptedExt(kind, encrypted) {
  if (!encrypted || !encrypted.n || !encrypted.c) return '';
  return `\n${kind}:${encrypted.n}:${encrypted.c}`;
}

// 文件落盘确认：接收方 rename 成功后回一条 QA1，旧客户端忽略未知扩展，不受影响
function buildFileAckExt(ack) {
  if (!ack || !Number.isInteger(ack.f) || !Number.isInteger(ack.p)) return '';
  return `\nQA1:${Buffer.from(JSON.stringify(ack), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

// 文件复活请求/确认：只在秋鸿之间使用，旧客户端会忽略未知扩展与命令
function buildReviveRequestExt(payload) {
  if (!payload || !Number.isInteger(payload.p) || !Number.isInteger(payload.f)) return '';
  return `\nQR1:${Buffer.from(JSON.stringify(payload), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

function buildReviveResponseExt(payload) {
  if (!payload || !Number.isInteger(payload.p) || !Number.isInteger(payload.f)) return '';
  return `\nQR2:${Buffer.from(JSON.stringify(payload), 'utf8')
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

function splitBuffer(buf) {
  const out = [];
  let start = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0) {
      out.push(buf.slice(start, i));
      start = i + 1;
    }
  }
  out.push(buf.slice(start));
  return out;
}

function parseUintField(buf) {
  const text = buf.toString('ascii');
  if (!/^[0-9]+$/.test(text)) return null;
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return null;
  return value;
}

function parseHeader(buf) {
  const first = buf.toString('latin1');
  const fields = [];
  let idx = 0;
  for (let i = 0; i < 5; i++) {
    const p = first.indexOf(':', idx);
    if (p === -1) return null;
    fields.push(buf.slice(idx, p));
    idx = p + 1;
  }
  // extra 为剩余全部内容
  fields.push(buf.slice(idx));

  // 数字字段必须是完整 uint32；Number('')=0、Number('x')=NaN 会让畸形报文进入
  // 消息/回执状态机，因此这里在解析入口统一拒绝。
  const version = parseUintField(fields[0]);
  const packetNo = parseUintField(fields[1]);
  const command = parseUintField(fields[4]);
  if (version == null || packetNo == null || command == null) return null;

  return {
    version,
    packetNo,
    userNameBuf: fields[2],
    hostNameBuf: fields[3],
    command,
    extraBuf: fields[5],
  };
}

// 内网通 / 飞秋部分版本把换行转义成字面量 \n / \r\n 发送，收到后还原成真实换行
function normalizeNewlines(text) {
  let s = String(text || '');
  if (!s) return s;
  if (s.indexOf('\\') !== -1) {
    // 含 Windows 盘符路径或双反斜杠（代码、日志、命令行）时不还原，
    // 避免把 C:\new、D:\data 这类内容劈成两行
    const looksLikeCode = /[A-Za-z]:\\/.test(s) || /\\\\/.test(s);
    if (!looksLikeCode) {
      s = s.replace(/\\r\\n|\\n|\\r/g, '\n');
    }
  }
  if (s.indexOf('\r') !== -1) {
    s = s.replace(/\r\n?/g, '\n');
  }
  if (s.indexOf('\n') === -1 && /<br\s*\/?>/i.test(s)) {
    s = s.replace(/<br\s*\/?>/gi, '\n');
  }
  return s;
}

function parseEncryptedValue(value) {
  const parts = String(value || '').split(':');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  if (parts[0].length > 32 || parts[1].length > 68 * 1024) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(parts[0]) || !/^[A-Za-z0-9_-]+$/.test(parts[1])) return null;
  return { n: parts[0], c: parts[1] };
}

function applyExtension(base, str) {
  const text = String(str || '');
  if (text.length > 64 * 1024) {
    base.securityError = true;
    return;
  }
  const lines = text.split('\n').slice(0, 32);
  for (const line of lines) {
    if (line.startsWith('UN:')) base.userName = line.slice(3).trim();
    else if (line.startsWith('HN:')) base.hostName = line.slice(3).trim();
    else if (line.startsWith('NN:')) base.nick = line.slice(3).trim();
    else if (line.startsWith('GN:')) base.group = line.slice(3).trim();
    else if (line.startsWith('ST:')) base.status = line.slice(3).trim();
    else if (line.startsWith('AP:')) base.app = line.slice(3).trim();
    else if (line.startsWith('GX:')) {
      const gi = parseGroupExt(line);
      if (gi) base.groupInfo = gi;
    } else if (line.startsWith('QH1:')) {
      if (line.length > 2048) {
        base.securityError = true;
        continue;
      }
      try {
        const raw = line.slice(4).replace(/-/g, '+').replace(/_/g, '/');
        const value = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
        if (value && typeof value === 'object') base.security = value;
        else base.securityError = true;
      } catch (e) {
        base.securityError = true;
      }
    } else if (line.startsWith('QP1:')) {
      if (line.length > 2048) {
        base.securityError = true;
        continue;
      }
      try {
        const raw = line.slice(4).replace(/-/g, '+').replace(/_/g, '/');
        const value = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
        if (value && typeof value === 'object') base.pairing = value;
        else base.securityError = true;
      } catch (e) {
        base.securityError = true;
      }
    } else if (line.startsWith('QE1:')) {
      const value = parseEncryptedValue(line.slice(4));
      if (value) base.encrypted = value;
      else base.securityError = true;
    } else if (line.startsWith('QF1:')) {
      const value = parseEncryptedValue(line.slice(4));
      if (value) base.fileAuth = value;
      else base.securityError = true;
    } else if (line.startsWith('QX1:')) {
      // 发送方明确声明本次传输不加密（用户在选择框里手动选择）
      if (line.slice(4).trim() === '1') base.plaintextOnce = true;
      else base.securityError = true;
    } else if (line.startsWith('QA1:')) {
      // 文件落盘确认：解析失败只忽略该确认，不影响消息本身
      if (line.length > 1024) continue;
      try {
        const raw = line.slice(4).replace(/-/g, '+').replace(/_/g, '/');
        const value = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
        if (value && Number.isInteger(value.f) && Number.isInteger(value.p)) {
          base.fileAck = {
            f: value.f >>> 0,
            p: value.p >>> 0,
            s: typeof value.s === 'string' ? value.s.slice(0, 32) : '',
            ok: !!value.ok,
            r: typeof value.r === 'string' ? value.r.slice(0, 120) : '',
          };
        }
      } catch (e) {
        // 畸形确认直接忽略
      }
    } else if (line.startsWith('QR1:')) {
      if (line.length > 2048) continue;
      try {
        const raw = line.slice(4).replace(/-/g, '+').replace(/_/g, '/');
        const value = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
        if (value && Number.isInteger(value.p) && Number.isInteger(value.f)) {
          base.reviveRequest = {
            p: value.p >>> 0,
            f: value.f >>> 0,
            d: typeof value.d === 'string' ? value.d.slice(0, 64) : '',
            s: Number.isFinite(value.s) ? Math.max(0, Math.trunc(value.s)) : -1,
            n: typeof value.n === 'string' ? value.n.slice(0, 255) : '',
          };
        }
      } catch (e) {
        // 畸形复活请求直接忽略
      }
    } else if (line.startsWith('QR2:')) {
      if (line.length > 2048) continue;
      try {
        const raw = line.slice(4).replace(/-/g, '+').replace(/_/g, '/');
        const value = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
        if (value && Number.isInteger(value.p) && Number.isInteger(value.f)) {
          base.reviveResponse = {
            p: value.p >>> 0,
            f: value.f >>> 0,
            ok: !!value.ok,
            r: typeof value.r === 'string' ? value.r.slice(0, 120) : '',
            n: typeof value.n === 'string' ? value.n.slice(0, 255) : '',
            s: Number.isFinite(value.s) ? Math.max(0, Math.trunc(value.s)) : -1,
          };
        }
      } catch (e) {
        // 畸形复活确认直接忽略
      }
    }
  }
}

/**
 * 解析一条 IPMsg 报文
 */
function parsePacket(buf) {
  if (!buf || !buf.length) return null;
  const segments = splitBuffer(buf);
  const head = parseHeader(segments[0]);
  if (!head) return null;

  const utf8 = !!(head.command & OPT.UTF8);
  const userName = decodeText(head.userNameBuf, utf8).trim();
  const hostName = decodeText(head.hostNameBuf, utf8).trim();
  if (!userName) return null;

  const mode = head.command & 0x000000ff;
  const opt = head.command & 0xffffff00;
  const base = {
    version: head.version,
    packetNo: head.packetNo,
    command: head.command,
    mode,
    options: opt,
    userName,
    hostName,
    utf8,
    text: '',
    group: '',
    files: [],
    nick: '',
    status: '',
    groupInfo: null,
    app: '',
    security: null,
    encrypted: null,
    fileAuth: null,
    fileAck: null,
    reviveRequest: null,
    reviveResponse: null,
    // 发送方显式选择「本次文件传输不加密」，仅在带此标记时允许明文到达
    plaintextOnce: false,
    pairing: null,
    securityError: false,
  };

  if (mode === CMD.BR_ENTRY || mode === CMD.ANS_ENTRY || mode === CMD.BR_ABSENCE) {
    const extraStr = decodeText(head.extraBuf, utf8).trim();
    for (let i = 1; i < segments.length; i++) {
      const seg = segments[i];
      if (!seg || !seg.length) continue;
      const extText = decodeText(seg, true);
      if (extText.startsWith('\n')) {
        applyExtension(base, extText);
        continue;
      }
      const value = decodeText(seg, utf8).trim();
      if (!base.group && value && !/^[A-Z]{2}:/.test(value)) base.group = value;
    }
    // ENTRY 的 extra 是昵称，后续独立分段是分组；UTF-8 扩展中的 NN/GN 优先。
    // 旧版秋鸿曾把分组直接放进 extra，仅对带 AP:qiuhong 的旧格式保留兼容。
    if (extraStr && !/^[A-Z]{2}:/.test(extraStr)) {
      const repeatedAccount = extraStr === base.userName && extraStr !== base.hostName;
      const legacyQhGroup =
        !base.group &&
        base.app === 'qiuhong' &&
        extraStr !== base.hostName &&
        !repeatedAccount;
      if (legacyQhGroup) base.group = extraStr;
      else if (!base.nick && !repeatedAccount) base.nick = extraStr;
    }
    return base;
  }

  if (mode === CMD.PAIR) {
    for (let i = 1; i < segments.length; i++) {
      const seg = segments[i];
      if (!seg || !seg.length) continue;
      const extText = decodeText(seg, true);
      if (extText.startsWith('\n')) applyExtension(base, extText);
    }
    return base;
  }

  if (mode === CMD.SENDMSG) {
    base.text = normalizeNewlines(decodeText(head.extraBuf, utf8));
    let fileSeg = null;
    for (let i = 1; i < segments.length; i++) {
      const seg = segments[i];
      if (!seg || !seg.length) continue;
      const str = decodeText(seg, utf8);
      if (str.startsWith('\n')) {
        applyExtension(base, str);
        continue;
      }
      if (seg.includes(SEP_FILE) || FILE_SEG_RE.test(str)) {
        fileSeg = seg;
      } else if (!fileSeg && head.command & OPT.FILE_ATTACH) {
        fileSeg = seg;
      }
    }
    if (fileSeg) base.files = parseFileList(decodeText(fileSeg, utf8));
    // 加密消息不得在头部或附件段重复出现敏感明文。
    if (base.encrypted) {
      base.text = '';
      base.files = [];
      base.groupInfo = null;
    }
    return base;
  }

  base.text = decodeText(head.extraBuf, utf8).trim();
  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i];
    if (!seg || !seg.length) continue;
    const str = decodeText(seg, true);
    if (str.startsWith('\n')) applyExtension(base, str);
  }
  return base;
}

/**
 * fileList: fileId(hex):name:size(hex):mtime(hex):attr(hex) 以 \a 分隔
 */
function parseFileList(str) {
  const files = [];
  if (!str) return files;
  for (const item of str.split('\x07')) {
    if (!item.trim()) continue;
    const m = /^([0-9a-fA-F]+):(.*):([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9a-fA-F]+)(?::.*)?$/.exec(
      item
    );
    if (!m) continue;
    const id = parseInt(m[1], 16);
    // 文件号必须是 uint32：超出范围的畸形条目直接丢弃，避免负数/溢出号在本地互相覆盖
    if (!Number.isInteger(id) || id < 0 || id > 0xffffffff) continue;
    const attr = parseInt(m[5], 16);
    files.push({
      id: id >>> 0,
      name: m[2].replace(/::/g, ':'),
      size: parseInt(m[3], 16) || 0,
      mtime: parseInt(m[4], 16) || 0,
      attr,
      type: attr & 0xff,
    });
  }
  return files;
}

// 文件列表格式：fileId(hex):name:size(hex):mtime(hex):attr(hex)
// 秋鸿之间用 :: 转义文件名里的冒号，可原样还原；旧客户端不支持转义，仍然替换成 _
function buildFileList(files, options = {}) {
  const colonEscape = !!options.colonEscape;
  return files
    .map((f) => {
      const id = (f.id >>> 0).toString(16);
      const name = colonEscape
        ? String(f.name).replace(/[\r\n\x07]/g, '_').replace(/:/g, '::')
        : String(f.name).replace(/[\r\n:\x07]/g, '_');
      // 不能用 >>> 0：会把超过 4GB 的文件大小截断（10GB 可能变成 2.75GB）
      const size = Math.max(0, Math.trunc(Number(f.size) || 0)).toString(16);
      const mtime = Math.floor((f.mtime || Date.now() / 1000)) >>> 0;
      const attr = (f.attr || FILE_TYPE.REGULAR) >>> 0;
      return `${id}:${name}:${size}:${mtime.toString(16)}:${attr.toString(16)}`;
    })
    .join('\x07');
}

function makeGetFileDataExtra(originalPacketNo, fileId, offset) {
  // 源实现: "%x:%x:" + "0:"（原包号、文件 ID、偏移均为十六进制）
  const start = Math.max(0, Math.trunc(Number(offset) || 0));
  return `${(originalPacketNo >>> 0).toString(16)}:${(fileId >>> 0).toString(
    16
  )}:${start.toString(16)}:`;
}

function parseGetFileDataExtra(extra) {
  const parts = String(extra || '').split(':');
  if (parts.length < 3) return null;
  return {
    packetNo: parseInt(parts[0], 16),
    fileId: parseInt(parts[1], 16),
    offset: parseInt(parts[2] || '0', 16) || 0,
  };
}

function isSameUtf8Capable(options) {
  return !!(options & OPT.CAP_UTF8) || !!(options & OPT.UTF8);
}

module.exports = {
  CMD,
  OPT,
  FILE_TYPE,
  DEFAULT_PORT,
  MAX_GROUP_MEMBERS,
  buildPacket,
  parsePacket,
  parseFileList,
  buildFileList,
  makeGetFileDataExtra,
  parseGetFileDataExtra,
  buildGroupExt,
  parseGroupExt,
  groupRosterVersion,
  buildSecurityExt,
  buildPairingExt,
  buildEncryptedExt,
  buildFileAckExt,
  buildReviveRequestExt,
  buildReviveResponseExt,
  sanitizeField,
  isSameUtf8Capable,
  decodeText,
  encodeText,
};
