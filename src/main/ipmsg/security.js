'use strict';

const fs = require('fs');
const path = require('path');
const sodium = require('libsodium-wrappers-sumo');
const { atomicJsonSync: atomicJson } = require('./atomic');

const SECURITY_VERSION = 1;
const FILE_CHUNK_SIZE = 64 * 1024;
const MAX_MESSAGE_BYTES = 48 * 1024;
const MAX_REPLAY_PER_DEVICE = 8192;
// 新客户端在密文上下文中携带时间戳；超过 5 分钟的消息不再接受。
// 重放缓存保留 10 分钟，覆盖允许的时间窗口并抵御短时重放。
const MAX_ENCRYPTED_MESSAGE_AGE_MS = 5 * 60 * 1000;
const REPLAY_WINDOW_MS = 10 * 60 * 1000;
// 广告时间戳偏离本机超过 10 分钟只做提示，不拒绝、不影响通信
const AD_CLOCK_SKEW_MS = 10 * 60 * 1000;
// 加密消息里的附件大小只受此上限约束，与 IPMsg 明文协议的 32 位大小字段无关
const MAX_FILE_BYTES = 1024 * 1024 * 1024 * 1024; // 1 TiB

// 密钥变更导致通信被阻止时，双方的提示必须与各自所处的位置一致：
// 未变更方是“对端变了，所以我方拒绝通信”，变更方是“我方变了，所以对端拒绝通信”。
const BLOCK_REASON_PEER_CHANGED = '对端安全状态已变化，需与对方重新配对才能恢复。';
const BLOCK_REASON_LOCAL_CHANGED = '因我方安全状态变化，对端拒绝通信，需与对方重新配对才能恢复。';

function b64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function pubToBuffer(value) {
  if (value instanceof Uint8Array) return Buffer.from(value);
  return Buffer.from(String(value || ''), 'base64');
}

function b64url(bytes) {  return Buffer.from(bytes)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function fromB64url(text) {
  const s = String(text || '').replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('无效的编码');
  return Buffer.from(s, 'base64');
}

function validDeviceId(value) {
  return /^[A-Za-z0-9_-]{16,64}$/.test(String(value || ''));
}

function adPayload(ad) {
  // 自签名覆盖的字段固定顺序，双方必须完全一致
  return Buffer.from(
    `qiuhong-ad-v1\n${ad.v}\n${ad.d}\n${ad.k}\n${ad.sk}\n${ad.c}\n${ad.av}\n${ad.ts}`,
    'utf8'
  );
}

// v2 在 v1 基础上把显示名/主机名/分组纳入签名，防止中途改昵称冒充同事。
// 旧客户端只校验 v1（sg），新客户端额外校验 v2（sg2），两边都能互通。
function adPayloadV2(ad) {
  return Buffer.from(
    `qiuhong-ad-v2\n${ad.v}\n${ad.d}\n${ad.k}\n${ad.sk}\n${ad.c}\n${ad.av}\n${ad.ts}\n${ad.ni}\n${ad.hn}\n${ad.gr}`,
    'utf8'
  );
}

function sanitizeAdName(value) {
  return String(value == null ? '' : value)
    .replace(/[\r\n:]/g, ' ')
    .trim()
    .slice(0, 64);
}

function normalizeAdvertisement(ad) {
  if (!ad || Number(ad.v) !== SECURITY_VERSION) return null;
  const deviceId = String(ad.d || '');
  const publicKey = String(ad.k || '');
  if (!validDeviceId(deviceId) || !/^[A-Za-z0-9+/]{43}=?$/.test(publicKey)) return null;
  let key;
  try {
    key = Buffer.from(publicKey, 'base64');
  } catch (e) {
    return null;
  }
  if (key.length !== 32) return null;
  const caps = String(ad.c || '');
  if (!caps.includes('m')) return null;
  const normalized = {
    v: SECURITY_VERSION,
    d: deviceId,
    k: b64(key),
    // r = 支持带偏移的加密文件续传；旧客户端会忽略未知能力字符。
    c: 'm' + (caps.includes('f') ? 'f' : '') + (caps.includes('r') ? 'r' : ''),
    av: String(ad.av || '').slice(0, 32),
  };
  // 新版广告带自签名：证明声明的公钥确实由对应私钥持有，且内容未被中途篡改
  const sk = String(ad.sk || '');
  const sg = String(ad.sg || '');
  const sg2 = String(ad.sg2 || '');
  const ts = Math.trunc(Number(ad.ts) || 0);
  if (sk || sg || sg2) {
    if (!/^[A-Za-z0-9+/]{43}=?$/.test(sk) || !(ts > 0)) return null;
    normalized.stale = Math.abs(Date.now() - ts) > AD_CLOCK_SKEW_MS;
    if (!sg && !sg2) return null;
    if (sg && !/^[A-Za-z0-9+/]{86}==$/.test(sg)) return null;
    if (sg2 && !/^[A-Za-z0-9+/]{86}==$/.test(sg2)) return null;
    let signKey;
    try {
      signKey = Buffer.from(sk, 'base64');
    } catch (e) {
      return null;
    }
    if (signKey.length !== 32) return null;
    normalized.sk = sk;
    normalized.ts = ts;
    normalized.ni = sanitizeAdName(ad.ni);
    normalized.hn = sanitizeAdName(ad.hn);
    normalized.gr = sanitizeAdName(ad.gr);
    const verify = (text, b64Sig) => {
      let signature;
      try {
        signature = Buffer.from(b64Sig, 'base64');
      } catch (e) {
        return false;
      }
      if (signature.length !== 64) return false;
      try {
        return sodium.crypto_sign_verify_detached(
          new Uint8Array(signature),
          new Uint8Array(text),
          new Uint8Array(signKey)
        );
      } catch (e) {
        return false;
      }
    };
    // 旧版载荷（v1）兼容校验；新版载荷（v2）额外绑定显示名
    if (sg && !verify(adPayload(normalized), sg)) return null;
    if (sg2 && !verify(adPayloadV2(normalized), sg2)) return null;
    normalized.signed = true;
    normalized.signedV2 = !!sg2;
  }
  return normalized;
}

class SecurityManager {
  constructor(options = {}) {
    this.enabled = options.enabled !== false;
    this.dataDir = options.dataDir;
    this.appVersion = String(options.appVersion || '').slice(0, 32);
    this.protect = typeof options.protect === 'function' ? options.protect : null;
    this.unprotect = typeof options.unprotect === 'function' ? options.unprotect : null;
    this.identityFile = this.dataDir ? path.join(this.dataDir, 'security-identity.json') : '';
    this.trustFile = this.dataDir ? path.join(this.dataDir, 'security-trust.json') : '';
    this.identity = null;
    this.privateKey = null;
    // 身份/信任文件损坏时会被隔离成 .corrupt-时间戳，并重建新文件；
    // 这两个标记用于启动后提示用户（尤其是身份重建导致的指纹变化）。
    this.recoveredIdentity = false;
    this.recoveredTrust = false;
    this.quarantined = [];
    this.sharedKeys = new Map();
    this.replay = new Map();
    this.pairings = new Map();
    this.trustData = { v: 2, devices: {}, routes: {} };
    this.ready = this._init();
  }

  async _init() {
    if (!this.enabled) return;
    if (!this.dataDir) throw new Error('缺少安全数据目录');
    await sodium.ready;
    fs.mkdirSync(this.dataDir, { recursive: true });
    this._loadTrust();
    await this._loadIdentity();
  }

  // 损坏的 JSON 不能阻止应用启动：改名保留现场，后续按空数据重建。
  _quarantine(file) {
    const target = `${file}.corrupt-${Date.now()}`;
    try {
      fs.renameSync(file, target);
      this.quarantined.push(target);
      return true;
    } catch (e) {
      // 改名失败（只读目录等）时至少不要再反复解析坏文件
      return false;
    }
  }

  _loadTrust() {
    if (!fs.existsSync(this.trustFile)) return;
    let data = null;
    try {
      data = JSON.parse(fs.readFileSync(this.trustFile, 'utf8'));
    } catch (e) {
      data = null;
    }
    if (
      !data ||
      (data.v !== 1 && data.v !== 2) ||
      typeof data.devices !== 'object' ||
      typeof data.routes !== 'object'
    ) {
      this.recoveredTrust = this._quarantine(this.trustFile);
      this.trustData = { v: 2, devices: {}, routes: {} };
      return;
    }
    // v1 的 verified 是人工核对长期指纹，新版默认自动信任，统一按默认指纹处理
    const devices = {};
    for (const [id, rec] of Object.entries(data.devices || {})) {
      if (!rec || typeof rec !== 'object') continue;
      devices[id] = {
        deviceId: rec.deviceId || id,
        publicKey: rec.publicKey || '',
        fingerprint: rec.fingerprint || '',
        blocked: !!rec.blocked,
        reason: rec.reason || '',
        pendingDeviceId: rec.pendingDeviceId || '',
        pendingPublicKey: rec.pendingPublicKey || '',
        pendingFingerprint: rec.pendingFingerprint || '',
        pairing: rec.pairing && rec.pairing.fingerprint ? rec.pairing : null,
        remoteChange: rec.remoteChange && typeof rec.remoteChange === 'object' ? rec.remoteChange : null,
        notifiedFingerprint: rec.notifiedFingerprint || '',
        notifiedAt: rec.notifiedAt || 0,
        ignoredAt: rec.ignoredAt || 0,
        createdAt: rec.createdAt || Date.now(),
      };
    }
    this.trustData = { v: 2, devices, routes: data.routes || {} };
  }

  async _loadIdentity() {
    if (fs.existsSync(this.identityFile)) {
      let data = null;
      try {
        data = JSON.parse(fs.readFileSync(this.identityFile, 'utf8'));
      } catch (e) {
        data = null;
      }
      const publicKey = data ? Buffer.from(String(data.publicKey || ''), 'base64') : null;
      const structurallyValid = !!(
        data &&
        data.v === 1 &&
        validDeviceId(data.deviceId) &&
        publicKey &&
        publicKey.length === 32 &&
        data.secret &&
        data.secret.d
      );
      if (!structurallyValid) {
        // JSON 损坏/字段缺失：隔离坏文件并重建新身份，保证应用能启动；
        // 主进程会在启动后提示“设备指纹已变化”，避免用户误以为是别人冒充。
        this.recoveredIdentity = this._quarantine(this.identityFile);
      } else {
        let secretText;
        if (data.secret.p) {
          if (!this.unprotect) throw new Error('无法从系统密钥库读取本机私钥');
          secretText = this.unprotect(data.secret.d);
        } else {
          secretText = String(data.secret.d);
        }
        const privateKey = Buffer.from(secretText, 'base64');
        if (privateKey.length !== 32) throw new Error('本机私钥长度无效');
        this.privateKey = new Uint8Array(privateKey);
        let protectedNow = !!data.secret.p;
        if (protectedNow && !this.protect && data.secret.m !== 'manual') {
          // 旧版本把私钥存于系统钥匙串，macOS 更新后每次启动都会要求授权；
          // 读出后立即迁移为 0600 的本地文件，后续不再触发系统授权。
          // 用户后来手动选择存入钥匙串的（m: manual）保持不动。
          atomicJson(this.identityFile, {
            v: 1,
            deviceId: data.deviceId,
            publicKey: b64(publicKey),
            secret: { p: false, d: secretText },
          });
          protectedNow = false;
        }
        this._setIdentity(data.deviceId, new Uint8Array(publicKey), protectedNow);
        return;
      }
    }

    const pair = sodium.crypto_box_keypair();
    const deviceId = b64url(sodium.randombytes_buf(18));
    let protectedSecret = null;
    if (this.protect) {
      try {
        protectedSecret = this.protect(b64(pair.privateKey));
      } catch (e) {
        protectedSecret = null;
      }
    }
    atomicJson(this.identityFile, {
      v: 1,
      deviceId,
      publicKey: b64(pair.publicKey),
      secret: protectedSecret
        ? { p: true, d: protectedSecret }
        : { p: false, d: b64(pair.privateKey) },
    });
    this.privateKey = pair.privateKey;
    this._setIdentity(deviceId, pair.publicKey, !!protectedSecret);
  }

  _setIdentity(deviceId, publicKey, protectedSecret) {
    const fingerprint = Buffer.from(sodium.crypto_hash_sha256(publicKey)).toString('hex').toUpperCase();
    // 签名密钥由长期私钥确定性派生，不额外落盘；换了私钥才能换签名身份
    const seed = sodium.crypto_generichash(
      32,
      new Uint8Array(Buffer.concat([Buffer.from('qiuhong-sign-v1\n', 'utf8'), Buffer.from(this.privateKey)]))
    );
    this.signKeys = sodium.crypto_sign_seed_keypair(seed);
    this.identity = {
      deviceId,
      publicKey: b64(publicKey),
      fingerprint,
      formattedFingerprint: fingerprint.replace(/(.{4})/g, '$1 ').trim(),
      privateKeyProtected: !!protectedSecret,
      signPublicKey: b64(this.signKeys.publicKey),
    };
  }

  /**
   * 手动把本地明文私钥存入系统密钥库（macOS 钥匙串）。
   * 只有加密并回读校验成功后才会覆盖身份文件，失败时原私钥保持不变。
   */
  protectIdentityWith(protect) {
    if (!this.identity || !this.identityFile) return { ok: false, error: '安全身份尚未就绪' };
    if (this.identity.privateKeyProtected) return { ok: true, already: true };
    if (typeof protect !== 'function') return { ok: false, error: '系统密钥库不可用' };
    let data;
    try {
      data = JSON.parse(fs.readFileSync(this.identityFile, 'utf8'));
    } catch (e) {
      return { ok: false, error: '读取本机私钥失败' };
    }
    if (!data || data.v !== 1 || !data.secret || data.secret.p || !data.secret.d) {
      return { ok: false, error: '本机私钥格式不支持' };
    }
    const secretText = String(data.secret.d);
    let protectedSecret;
    try {
      protectedSecret = protect(secretText);
    } catch (e) {
      return { ok: false, error: '无法写入系统钥匙串' };
    }
    if (!protectedSecret) return { ok: false, error: '系统钥匙串不可用' };
    if (this.unprotect) {
      try {
        if (this.unprotect(protectedSecret) !== secretText) {
          return { ok: false, error: '系统钥匙串校验失败，已保留本地私钥' };
        }
      } catch (e) {
        return { ok: false, error: '系统钥匙串校验失败，已保留本地私钥' };
      }
    }
    // 确认系统钥匙串可正常读回后，才删除本地明文
    atomicJson(this.identityFile, {
      v: 1,
      deviceId: data.deviceId,
      publicKey: data.publicKey,
      secret: { p: true, d: protectedSecret, m: 'manual' },
    });
    this.identity.privateKeyProtected = true;
    return { ok: true };
  }

  /**
   * 撤销系统密钥库保护：把私钥取回并改回本地明文文件。
   * 用户主动点击“移除钥匙串保护”时使用，之后启动不再需要系统授权。
   */
  unprotectIdentityWith(unprotect) {
    if (!this.identity || !this.identityFile) return { ok: false, error: '安全身份尚未就绪' };
    if (!this.identity.privateKeyProtected) return { ok: true, already: true };
    if (typeof unprotect !== 'function') return { ok: false, error: '系统密钥库不可用' };
    let data;
    try {
      data = JSON.parse(fs.readFileSync(this.identityFile, 'utf8'));
    } catch (e) {
      return { ok: false, error: '读取本机私钥失败' };
    }
    if (!data || data.v !== 1 || !data.secret || !data.secret.p || !data.secret.d) {
      return { ok: false, error: '本机私钥格式不支持' };
    }
    let secretText;
    try {
      secretText = unprotect(data.secret.d);
    } catch (e) {
      return { ok: false, error: '无法从系统钥匙串读取私钥，可能已被取消授权' };
    }
    if (!secretText) return { ok: false, error: '无法从系统钥匙串读取私钥' };
    const privateKey = Buffer.from(String(secretText), 'base64');
    if (privateKey.length !== 32) return { ok: false, error: '本机私钥长度无效' };
    atomicJson(this.identityFile, {
      v: 1,
      deviceId: data.deviceId,
      publicKey: data.publicKey,
      secret: { p: false, d: String(secretText) },
    });
    this.identity.privateKeyProtected = false;
    return { ok: true };
  }

  _saveTrust() {
    atomicJson(this.trustFile, this.trustData);
  }

  // 同一设备换了 ip:port：把安全路由与进行中的配对会话迁到新键，避免被当成陌生人重新建立信任
  migrateRoute(oldKey, newKey) {
    if (!oldKey || !newKey || oldKey === newKey) return;
    const deviceId = this.trustData.routes[oldKey];
    if (deviceId) this.trustData.routes[newKey] = deviceId;
    delete this.trustData.routes[oldKey];
    const pairing = this.pairings.get(oldKey);
    if (pairing) {
      this.pairings.set(newKey, pairing);
      this.pairings.delete(oldKey);
    }
    this._saveTrust();
  }

  advertisement(profile = {}) {
    if (!this.enabled || !this.identity) return null;
    const ad = {
      v: SECURITY_VERSION,
      d: this.identity.deviceId,
      k: this.identity.publicKey,
      c: 'mfr',
      av: this.appVersion,
    };
    if (this.signKeys) {
      ad.sk = this.identity.signPublicKey;
      ad.ts = Date.now();
      // v1 签名保留给旧客户端；v2 签名额外绑定昵称/主机名/分组
      ad.sg = b64(sodium.crypto_sign_detached(new Uint8Array(adPayload(ad)), this.signKeys.privateKey));
      ad.sv = 2;
      ad.ni = sanitizeAdName(profile.nick);
      ad.hn = sanitizeAdName(profile.hostName);
      ad.gr = sanitizeAdName(profile.group);
      ad.sg2 = b64(
        sodium.crypto_sign_detached(new Uint8Array(adPayloadV2(ad)), this.signKeys.privateKey)
      );
    }
    return ad;
  }

  localInfo() {
    return this.identity ? { ...this.identity } : null;
  }

  _fingerprint(publicKey) {
    return Buffer.from(sodium.crypto_hash_sha256(publicKey)).toString('hex').toUpperCase();
  }

  _pairRemote(info) {
    const ad = normalizeAdvertisement(info);
    if (ad) {
      return {
        deviceId: ad.d,
        publicKey: ad.k,
        fingerprint: this._fingerprint(Buffer.from(ad.k, 'base64')),
        appVersion: ad.av,
        capabilities: ad.c,
      };
    }
    const src = info || {};
    const rawPub = src.publicKey;
    const publicKey = rawPub instanceof Uint8Array ? b64(rawPub) : String(rawPub || '');
    return {
      deviceId: String(src.deviceId || ''),
      publicKey,
      fingerprint: publicKey
        ? this._fingerprint(pubToBuffer(publicKey))
        : String(src.fingerprint || ''),
      appVersion: String(src.appVersion || ''),
      capabilities: String(src.capabilities || ''),
    };
  }

  pairingInfo(peerKey) {
    const s = this.pairings.get(peerKey);
    if (!s) return null;
    return {
      active: true,
      role: s.role,
      code: s.code || '',
      confirmedLocal: !!s.confirmedLocal,
      confirmedRemote: !!s.confirmedRemote,
      activated: !!s.activated,
      ready: !!(s.code && s.peerEphPublic),
    };
  }

  _adForRemote(remote) {
    return {
      v: SECURITY_VERSION,
      d: remote.deviceId,
      k: remote.publicKey,
      c: String(remote.capabilities || '').includes('f') ? 'mf' : 'm',
      av: remote.appVersion || '',
    };
  }

  _sealNotice(remote, body) {
    const peerPublic = pubToBuffer(remote.publicKey);
    if (peerPublic.length !== 32) return null;
    const nonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    const plain = Buffer.from(
      JSON.stringify({
        v: 1,
        from: this.identity.deviceId,
        to: remote.deviceId,
        peerKey: remote.publicKey,
        at: Date.now(),
        ...body,
      }),
      'utf8'
    );
    const cipher = sodium.crypto_box_easy(plain, nonce, peerPublic, this.privateKey);
    return {
      t: 'notice',
      d: this.identity.deviceId,
      k: this.identity.publicKey,
      n: b64url(nonce),
      x: b64url(cipher),
    };
  }

  buildChangeNotice(remoteInfo, blocked) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    return this._sealNotice(remote, { s: 'change', blocked: !!blocked });
  }

  buildIgnoreNotice(remoteInfo) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    return this._sealNotice(remote, { s: 'ignore' });
  }

  /**
   * 检测到对端指纹变化后，向对端发送一次带认证的通知（含重试节流）。
   * 只由未变更的一方发送，用于让变更方知道需要手动配对或请求忽略。
   */
  changeNotice(peerKey, remoteInfo) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    const rec = this.trustData.devices[remote.deviceId] || this.trustData.devices[this.trustData.routes[peerKey]];
    if (!rec || (rec.reason !== 'key-changed' && rec.reason !== 'key-changed-blocked')) return null;
    const now = Date.now();
    if (rec.notifiedFingerprint === remote.fingerprint && now - (rec.notifiedAt || 0) < 30000) {
      return null;
    }
    rec.notifiedFingerprint = remote.fingerprint;
    rec.notifiedAt = now;
    this._saveTrust();
    return this.buildChangeNotice(remote, rec.reason === 'key-changed-blocked');
  }

  handleNotice(peerKey, remoteInfo, payload) {
    if (!this.enabled || !this.identity) return null;
    if (!payload || payload.t !== 'notice') return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    if (String(payload.d || '') !== remote.deviceId || String(payload.k || '') !== remote.publicKey) {
      return null;
    }
    let nonce;
    let cipher;
    try {
      nonce = fromB64url(payload.n);
      cipher = fromB64url(payload.x);
    } catch (e) {
      return null;
    }
    if (nonce.length !== sodium.crypto_box_NONCEBYTES || cipher.length < sodium.crypto_box_MACBYTES) {
      return null;
    }
    let inner;
    try {
      const plain = sodium.crypto_box_open_easy(
        new Uint8Array(cipher),
        new Uint8Array(nonce),
        pubToBuffer(remote.publicKey),
        this.privateKey
      );
      inner = JSON.parse(Buffer.from(plain).toString('utf8'));
    } catch (e) {
      return null;
    }
    if (
      !inner ||
      inner.v !== 1 ||
      String(inner.from || '') !== remote.deviceId ||
      String(inner.to || '') !== this.identity.deviceId ||
      String(inner.peerKey || '') !== this.identity.publicKey
    ) {
      return null;
    }
    const rec = this.trustData.devices[remote.deviceId] || this.trustData.devices[this.trustData.routes[peerKey]];
    if (!rec) return null;

    if (inner.s === 'change') {
      const forceBlocked = !!inner.blocked || !!rec.pairing;
      rec.remoteChange = {
        blocked: forceBlocked,
        observer: remote.deviceId,
        at: inner.at || Date.now(),
        appliedBlock: false,
      };
      if (forceBlocked && !rec.blocked) {
        rec.blocked = true;
        rec.reason = 'key-changed-blocked';
        rec.remoteChange.appliedBlock = true;
      }
    } else if (inner.s === 'ignore') {
      const previous = rec.remoteChange;
      if (!previous) return this._securityForRecord(rec, this._adForRemote(remote), true, peerKey);
      rec.remoteChange = null;
      if (previous.appliedBlock && !rec.pendingPublicKey) {
        rec.blocked = false;
        rec.reason = '';
      }
      rec.ignoredAt = Date.now();
    } else {
      return null;
    }
    this._saveTrust();
    return this._securityForRecord(rec, this._adForRemote(remote), true, peerKey);
  }

  /**
   * 未配对联系人：接受对方新的默认指纹，继续使用加密通信。
   * 已配对联系人不能忽略，只能重新配对。
   */
  ignoreChange(peerKey, remoteInfo) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    const rec = this.trustData.devices[remote.deviceId] || this.trustData.devices[this.trustData.routes[peerKey]];
    if (!rec || rec.pairing) return null;
    if (rec.reason !== 'key-changed') return null;
    // 已收到对方的变更通知时，双方都处于变更状态，只能手动配对
    if (rec.remoteChange) return null;

    const oldId = rec.deviceId;
    if (oldId && oldId !== remote.deviceId) delete this.trustData.devices[oldId];
    rec.deviceId = remote.deviceId;
    rec.publicKey = remote.publicKey;
    rec.fingerprint = remote.fingerprint;
    rec.blocked = false;
    rec.reason = '';
    rec.pendingDeviceId = '';
    rec.pendingPublicKey = '';
    rec.pendingFingerprint = '';
    rec.remoteChange = null;
    rec.notifiedFingerprint = '';
    rec.notifiedAt = 0;
    rec.ignoredAt = Date.now();
    // 忽略通知本身可能丢包：记录待确认状态，由发送端节流重试
    rec.ignoreNoticeAt = Date.now();
    this.trustData.devices[remote.deviceId] = rec;
    this.trustData.routes[peerKey] = remote.deviceId;
    this._saveTrust();
    return this._securityForRecord(rec, this._adForRemote(remote), true, peerKey);
  }

  /**
   * 发送（或节流重发）忽略变更通知，直到收到对端加密消息确认为止。
   * 仅在本地已主动忽略变更、进入默认加密后使用。
   */
  ignoreNotice(peerKey, remoteInfo) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    const rec = this.trustData.devices[remote.deviceId] || this.trustData.devices[this.trustData.routes[peerKey]];
    if (!rec || !rec.ignoreNoticeAt) return null;
    const now = Date.now();
    if (now - rec.ignoreNoticeAt > 300000) return null;
    if (rec.notifiedFingerprint === remote.fingerprint && now - (rec.notifiedAt || 0) < 30000) {
      return null;
    }
    rec.notifiedFingerprint = remote.fingerprint;
    rec.notifiedAt = now;
    this._saveTrust();
    return this.buildIgnoreNotice(remote);
  }

  /** 收到对端新指纹的加密消息，说明忽略通知已生效，停止重试。 */
  confirmIgnore(peerKey) {
    const rec = this.trustData.devices[this.trustData.routes[peerKey]];
    if (!rec || !rec.ignoreNoticeAt) return;
    rec.ignoreNoticeAt = 0;
    rec.notifiedFingerprint = '';
    rec.notifiedAt = 0;
    this._saveTrust();
  }

  _securityForRecord(rec, ad, enabled, peerKey) {
    const fingerprint = ad ? this._fingerprint(Buffer.from(ad.k, 'base64')) : rec && rec.fingerprint;
    const pubKey = ad ? ad.k : rec && rec.publicKey;
    const hasPairing = !!(rec && rec.pairing && rec.pairing.peerPublicKey);
    const paired = !!(enabled && rec && rec.pairing && pubKey && rec.pairing.peerPublicKey === pubKey);
    const blocked = !!(rec && rec.blocked);
    const remoteChange = rec && rec.remoteChange;
    let state;
    if (remoteChange) {
      state = remoteChange.blocked ? 'key-changed-blocked' : 'key-changed-local';
    } else if (blocked) {
      state =
        rec.reason === 'capability-revoked'
          ? 'capability-revoked'
          : rec.reason === 'key-changed-blocked'
            ? 'key-changed-blocked'
            : rec.reason === 'key-changed'
              ? 'key-changed'
              : 'blocked';
    } else if (paired) {
      state = 'paired';
    } else if (enabled) {
      state = 'default';
    } else {
      state = 'plain';
    }
    const encryptionEnabled = state === 'default' || state === 'paired';
    const allowPlain = state === 'plain' || state === 'key-changed' || state === 'key-changed-local';
    // changedSide：本机是密钥变更方（对端检测到的是我方密钥变了，因此对端拒绝通信）
    // peerChanged：本机检测到对方密钥变更（因此是本机拒绝与对方通信）
    // 已配对时双方都会进入 key-changed-blocked，只能靠 remoteChange 区分身份。
    const changedSide =
      state === 'key-changed-local' || !!(remoteChange && remoteChange.blocked);
    const peerChanged =
      state === 'key-changed' || (state === 'key-changed-blocked' && !changedSide);
    const blockedReason =
      state === 'key-changed-blocked'
        ? changedSide
          ? BLOCK_REASON_LOCAL_CHANGED
          : BLOCK_REASON_PEER_CHANGED
        : '';
    return {
      enabled: encryptionEnabled,
      state,
      // verified 沿用旧字段名，语义等同「私密配对已确认」
      verified: paired,
      paired,
      // 首次见到即加密（TOFU）时标记为“未验证身份”，仅在界面上做非阻塞提示，不改变通信状态
      unverified: state === 'default',
      allowPlain,
      canIgnore: state === 'key-changed' && !hasPairing,
      changedSide,
      peerChanged,
      blockedReason,
      pairing: peerKey ? this.pairingInfo(peerKey) : null,
      requiresPairing: state === 'key-changed' || state === 'key-changed-blocked' || state === 'key-changed-local',
      deviceId: ad ? ad.d : (rec && rec.deviceId) || '',
      publicKey: pubKey || '',
      fingerprint: fingerprint || '',
      formattedFingerprint: fingerprint ? fingerprint.replace(/(.{4})/g, '$1 ').trim() : '',
      trustedFingerprint: rec ? rec.fingerprint || '' : '',
      appVersion: ad ? ad.av : '',
      capabilities: ad ? ad.c : '',
      // 已验签广告里的昵称与设备名称：接收端用它展示对方，
      // 避免把报文头里的系统账号（macOS 登录名）当成对方的名字显示。
      nickName: ad && ad.ni ? ad.ni : '',
      deviceName: ad && ad.hn ? ad.hn : '',
      // signed 表示广告带有可验证的自签名（证明持有对应私钥）；
      // stale 表示对方系统时间与本机偏差较大，仅用于界面非阻塞提示
      signed: !!(ad && ad.signed),
      stale: !!(ad && ad.stale),
      reason: blocked ? rec.reason || 'blocked' : '',
    };
  }

  observe(peerKey, rawAdvertisement) {
    if (!this.enabled || !this.identity) {
      return { enabled: false, state: 'plain', verified: false, paired: false, pairing: null, deviceId: '', publicKey: '', fingerprint: '' };
    }
    const ad = normalizeAdvertisement(rawAdvertisement);
    const routeId = this.trustData.routes[peerKey];
    const routeRec = routeId ? this.trustData.devices[routeId] : null;
    if (!ad) {
      if (!routeRec) {
        return { enabled: false, state: 'plain', verified: false, paired: false, allowPlain: true, pairing: null, deviceId: '', publicKey: '', fingerprint: '' };
      }
      // 指纹变更或对方已通知变更时，明文报文不能把状态改写成「加密能力撤销」
      if (
        routeRec.remoteChange ||
        routeRec.reason === 'key-changed' ||
        routeRec.reason === 'key-changed-blocked'
      ) {
        return this._securityForRecord(routeRec, null, false, peerKey);
      }
      // 对方不再声明加密能力（例如从秋鸿换成了内网通/飞秋）：
      // 只有手动配对过的联系人才必须保持加密，未配对的一律按普通明文处理。
      const pairedRec = !!(routeRec.pairing && routeRec.pairing.peerPublicKey);
      if (!pairedRec) {
        if (routeRec.blocked || routeRec.reason === 'capability-revoked') {
          routeRec.blocked = false;
          routeRec.reason = '';
          this._saveTrust();
        }
        return {
          enabled: false,
          state: 'plain',
          verified: false,
          paired: false,
          allowPlain: true,
          pairing: null,
          deviceId: '',
          publicKey: '',
          fingerprint: '',
        };
      }
      if (!routeRec.blocked || routeRec.reason !== 'capability-revoked') {
        routeRec.blocked = true;
        routeRec.reason = 'capability-revoked';
        this._saveTrust();
      }
      return this._securityForRecord(routeRec, null, false, peerKey);
    }

    const fingerprint = this._fingerprint(Buffer.from(ad.k, 'base64'));
    let rec = this.trustData.devices[ad.d];
    const routeConflict = routeRec && routeRec.deviceId !== ad.d;
    const keyConflict = rec && rec.fingerprint !== fingerprint;
    // 仅撤销加密能力、但设备身份未变时，对方重新开启加密可自动恢复
    const capabilityRestored =
      rec && rec.blocked && rec.reason === 'capability-revoked' && !keyConflict && !routeConflict;
    if (
      (rec && rec.blocked && !capabilityRestored && !rec.remoteChange) ||
      routeConflict ||
      keyConflict
    ) {
      const target = rec || routeRec;
      const wasPaired = !!(target.pairing && target.pairing.peerPublicKey);
      target.blocked = true;
      // 已私密配对：完全阻断，只能重新配对；未配对：降级明文，允许忽略变更或配对
      target.reason = wasPaired ? 'key-changed-blocked' : 'key-changed';
      target.pendingDeviceId = ad.d;
      target.pendingPublicKey = ad.k;
      target.pendingFingerprint = fingerprint;
      target.remoteChange = null;
      if (!rec) this.trustData.routes[peerKey] = target.deviceId;
      else this.trustData.routes[peerKey] = ad.d;
      this._saveTrust();
      return this._securityForRecord(target, ad, false, peerKey);
    }

    let changed = false;
    if (capabilityRestored) {
      rec.blocked = false;
      rec.reason = '';
      rec.pendingDeviceId = '';
      rec.pendingPublicKey = '';
      rec.pendingFingerprint = '';
      changed = true;
    }
    if (!rec) {
      rec = {
        deviceId: ad.d,
        publicKey: ad.k,
        fingerprint,
        blocked: false,
        pairing: null,
        createdAt: Date.now(),
      };
      this.trustData.devices[ad.d] = rec;
      changed = true;
    }
    if (routeId !== ad.d) {
      this.trustData.routes[peerKey] = ad.d;
      changed = true;
    }
    if (changed) this._saveTrust();
    return this._securityForRecord(rec, ad, true, peerKey);
  }

  _pairSecret(peerEphPublic, localEphPrivate) {
    return sodium.crypto_box_beforenm(peerEphPublic, localEphPrivate);
  }

  _pairFingerprint(secret, peerPublicKey, peerDeviceId) {
    const localPub = pubToBuffer(this.identity.publicKey);
    const peerPub = pubToBuffer(peerPublicKey);
    if (localPub.length !== 32 || peerPub.length !== 32) throw new Error('对端长期公钥无效');
    const keys = [localPub, peerPub].sort(Buffer.compare);
    const ids = [this.identity.deviceId, String(peerDeviceId || '')].sort();
    const material = Buffer.concat([
      Buffer.from('qiuhong-pair-v1\n', 'utf8'),
      Buffer.from(secret),
      keys[0],
      keys[1],
      Buffer.from(ids.join('\n'), 'utf8'),
    ]);
    return Buffer.from(sodium.crypto_hash_sha256(material)).toString('hex');
  }

  _pairCode(fingerprint) {
    const n = parseInt(fingerprint.slice(0, 8), 16) % 1000000;
    const s = String(n).padStart(6, '0');
    return `${s.slice(0, 3)} ${s.slice(3)}`;
  }

  _pairAuth(session) {
    // 双方计算顺序必须一致，因此设备标识先排序再拼接
    const ids = [this.identity.deviceId, session.peerDeviceId].sort().join('\n');
    const msg = Buffer.from(`qiuhong-pair-confirm\n${ids}`, 'utf8');
    return b64url(sodium.crypto_auth_hmacsha256(msg, Buffer.from(session.secret)));
  }

  _newPairing(role, remote, nonce) {
    const pair = sodium.crypto_box_keypair();
    const session = {
      role,
      nonce,
      localPrivate: pair.privateKey,
      localPublic: pair.publicKey,
      peerPublicKey: remote.publicKey,
      peerFingerprint: remote.fingerprint,
      peerDeviceId: remote.deviceId,
      peerEphPublic: null,
      secret: null,
      fingerprint: '',
      code: '',
      confirmedLocal: false,
      confirmedRemote: false,
      activated: false,
    };
    return session;
  }

  _derivePairing(session) {
    if (!session.peerEphPublic) return;
    session.secret = this._pairSecret(session.peerEphPublic, session.localPrivate);
    session.fingerprint = this._pairFingerprint(session.secret, session.peerPublicKey, session.peerDeviceId);
    session.code = this._pairCode(session.fingerprint);
  }

  beginPairing(peerKey, remoteInfo) {
    if (!this.enabled || !this.identity) return null;
    const remote = this._pairRemote(remoteInfo);
    if (!validDeviceId(remote.deviceId) || !remote.publicKey) return null;
    const nonce = b64url(sodium.randombytes_buf(12));
    this.pairings.set(peerKey, this._newPairing('initiator', remote, nonce));
    return {
      t: 'req',
      d: this.identity.deviceId,
      k: b64(this.pairings.get(peerKey).localPublic),
      n: nonce,
      av: this.appVersion,
    };
  }

  pairingConfirm(peerKey) {
    const session = this.pairings.get(peerKey);
    if (!session || !session.code) return null;
    session.confirmedLocal = true;
    const activated = !!(session.confirmedRemote && !session.activated);
    if (activated) this._activatePairing(peerKey, session);
    return {
      t: 'confirm',
      d: this.identity.deviceId,
      n: session.nonce,
      a: this._pairAuth(session),
    };
  }

  pairingCancel(peerKey) {
    const session = this.pairings.get(peerKey);
    if (!session || session.activated || !this.identity) return null;
    this.pairings.delete(peerKey);
    return { t: 'cancel', d: this.identity.deviceId, n: session.nonce };
  }

  _activatePairing(peerKey, session) {
    let rec = this.trustData.devices[session.peerDeviceId];
    if (!rec) {
      rec = {
        deviceId: session.peerDeviceId,
        publicKey: session.peerPublicKey,
        fingerprint: session.peerFingerprint,
        blocked: false,
        pairing: null,
        createdAt: Date.now(),
      };
      this.trustData.devices[session.peerDeviceId] = rec;
    }
    rec.publicKey = session.peerPublicKey;
    rec.fingerprint = session.peerFingerprint;
    rec.blocked = false;
    rec.reason = '';
    rec.pendingDeviceId = '';
    rec.pendingPublicKey = '';
    rec.pendingFingerprint = '';
    rec.remoteChange = null;
    rec.notifiedFingerprint = '';
    rec.notifiedAt = 0;
    rec.pairing = {
      fingerprint: session.fingerprint,
      peerPublicKey: session.peerPublicKey,
      peerDeviceId: session.peerDeviceId,
      localPublicKey: b64(this.identity.publicKey),
      confirmedAt: Date.now(),
    };
    this.trustData.routes[peerKey] = session.peerDeviceId;
    this._saveTrust();
    session.activated = true;
    // 保留一段时间，便于对端确认包重传时再次应答
    setTimeout(() => {
      const cur = this.pairings.get(peerKey);
      if (cur === session) this.pairings.delete(peerKey);
    }, 60000).unref();
    return rec;
  }

  /**
   * 处理对端配对报文，返回需要回发的内容与是否已完成配对
   */
  handlePairing(peerKey, remoteInfo, payload) {
    if (!this.enabled || !this.identity) return null;
    if (!payload || typeof payload !== 'object') return null;
    const type = payload.t;
    if (type === 'cancel') {
      if (!validDeviceId(payload.d)) return null;
      if (!/^[A-Za-z0-9_-]{8,32}$/.test(String(payload.n || ''))) return null;
      const remote = this._pairRemote(remoteInfo);
      if (remote.deviceId !== payload.d) return null;
      const session = this.pairings.get(peerKey);
      if (!session || session.activated || session.nonce !== String(payload.n)) return null;
      this.pairings.delete(peerKey);
      return { cancelled: true, session, reply: null };
    }
    if (type !== 'req' && type !== 'ack' && type !== 'confirm') return null;
    if (!validDeviceId(payload.d)) return null;
    if (!/^[A-Za-z0-9_-]{8,32}$/.test(String(payload.n || ''))) return null;
    const remote = this._pairRemote(remoteInfo);
    if (remote.deviceId !== payload.d) return null;

    let session = this.pairings.get(peerKey);

    if (type === 'req') {
      let peerEph;
      try {
        peerEph = new Uint8Array(Buffer.from(String(payload.k || ''), 'base64'));
      } catch (e) {
        return null;
      }
      if (peerEph.length !== 32) return null;
      const reuse = session && session.role === 'responder' && session.peerEphPublic &&
        Buffer.compare(Buffer.from(session.peerEphPublic), Buffer.from(peerEph)) === 0;
      if (!reuse) {
        if (session && session.role === 'initiator') return null; // 双方同时发起，等待用户取消后重试
        session = this._newPairing('responder', remote, String(payload.n));
        session.peerEphPublic = peerEph;
        this._derivePairing(session);
        this.pairings.set(peerKey, session);
      }
      const event = {
        activated: false,
        session,
        reply: {
          t: 'ack',
          d: this.identity.deviceId,
          k: b64(session.localPublic),
          n: String(payload.n),
        },
      };
      return event;
    }

    if (!session) return null;

    if (type === 'ack') {
      if (session.role !== 'initiator' || session.nonce !== String(payload.n)) return null;
      let peerEph;
      try {
        peerEph = new Uint8Array(Buffer.from(String(payload.k || ''), 'base64'));
      } catch (e) {
        return null;
      }
      if (peerEph.length !== 32) return null;
      if (!session.peerEphPublic) {
        session.peerEphPublic = peerEph;
        this._derivePairing(session);
      }
      const reply = session.confirmedLocal
        ? { t: 'confirm', d: this.identity.deviceId, n: session.nonce, a: this._pairAuth(session) }
        : null;
      return { activated: false, session, reply };
    }

    // confirm
    if (!session.secret) return null;
    const expected = this._pairAuth(session);
    if (String(payload.a || '') !== expected) return null;
    session.confirmedRemote = true;
    let activated = false;
    if (session.confirmedLocal && !session.activated) {
      this._activatePairing(peerKey, session);
      activated = true;
    }
    const reply = session.confirmedLocal && session.activated
      ? { t: 'confirm', d: this.identity.deviceId, n: session.nonce, a: this._pairAuth(session) }
      : null;
    return { activated, session, reply };
  }

  reset(peerKey, rawAdvertisement) {
    const oldId = this.trustData.routes[peerKey];
    const old = oldId ? this.trustData.devices[oldId] : null;
    const ad = normalizeAdvertisement(rawAdvertisement);
    if (old && (!ad || old.deviceId !== ad.d)) {
      delete this.trustData.devices[oldId];
      for (const [route, id] of Object.entries(this.trustData.routes)) {
        if (id === oldId && route !== peerKey) delete this.trustData.routes[route];
      }
    }
    delete this.trustData.routes[peerKey];
    if (ad) {
      const fingerprint = this._fingerprint(Buffer.from(ad.k, 'base64'));
      this.trustData.devices[ad.d] = {
        deviceId: ad.d,
        publicKey: ad.k,
        fingerprint,
        blocked: false,
        pairing: null,
        createdAt: Date.now(),
      };
      this.trustData.routes[peerKey] = ad.d;
    }
    this._saveTrust();
    return this.observe(peerKey, ad);
  }

  _remote(info) {
    const ad = normalizeAdvertisement({ v: 1, d: info && info.deviceId, k: info && info.publicKey, c: 'mf' });
    if (!ad) throw new Error('对端安全身份无效');
    const publicKey = new Uint8Array(Buffer.from(ad.k, 'base64'));
    return { deviceId: ad.d, publicKey, fingerprint: this._fingerprint(publicKey) };
  }

  _shared(remote) {
    let key = this.sharedKeys.get(remote.fingerprint);
    if (!key) {
      key = sodium.crypto_box_beforenm(remote.publicKey, this.privateKey);
      this.sharedKeys.set(remote.fingerprint, key);
      if (this.sharedKeys.size > 128) this.sharedKeys.delete(this.sharedKeys.keys().next().value);
    }
    return key;
  }

  _seal(remote, value) {
    const nonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
    const plain = Buffer.from(JSON.stringify(value), 'utf8');
    if (plain.length > MAX_MESSAGE_BYTES) throw new Error('加密载荷超过协议大小限制');
    const cipher = sodium.crypto_box_easy_afternm(new Uint8Array(plain), nonce, this._shared(remote));
    return { n: b64url(nonce), c: b64url(cipher) };
  }

  _open(remote, encrypted) {
    if (!encrypted || !encrypted.n || !encrypted.c) throw new Error('缺少加密载荷');
    const nonce = fromB64url(encrypted.n);
    const cipher = fromB64url(encrypted.c);
    if (nonce.length !== sodium.crypto_box_NONCEBYTES || cipher.length < 16 || cipher.length > MAX_MESSAGE_BYTES + 16) {
      throw new Error('加密载荷长度无效');
    }
    const plain = sodium.crypto_box_open_easy_afternm(
      new Uint8Array(cipher),
      new Uint8Array(nonce),
      this._shared(remote)
    );
    if (!plain) throw new Error('密文认证失败');
    return { value: JSON.parse(Buffer.from(plain).toString('utf8')), nonce: b64url(nonce) };
  }

  _baseContext(remote, packetNo, command, sessionId) {
    return {
      v: SECURITY_VERSION,
      packetNo: packetNo >>> 0,
      command: command >>> 0,
      sessionId,
      // 新版消息带时间戳，用于拒绝过期密文；旧客户端缺少 ts 时仍兼容，
      // 但只能依赖进程内重放缓存。ts 位于认证密文中，不可被中间人篡改。
      ts: Date.now(),
      from: this.identity.fingerprint,
      to: remote.fingerprint,
    };
  }

  _checkContext(remote, value, expected) {
    if (!value || value.v !== SECURITY_VERSION) throw new Error('安全协议版本不符');
    if ((value.packetNo >>> 0) !== (expected.packetNo >>> 0)) throw new Error('包号认证不符');
    if ((value.command >>> 0) !== (expected.command >>> 0)) throw new Error('命令认证不符');
    if (value.from !== remote.fingerprint || value.to !== this.identity.fingerprint) {
      throw new Error('通信双方指纹认证不符');
    }
    if (!/^[A-Za-z0-9_-]{16,32}$/.test(String(value.sessionId || ''))) throw new Error('会话标识无效');
    if (value.ts != null) {
      const ts = Number(value.ts);
      if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > MAX_ENCRYPTED_MESSAGE_AGE_MS) {
        throw new Error('加密消息已过期');
      }
    }
  }

  _replay(remote, scope, value, nonce) {
    const t = Date.now();
    let rec = this.replay.get(remote.deviceId);
    if (!rec) {
      rec = { set: new Set(), order: [], times: new Map() };
      this.replay.set(remote.deviceId, rec);
    }
    // 清理超过时间窗口的记录；较新的 ts 已在 _checkContext 中被拒绝。
    while (rec.order.length) {
      const oldest = rec.order[0];
      const at = rec.times.get(oldest) || 0;
      if (t - at <= REPLAY_WINDOW_MS) break;
      rec.order.shift();
      rec.set.delete(oldest);
      rec.times.delete(oldest);
    }
    const key = `${scope}:${value.packetNo}:${value.sessionId}:${nonce}`;
    if (rec.set.has(key)) throw new Error('重复加密消息');
    rec.set.add(key);
    rec.order.push(key);
    rec.times.set(key, t);
    // 只在达到高水位时淘汰最旧记录；配合 5 分钟新鲜度限制，正常情况下
    // 8192 条足以覆盖重放窗口。
    while (rec.order.length > MAX_REPLAY_PER_DEVICE) {
      const oldest = rec.order.shift();
      rec.set.delete(oldest);
      rec.times.delete(oldest);
    }
  }

  sealMessage(remoteInfo, packetNo, command, payload) {
    const remote = this._remote(remoteInfo);
    const sessionId = b64url(sodium.randombytes_buf(16));
    const value = {
      ...this._baseContext(remote, packetNo, command, sessionId),
      text: String(payload.text || ''),
      files: Array.isArray(payload.files) ? payload.files : [],
      group: payload.group || null,
    };
    return { encrypted: this._seal(remote, value), sessionId };
  }

  openMessage(remoteInfo, encrypted, expected) {
    const remote = this._remote(remoteInfo);
    const opened = this._open(remote, encrypted);
    const value = opened.value;
    this._checkContext(remote, value, expected);
    if (typeof value.text !== 'string' || value.text.length > 64 * 1024) throw new Error('加密正文无效');
    if (!Array.isArray(value.files) || value.files.length > 128) throw new Error('加密附件列表无效');
    for (const f of value.files) {
      if (!f || !Number.isInteger(f.id) || f.id < 0 || f.id > 0xffffffff) throw new Error('附件 ID 无效');
      if (typeof f.name !== 'string' || !f.name || f.name.length > 1024 || f.name.includes('\0')) {
        throw new Error('附件名称无效');
      }
      if (!Number.isFinite(f.size) || f.size < 0 || f.size > MAX_FILE_BYTES) {
        throw new Error('附件大小超出支持范围');
      }
      if (!Number.isInteger(f.attr) || !Number.isFinite(f.mtime)) throw new Error('附件属性无效');
    }
    if (value.group) {
      const g = value.group;
      if (!g.id || typeof g.name !== 'string' || !Array.isArray(g.members) || g.members.length > 256) {
        throw new Error('群聊认证信息无效');
      }
    }
    this._replay(remote, 'message', value, opened.nonce);
    return { text: value.text, files: value.files, group: value.group || null, sessionId: value.sessionId };
  }

  sealFileRequest(remoteInfo, packetNo, command, request) {
    const remote = this._remote(remoteInfo);
    const sessionId = String(request.sessionId || '');
    const value = {
      ...this._baseContext(remote, packetNo, command, sessionId),
      originalPacketNo: request.packetNo >>> 0,
      fileId: request.fileId >>> 0,
      offset: Math.max(0, Math.trunc(Number(request.offset) || 0)),
    };
    return this._seal(remote, value);
  }

  openFileRequest(remoteInfo, encrypted, expected) {
    const remote = this._remote(remoteInfo);
    const opened = this._open(remote, encrypted);
    const value = opened.value;
    this._checkContext(remote, value, expected);
    if ((value.originalPacketNo >>> 0) !== (expected.originalPacketNo >>> 0)) throw new Error('文件原包号认证不符');
    if ((value.fileId >>> 0) !== (expected.fileId >>> 0) || value.sessionId !== expected.sessionId) {
      throw new Error('文件会话认证不符');
    }
    if ((value.offset || 0) !== Math.max(0, Math.trunc(Number(expected.offset) || 0))) {
      throw new Error('文件续传偏移认证不符');
    }
    this._replay(remote, 'file-request', value, opened.nonce);
    return true;
  }

  _fileKey(remoteInfo, sessionId, fileId, offset) {
    const remote = this._remote(remoteInfo);
    if (!/^[A-Za-z0-9_-]{16,32}$/.test(String(sessionId || ''))) throw new Error('文件会话标识无效');
    const start = Math.max(0, Math.trunc(Number(offset) || 0));
    const pair = [this.identity.fingerprint, remote.fingerprint].sort().join(':');
    // offset=0 保持旧版派生格式以确保兼容；续传使用新的域分离上下文，
    // 避免不同偏移的 secretstream 复用同一个 key。
    const context = start
      ? `qiuhong-file-resume-v1\n${pair}\n${sessionId}\n${fileId >>> 0}\n${start}`
      : `qiuhong-file-v1\n${pair}\n${sessionId}\n${fileId >>> 0}`;
    return sodium.crypto_generichash(32, Buffer.from(context, 'utf8'), this._shared(remote));
  }

  createFileEncryptor(remoteInfo, sessionId, fileId, offset) {
    const state = sodium.crypto_secretstream_xchacha20poly1305_init_push(
      this._fileKey(remoteInfo, sessionId, fileId, offset)
    );
    return {
      header: Buffer.from(state.header),
      push: (chunk, final) => Buffer.from(
        sodium.crypto_secretstream_xchacha20poly1305_push(
          state.state,
          new Uint8Array(chunk),
          null,
          final
            ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
            : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
        )
      ),
    };
  }

  createFileDecryptor(remoteInfo, sessionId, fileId, header, offset) {
    const key = this._fileKey(remoteInfo, sessionId, fileId, offset);
    const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(new Uint8Array(header), key);
    return {
      finalTag: sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
      messageTag: sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
      pull: (frame) => {
        const out = sodium.crypto_secretstream_xchacha20poly1305_pull(state, new Uint8Array(frame));
        if (!out) throw new Error('文件帧认证失败');
        return { message: Buffer.from(out.message), tag: out.tag };
      },
    };
  }

  // 退出前尽力抹掉内存中的长期私钥、派生密钥与配对密钥，减少进程转储/休眠文件泄露的机会
  dispose() {
    const wipe = (value) => {
      try {
        if (value instanceof Uint8Array) sodium.memzero(value);
      } catch (e) {
        // 旧版 libsodium 可能没有 memzero，忽略
      }
    };
    wipe(this.privateKey);
    for (const key of this.sharedKeys.values()) wipe(key);
    for (const session of this.pairings.values()) {
      if (session && typeof session === 'object') {
        for (const value of Object.values(session)) wipe(value);
      }
    }
    this.privateKey = null;
    this.identity = null;
    this.sharedKeys.clear();
    this.pairings.clear();
    this.replay.clear();
  }
}

module.exports = {
  SecurityManager,
  normalizeAdvertisement,
  SECURITY_VERSION,
  FILE_CHUNK_SIZE,
  MAX_MESSAGE_BYTES,
  MAX_ENCRYPTED_MESSAGE_AGE_MS,
  REPLAY_WINDOW_MS,
  MAX_REPLAY_PER_DEVICE,
  BLOCK_REASON_PEER_CHANGED,
  BLOCK_REASON_LOCAL_CHANGED,
};
