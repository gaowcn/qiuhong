'use strict';

// 本机多实例协议与端到端加密自测（不依赖 Electron，兼容 Node 12）
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const assert = require('assert');
const {
  IpmsgClient,
  blockedSendReason,
  parseScanSubnets,
  reserveUniquePath,
  releaseUniquePath,
  cleanupReservations,
  MAX_SHARED_FILES,
} = require('../src/main/ipmsg/client');
const {
  SecurityManager,
  MAX_ENCRYPTED_MESSAGE_AGE_MS,
  REPLAY_WINDOW_MS,
  MAX_REPLAY_PER_DEVICE,
} = require('../src/main/ipmsg/security');
const P = require('../src/main/ipmsg/protocol');
const { runInBatches } = require('../src/main/async-batch');
const { ensureDiskSpace } = require('../src/main/ipmsg/disk-space');
const { advanceMessageStatus, failMessageStatus, groupReceiptStatus } = require('../src/main/message-state');
const { createGroupFileState, recomputeGroupFile } = require('../src/main/file-receipt-state');
const {
  createGroupReceiptState,
  recordGroupReceipt,
  markUnconfirmedReceiptsFailed,
} = require('../src/main/group-receipt-state');

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'ipmsg-test-'));
const dirA = path.join(tmpRoot, 'a');
const dirB = path.join(tmpRoot, 'b');
const dirC = path.join(tmpRoot, 'c');
fs.mkdirSync(dirA);
fs.mkdirSync(dirB);
fs.mkdirSync(dirC);
const sendFile = path.join(tmpRoot, '测试文件.txt');
fs.writeFileSync(sendFile, '秋鸿 IPMsg 文件传输测试\n' + 'x'.repeat(1024 * 64));

const results = [];
function step(name) {
  results.push(name);
  console.log('PASS', name);
}

function waitFor(fn, timeout) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      let value;
      try {
        value = fn();
      } catch (err) {
        clearInterval(timer);
        reject(err);
        return;
      }
      if (value) {
        clearInterval(timer);
        resolve(value);
      } else if (Date.now() - start > timeout) {
        clearInterval(timer);
        reject(new Error('等待超时'));
      }
    }, 25);
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

// WCAG 2.x 相对亮度对比度，用于抽查深色主题文字可读性。
function contrastRatio(hexA, hexB) {
  const luminance = (hex) => {
    const rgb = hex.slice(1).match(/../g).map((v) => parseInt(v, 16) / 255);
    const linear = rgb.map((v) => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
    return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
  };
  const a = luminance(hexA);
  const b = luminance(hexB);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

function remoteInfo(manager) {
  const ad = manager.advertisement();
  return { deviceId: ad.d, publicKey: ad.k, capabilities: ad.c };
}

function mutateB64Url(text, index) {
  const buf = Buffer.from(String(text).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const at = index < 0 ? buf.length + index : index;
  buf[at] ^= 1;
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function assertNoPlaintext(buf, values) {
  for (const value of values) {
    if (!value) continue;
    assert(!buf.includes(Buffer.from(String(value), 'utf8')), `加密报文泄露明文：${value}`);
  }
}

async function rawTcpRequest(port, packet) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let settled = false;
    const socket = net.connect(port, '127.0.0.1');
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(Buffer.concat(chunks));
    };
    const timer = setTimeout(() => {
      socket.destroy();
      if (!settled) {
        settled = true;
        reject(new Error('TCP 请求等待超时'));
      }
    }, 4000);
    socket.on('connect', () => socket.end(packet));
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('error', (err) => {
      if (err.code !== 'ECONNRESET' && !settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });
    socket.on('close', finish);
  });
}

async function main() {
  const clients = [];
  const contexts = new Map();
  const a = new IpmsgClient({
    userName: '测试甲',
    hostName: 'mac-test-a',
    groupName: '技术部',
    port: 25001,
    downloadDir: dirA,
    securityDir: path.join(tmpRoot, 'security-a'),
    autoAccept: true,
  });
  const b = new IpmsgClient({
    userName: '测试乙',
    hostName: 'mac-test-b',
    groupName: '产品部',
    status: '忙碌',
    port: 25002,
    downloadDir: dirB,
    securityDir: path.join(tmpRoot, 'security-b'),
    autoAccept: true,
  });
  clients.push(a, b);

  function monitor(client) {
    const context = {
      messages: [],
      transfers: [],
      acks: [],
      reads: [],
      securityEvents: [],
      pairings: [],
      fileRejected: [],
      fileReceived: [],
      sendProgress: [],
      delivered: [],
      wire: [],
    };
    contexts.set(client, context);
    client.on('message', (m) => context.messages.push(m));
    client.on('transfer', (t) => context.transfers.push({ ...t }));
    client.on('ack', (ack) => context.acks.push(ack));
    client.on('read', (read) => context.reads.push(read));
    client.on('security-event', (event) => context.securityEvents.push(event));
    client.on('pairing-event', (event) => context.pairings.push(event));
    client.on('file-rejected', (item) => context.fileRejected.push(item));
    client.on('file-received', (item) => context.fileReceived.push(item));
    client.on('file-send-progress', (item) => context.sendProgress.push(item));
    client.on('file-delivered', (item) => context.delivered.push(item));
  }

  function captureWire(client) {
    const context = contexts.get(client);
    const originalSend = client.udp.send.bind(client.udp);
    client.udp.send = function (buf, offset, length, port, address, callback) {
      context.wire.push({
        buf: Buffer.from(buf.slice(offset, offset + length)),
        port,
        address,
      });
      return originalSend(buf, offset, length, port, address, callback);
    };
  }

  function packetFromWire(client, mode, packetNo) {
    const wire = contexts.get(client).wire;
    for (let i = wire.length - 1; i >= 0; i--) {
      const pkt = P.parsePacket(wire[i].buf);
      if (pkt && pkt.mode === mode && (packetNo == null || pkt.packetNo === packetNo)) {
        return { raw: wire[i].buf, pkt };
      }
    }
    return null;
  }

  async function textRoundTrip(sender, receiver, peerKey, text, options) {
    const sent = sender.sendText(peerKey, text, options || {});
    assert(sent && !sent.blocked, sent && sent.error);
    const receiverContext = contexts.get(receiver);
    const senderContext = contexts.get(sender);
    const message = await waitFor(
      () => receiverContext.messages.find((m) => m.packetNo === sent.packetNo && m.peerKey === peerKeyFor(sender, receiver)),
      5000
    );
    await waitFor(() => senderContext.acks.some((ack) => ack.packetNo === sent.packetNo), 5000);
    const wire = packetFromWire(sender, P.CMD.SENDMSG, sent.packetNo);
    assert(wire, '未捕获 SENDMSG 原始 UDP');
    assert.strictEqual(wire.pkt.packetNo, sent.packetNo);
    const ackWire = await waitFor(() => {
      const items = contexts.get(receiver).wire;
      for (let i = items.length - 1; i >= 0; i--) {
        const pkt = P.parsePacket(items[i].buf);
        if (pkt && pkt.mode === P.CMD.RECVMSG && pkt.text === String(sent.packetNo)) return items[i];
      }
      return null;
    }, 5000);
    assert.strictEqual(P.parsePacket(ackWire.buf).text, String(sent.packetNo));
    return { sent, message, raw: wire.raw, pkt: wire.pkt };
  }

  function peerKeyFor(sender, receiver) {
    return `127.0.0.1:${sender.port}`;
  }

  async function fileRoundTrip(sender, receiver, peerKey, paths, caption, options) {
    const sent = sender.sendFiles(peerKey, paths, caption || '', options || {});
    assert(sent && !sent.blocked, sent && sent.error);
    const receiverContext = contexts.get(receiver);
    const senderContext = contexts.get(sender);
    const expectedPeer = peerKeyFor(sender, receiver);
    const message = await waitFor(
      () => receiverContext.messages.find((m) => m.packetNo === sent.packetNo && m.peerKey === expectedPeer),
      5000
    );
    await waitFor(() => senderContext.acks.some((ack) => ack.packetNo === sent.packetNo), 5000);
    const terminal = await waitFor(() => {
      const items = receiverContext.transfers.filter(
        (t) => t.packetNo === sent.packetNo && (t.status === 'done' || t.status === 'failed')
      );
      return items.length === paths.length ? items : null;
    }, 10000);
    for (const transfer of terminal) assert.strictEqual(transfer.status, 'done', transfer.error);
    const wire = packetFromWire(sender, P.CMD.SENDMSG, sent.packetNo);
    assert(wire, '未捕获附件 SENDMSG 原始 UDP');
    assert.strictEqual(wire.pkt.packetNo, sent.packetNo);
    return { sent, message, transfers: terminal, raw: wire.raw, pkt: wire.pkt };
  }

  monitor(a);
  monitor(b);

  try {
    await Promise.all([a.start(), b.start()]);
    captureWire(a);
    captureWire(b);
    step('UDP/TCP 双实例启动');

    // preload 是事件白名单：渲染进程订阅了却不在白名单里的频道会被静默丢弃，
    // 表现为“传输中/送达/对方拒收”等界面状态永远不更新
    {
      const preloadSrc = fs.readFileSync(path.join(__dirname, '../src/main/preload.js'), 'utf8');
      const rendererSrc = fs.readFileSync(path.join(__dirname, '../src/renderer/renderer.js'), 'utf8');
      const block = /const EVENT_CHANNELS = new Set\(\[([\s\S]*?)\]\);/.exec(preloadSrc);
      assert(block, '未找到 preload 的 EVENT_CHANNELS 白名单');
      const allowed = new Set((block[1].match(/'[^']+'/g) || []).map((s) => s.slice(1, -1)));
      const used = new Set();
      const re = /bridge\.on\('([^']+)'/g;
      let m;
      while ((m = re.exec(rendererSrc))) used.add(m[1]);
      const missing = Array.from(used).filter((c) => !allowed.has(c));
      assert.deepStrictEqual(missing, [], `渲染进程订阅了 preload 未放行的频道：${missing.join('、')}`);
      step('渲染进程订阅的事件频道均已放行');
    }

    // 直接拦截 sendEntryTo 构造的真实报文，防止两端共用错误解析规则仍误判为通过
    const originalBuild = a._build;
    let entryBuf = null;
    a._build = function (cmd, opts) {
      const buf = originalBuild.call(this, cmd, opts);
      if ((cmd & 0xff) === P.CMD.BR_ENTRY) entryBuf = buf;
      return buf;
    };
    a.sendEntryTo('127.0.0.1', 25002);
    a._build = originalBuild;
    assert(entryBuf, '未捕获上线报文');
    const entrySegments = entryBuf.toString('utf8').split('\0');
    const entryHead = entrySegments[0].split(':');
    assert.strictEqual(entryHead[3], '测试甲', 'hostName 应为昵称');
    assert.strictEqual(entryHead[5], '测试甲', 'extra 应为昵称');
    assert.strictEqual(entrySegments[1], '技术部', '第二段应为分组');
    const parsedEntry = P.parsePacket(entryBuf);
    assert.strictEqual(parsedEntry.nick, '测试甲');
    assert.strictEqual(parsedEntry.group, '技术部');

    // 旧版秋鸿把分组放在 extra，升级后仍需正确识别旧联系人
    const legacyEntry = P.parsePacket(
      P.buildPacket({
        packetNo: 2,
        userName: 'gaowei',
        hostName: 'mac',
        command: P.CMD.BR_ENTRY | P.OPT.UTF8 | P.OPT.CAP_UTF8,
        extra: '111',
        app: 'qiuhong',
      })
    );
    assert.strictEqual(legacyEntry.nick, '');
    assert.strictEqual(legacyEntry.group, '111');
    step('上线报文昵称 / 分组格式与旧版兼容');
    await waitFor(() => b.peers.size === 1 && a.peers.size === 1, 3000);
    const peerOnA = a.peers.get('127.0.0.1:25002'); // 对方（乙）
    const peerOnB = b.peers.get('127.0.0.1:25001'); // 对方（甲）
    assert(peerOnB && peerOnA, '双向上线失败');
    assert.strictEqual(peerOnB.name, '测试甲');
    assert.strictEqual(peerOnB.group, '技术部');
    assert.strictEqual(peerOnA.name, '测试乙');
    assert.strictEqual(peerOnA.group, '产品部');
    assert.strictEqual(peerOnB.status, '在线');
    assert.strictEqual(peerOnB.absence, false);
    assert.strictEqual(peerOnA.status, '忙碌');
    assert.strictEqual(peerOnA.absence, true);
    step('上线发现 / 部门信息 / 状态同步');

    // 设备名称必须真正发出去：广告里的 hn 跟着设置走，接收端能拿到并显示。
    // 报文头仍保持内网通兼容约定：userName 段放系统账号，hostName 段放昵称。
    const peerOnBName = b.peers.get('127.0.0.1:25001');
    assert(peerOnBName, '未拿到对方联系人');
    assert.strictEqual(peerOnBName.deviceName, 'mac-test-a', '对端设备名称未同步到本机');
    const adNameA = a._advertisement();
    assert.strictEqual(adNameA.ni, '测试甲', '广告里的昵称不正确');
    assert.strictEqual(adNameA.hn, 'mac-test-a', '广告里的设备名称不正确');
    // 改设备名称后必须立刻生效并同步给对端
    a.updateOptions({ deviceName: '改名后的设备' });
    assert.strictEqual(a._advertisement().hn, '改名后的设备', '设备名称修改后未生效');
    a.sendEntryTo('127.0.0.1', 25002);
    await waitFor(() => {
      const p = b.peers.get('127.0.0.1:25001');
      return p && p.deviceName === '改名后的设备';
    }, 3000);
    const probeNameBuf = a._build(P.CMD.BR_ENTRY | P.OPT.UTF8, {
      extra: '测试甲',
      group: '技术部',
      app: 'qiuhong',
      utf8: true,
    });
    const probeNameHead = probeNameBuf.toString('utf8').split('\0')[0].split(':');
    assert.strictEqual(probeNameHead[2], os.userInfo().username || 'user', 'userName 段应为系统账号');
    assert.strictEqual(probeNameHead[3], '测试甲', 'hostName 段应为昵称');
    // 主进程必须把设置里的“设备名称”交给客户端（否则发出去的是系统主机名）
    const deviceMainSource = fs.readFileSync(path.join(__dirname, '../src/main/main.js'), 'utf8');
    assert(
      /hostName: config\.deviceName \|\| config\.hostName/.test(deviceMainSource),
      '客户端未使用设置里的设备名称'
    );
    // 接收端界面必须优先显示设备名称，没有设备名时才回退显示系统账号
    const deviceRendererSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/renderer.js'),
      'utf8'
    );
    assert(
      /const device = peer\.deviceName && peer\.deviceName !== shown \? peer\.deviceName : '';/.test(
        deviceRendererSource
      ),
      '聊天窗口没有优先显示设备名称'
    );
    assert(
      /const account = !device && peer\.userName/.test(deviceRendererSource),
      '缺少老客户端的系统账号回退逻辑'
    );
    step('设备名称真正随广告发出并同步到对端，昵称与账号约定保持不变');

    // 非「在线」状态对内网通表现为离开
    b.setStatus('在线');
    b.sendEntryTo('127.0.0.1', 25001);
    await waitFor(() => {
      const p = a.peers.get('127.0.0.1:25002');
      return p && p.status === '在线' && p.absence === false;
    }, 3000);
    step('状态切换（忙碌 → 在线）');

    // 扫描网段解析
    const scan = parseScanSubnets('192.168.2.0/24, 10.0.5.*\n172.16.8.9');
    assert(scan.targets.includes('192.168.2.255'));
    assert(scan.targets.includes('10.0.5.255'));
    assert(scan.targets.includes('172.16.8.9'));
    assert(scan.nets.some((n) => n.mask === 0xffffff00));
    assert(scan.nets.some((n) => n.mask === 0xffffffff));
    step('扫描网段解析');

    const sent = a.sendText(peerOnA.key, '你好，秋鸿！');
    const received = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === sent.packetNo),
      5000
    );
    assert.strictEqual(received.text, '你好，秋鸿！');
    await waitFor(() => contexts.get(a).acks.some((ack) => ack.packetNo === sent.packetNo), 5000);
    step('文本消息与送达回执');

    b.markRead(peerOnB.key);
    await waitFor(() => contexts.get(a).reads.some((read) => read.packetNo === sent.packetNo), 5000);
    step('已读回执');

    // 第三方客户端（内网通 / 飞秋）收到即回已读，不能请求或采信其已读回执
    const nwtPeer = a.peers.get('127.0.0.1:25002');
    assert(nwtPeer);
    nwtPeer.app = 'nwt';
    const thirdSent = a.sendText(peerOnA.key, '第三方客户端回执测试');
    assert(thirdSent && !thirdSent.blocked, thirdSent && thirdSent.error);
    const thirdWire = await waitFor(() => packetFromWire(a, P.CMD.SENDMSG, thirdSent.packetNo), 5000);
    assert(!!(thirdWire.pkt.options & P.OPT.SEND_CHECK), '仍需送达回执');
    assert(!(thirdWire.pkt.options & P.OPT.READ_CHECK), '第三方客户端不应请求已读回执');
    nwtPeer.app = 'qiuhong';
    step('第三方客户端不请求已读回执');

    const originalFileSend = a.sendFiles(peerOnA.key, [sendFile], '发你一个文件');
    const originalTransfer = await waitFor(() => {
      const items = contexts
        .get(b)
        .transfers.filter(
          (t) => t.packetNo === originalFileSend.packetNo && (t.status === 'done' || t.status === 'failed')
        );
      return items.length ? items[0] : null;
    }, 10000);
    assert.strictEqual(originalTransfer.status, 'done', originalTransfer.error);
    const got = fs.readFileSync(originalTransfer.path);
    assert.strictEqual(got.length, fs.statSync(sendFile).size);
    assert.strictEqual(got.toString(), fs.readFileSync(sendFile).toString());
    step('文件发送 / 接收 / 内容校验');

    // 发送方必须收到进度与送达事件，否则界面会一直停在“等待对方接收”
    const sendProgress = contexts
      .get(a)
      .sendProgress.filter((p) => p.fileId === originalFileSend.files[0].id);
    assert(sendProgress.length > 0, '发送方应收到进度事件');
    assert(sendProgress.some((p) => p.sent > 0 && p.size === fs.statSync(sendFile).size));
    const deliveredEvt = await waitFor(
      () => contexts.get(a).delivered.find((d) => d.fileId === originalFileSend.files[0].id),
      5000
    );
    assert(deliveredEvt, '发送方应收到送达事件');
    assert.strictEqual(deliveredEvt.expectAck, true, '秋鸿对端应要求落盘确认');
    const receiptEvt = await waitFor(
      () => contexts.get(a).fileReceived.find((d) => d.fileId === originalFileSend.files[0].id),
      5000
    );
    assert.strictEqual(receiptEvt.ok, true, '文件落盘后发送方应收到成功确认');
    step('发送方收到传输进度、传输完成与落盘确认事件');

    // 两个新版实例双向文本：正文和 GX 群信息只能存在于认证密文中。
    const textAB = '甲乙绝密正文-9f3e';
    const groupAB = { id: 'GX-SECRET-ID-AB', name: 'GX 绝密群名 AB', members: [peerOnA.key] };
    const encryptedTextAB = await textRoundTrip(a, b, peerOnA.key, textAB, { group: groupAB });
    assert.strictEqual(encryptedTextAB.sent.encrypted, true);
    assert.strictEqual(encryptedTextAB.message.encrypted, true);
    assert.strictEqual(encryptedTextAB.message.text, textAB);
    assert.strictEqual(encryptedTextAB.message.group.id, groupAB.id);
    assert.strictEqual(encryptedTextAB.message.group.name, groupAB.name);
    assert(encryptedTextAB.pkt.encrypted);
    assertNoPlaintext(encryptedTextAB.raw, [textAB, groupAB.id, groupAB.name]);

    const textBA = '乙甲绝密正文-71bc';
    const groupBA = { id: 'GX-SECRET-ID-BA', name: 'GX 绝密群名 BA', members: [peerOnB.key] };
    const encryptedTextBA = await textRoundTrip(b, a, peerOnB.key, textBA, { group: groupBA });
    assert.strictEqual(encryptedTextBA.sent.encrypted, true);
    assert.strictEqual(encryptedTextBA.message.encrypted, true);
    assert.strictEqual(encryptedTextBA.message.text, textBA);
    assert.strictEqual(encryptedTextBA.message.group.id, groupBA.id);
    assertNoPlaintext(encryptedTextBA.raw, [textBA, groupBA.id, groupBA.name]);
    step('新版双向加密文本 / 原始 UDP 脱敏 / 包号与回执');

    // 双向附件同时检查 caption、文件名、正文与 GX 元数据不泄露。
    const fileAB = path.join(tmpRoot, '绝密附件-AB.bin');
    const fileBA = path.join(tmpRoot, '绝密附件-BA.bin');
    fs.writeFileSync(fileAB, crypto.randomBytes(8193));
    fs.writeFileSync(fileBA, crypto.randomBytes(8193));
    const captionAB = '附件绝密-caption-AB';
    const encryptedFileAB = await fileRoundTrip(a, b, peerOnA.key, [fileAB], captionAB, { group: groupAB });
    assert.strictEqual(encryptedFileAB.sent.encrypted, true);
    assert.strictEqual(encryptedFileAB.message.encrypted, true);
    assert.strictEqual(encryptedFileAB.message.text, captionAB);
    assert.strictEqual(encryptedFileAB.message.group.id, groupAB.id);
    assertNoPlaintext(encryptedFileAB.raw, [captionAB, path.basename(fileAB), groupAB.id, groupAB.name]);
    assert.strictEqual(sha256(encryptedFileAB.transfers[0].path), sha256(fileAB));

    const captionBA = '附件绝密-caption-BA';
    const encryptedFileBA = await fileRoundTrip(b, a, peerOnB.key, [fileBA], captionBA, { group: groupBA });
    assert.strictEqual(encryptedFileBA.sent.encrypted, true);
    assert.strictEqual(encryptedFileBA.message.encrypted, true);
    assert.strictEqual(encryptedFileBA.message.text, captionBA);
    assert.strictEqual(encryptedFileBA.message.group.name, groupBA.name);
    assertNoPlaintext(encryptedFileBA.raw, [captionBA, path.basename(fileBA), groupBA.id, groupBA.name]);
    assert.strictEqual(sha256(encryptedFileBA.transfers[0].path), sha256(fileBA));
    step('新版双向加密附件 / caption 与文件名脱敏 / 内容校验');

    // 第三个实例完全关闭安全能力，验证新旧版双向明文文本与附件。
    const c = new IpmsgClient({
      userName: '旧版丙',
      hostName: 'mac-test-c',
      groupName: '旧版组',
      port: 25003,
      downloadDir: dirC,
      autoAccept: true,
      security: false,
    });
    clients.push(c);
    monitor(c);
    await c.start();
    captureWire(c);
    a.sendEntryTo('127.0.0.1', c.port);
    c.sendEntryTo('127.0.0.1', a.port);
    await waitFor(
      () => a.peers.has('127.0.0.1:25003') && c.peers.has('127.0.0.1:25001'),
      5000
    );
    const legacyOnA = a.peers.get('127.0.0.1:25003');
    const modernOnC = c.peers.get('127.0.0.1:25001');
    assert.strictEqual(legacyOnA.security.state, 'plain');
    assert.strictEqual(modernOnC.security.enabled, false);

    const plainAC = await textRoundTrip(a, c, legacyOnA.key, '新版到旧版明文');
    const plainCA = await textRoundTrip(c, a, modernOnC.key, '旧版到新版明文');
    for (const item of [plainAC, plainCA]) {
      assert.strictEqual(item.sent.encrypted, false);
      assert.strictEqual(item.message.encrypted, false);
      assert(item.raw.includes(Buffer.from(item.message.text, 'utf8')));
      assert.strictEqual(item.pkt.encrypted, null);
    }
    step('旧版 security:false 实例与新版双向明文文本兼容');

    const legacyFileAC = path.join(tmpRoot, '新版到旧版.txt');
    const legacyFileCA = path.join(tmpRoot, '旧版到新版.txt');
    fs.writeFileSync(legacyFileAC, 'plain-ac\n' + crypto.randomBytes(1024).toString('hex'));
    fs.writeFileSync(legacyFileCA, 'plain-ca\n' + crypto.randomBytes(1024).toString('hex'));
    const plainFileAC = await fileRoundTrip(a, c, legacyOnA.key, [legacyFileAC], '明文附件甲丙');
    const plainFileCA = await fileRoundTrip(c, a, modernOnC.key, [legacyFileCA], '明文附件丙甲');
    for (const item of [plainFileAC, plainFileCA]) {
      assert.strictEqual(item.sent.encrypted, false);
      assert.strictEqual(item.message.encrypted, false);
      assert.strictEqual(item.pkt.encrypted, null);
      assert(item.raw.includes(Buffer.from(item.message.text, 'utf8')));
      assert(item.raw.includes(Buffer.from(item.message.files[0].name, 'utf8')));
      assert.strictEqual(item.message.files[0].secure, undefined);
    }
    assert.strictEqual(sha256(plainFileAC.transfers[0].path), sha256(legacyFileAC));
    assert.strictEqual(sha256(plainFileCA.transfers[0].path), sha256(legacyFileCA));
    step('旧版 security:false 实例与新版双向明文附件兼容');

    // 空文件、secretstream 单块边界和约 2 MiB 多块文件均按 SHA-256 校验。
    const emptyFile = path.join(tmpRoot, 'empty.bin');
    const boundaryFile = path.join(tmpRoot, 'boundary-64KiB.bin');
    const largeFile = path.join(tmpRoot, 'large-2MiB-multiblock.bin');
    fs.writeFileSync(emptyFile, Buffer.alloc(0));
    fs.writeFileSync(boundaryFile, crypto.randomBytes(64 * 1024));
    fs.writeFileSync(largeFile, crypto.randomBytes(2 * 1024 * 1024 + 333));
    for (const file of [emptyFile, boundaryFile, largeFile]) {
      const item = await fileRoundTrip(a, b, peerOnA.key, [file], `边界文件 ${path.basename(file)}`);
      assert.strictEqual(item.sent.encrypted, true);
      assert.strictEqual(item.message.encrypted, true);
      assert.strictEqual(item.transfers[0].size, fs.statSync(file).size);
      assert.strictEqual(sha256(item.transfers[0].path), sha256(file), path.basename(file));
    }
    step('加密空文件 / 64KiB 边界 / 约 2MiB 多块 SHA-256');

    // P1-5：下载前磁盘预检。注入可用空间，无需真实写满磁盘即可覆盖拒绝路径。
    const notEnough = ensureDiskSpace(tmpRoot, 1024 * 1024, {
      availableBytes: () => 1024 * 1024,
    });
    assert.strictEqual(notEnough.ok, false);
    assert(/磁盘空间不足/.test(notEnough.error));
    assert(/需要/.test(notEnough.error) && /可用/.test(notEnough.error));
    const enough = ensureDiskSpace(tmpRoot, 1024 * 1024, {
      availableBytes: () => 512 * 1024 * 1024,
    });
    assert.strictEqual(enough.ok, true);
    assert(enough.required > 1024 * 1024, '预检应包含安全余量');
    step('磁盘空间预检拒绝空间不足并保留安全余量');

    // 预检必须真正接在接收流程中，而不是只有孤立工具函数。
    const diskSource = path.join(tmpRoot, 'disk-precheck.txt');
    fs.writeFileSync(diskSource, 'disk precheck integration\n' + crypto.randomBytes(4096).toString('hex'));
    const previousAvailableBytes = b.availableBytes;
    b.availableBytes = () => 0;
    let diskSend;
    let diskTransferId;
    try {
      diskSend = a.sendFiles(peerOnA.key, [diskSource], '磁盘预检');
      assert(diskSend && !diskSend.blocked, diskSend && diskSend.error);
      const blockedBySpace = await waitFor(() => {
        const item = contexts.get(b).transfers.find(
          (t) => t.packetNo === diskSend.packetNo && t.status === 'waiting' && /磁盘空间不足/.test(t.error)
        );
        return item || null;
      }, 5000);
      diskTransferId = blockedBySpace.id;
      assert.strictEqual(blockedBySpace.resumeOffset, 0);
    } finally {
      b.availableBytes = previousAvailableBytes;
    }
    assert.strictEqual(b.acceptTransfer(diskTransferId), true);
    const diskDone = await waitFor(() => {
      const item = contexts.get(b).transfers.find(
        (t) => t.id === diskTransferId && t.status === 'done'
      );
      return item || null;
    }, 10000);
    assert.strictEqual(sha256(diskDone.path), sha256(diskSource));
    step('磁盘预检接入下载流程，空间恢复后可直接重试');

    // SecurityManager 层独立验证密文完整性、重放窗口和绑定上下文。
    const secLeft = new SecurityManager({ dataDir: path.join(tmpRoot, 'manager-left') });
    const secRight = new SecurityManager({ dataDir: path.join(tmpRoot, 'manager-right') });
    const secWrong = new SecurityManager({ dataDir: path.join(tmpRoot, 'manager-wrong') });
    await Promise.all([secLeft.ready, secRight.ready, secWrong.ready]);
    const rightForLeft = secLeft.observe('manager:right', secRight.advertisement());
    const leftForRight = secRight.observe('manager:left', secLeft.advertisement());
    const leftForWrong = secWrong.observe('manager:left', secLeft.advertisement());
    const attackPacketNo = 0x71234567;
    const attackCommand = P.CMD.SENDMSG | P.OPT.SEND_CHECK | P.OPT.UTF8;
    const sealed = secLeft.sealMessage(rightForLeft, attackPacketNo, attackCommand, {
      text: '安全上下文攻击测试',
      files: [],
    });
    const opened = secRight.openMessage(leftForRight, sealed.encrypted, {
      packetNo: attackPacketNo,
      command: attackCommand,
    });
    assert.strictEqual(opened.text, '安全上下文攻击测试');
    assert.throws(
      () => secRight.openMessage(leftForRight, { n: mutateB64Url(sealed.encrypted.n, 0), c: sealed.encrypted.c }, {
        packetNo: attackPacketNo,
        command: attackCommand,
      }),
      Error,
      '篡改 nonce 必须失败'
    );
    assert.throws(
      () => secRight.openMessage(leftForRight, { n: sealed.encrypted.n, c: mutateB64Url(sealed.encrypted.c, -1) }, {
        packetNo: attackPacketNo,
        command: attackCommand,
      }),
      Error,
      '篡改 ciphertext 必须失败'
    );
    assert.throws(
      () => secRight.openMessage(leftForRight, sealed.encrypted, {
        packetNo: attackPacketNo,
        command: attackCommand,
      }),
      Error,
      '重放必须失败'
    );
    assert.throws(
      () => secRight.openMessage(leftForRight, sealed.encrypted, {
        packetNo: (attackPacketNo + 1) >>> 0,
        command: attackCommand,
      }),
      Error,
      '错包号必须失败'
    );
    assert.throws(
      () => secRight.openMessage(leftForRight, sealed.encrypted, {
        packetNo: attackPacketNo,
        command: attackCommand ^ P.OPT.READ_CHECK,
      }),
      Error,
      '错命令必须失败'
    );
    assert.throws(
      () => secWrong.openMessage(leftForWrong, sealed.encrypted, {
        packetNo: attackPacketNo,
        command: attackCommand,
      }),
      Error,
      '错误接收密钥必须失败'
    );
    step('SecurityManager 篡改 nonce/ciphertext、重放、错包号/命令与错钥拦截');

    // P1-3：认证密文带时间戳，过期消息拒绝；旧客户端不带 ts 的消息继续兼容。
    const baseLeftContext = secLeft._baseContext.bind(secLeft);
    const expiryPacketNo = 0x71234570;
    secLeft._baseContext = (...args) => ({
      ...baseLeftContext(...args),
      ts: Date.now() - MAX_ENCRYPTED_MESSAGE_AGE_MS - 1000,
    });
    const expiredSealed = secLeft.sealMessage(rightForLeft, expiryPacketNo, attackCommand, {
      text: '过期密文',
      files: [],
    });
    try {
      assert.throws(
        () => secRight.openMessage(leftForRight, expiredSealed.encrypted, {
          packetNo: expiryPacketNo,
          command: attackCommand,
        }),
        /过期/,
        '超过时间窗口的密文必须拒绝'
      );
    } finally {
      secLeft._baseContext = (...args) => {
        const value = baseLeftContext(...args);
        delete value.ts;
        return value;
      };
    }
    const legacyNoTsPacketNo = (expiryPacketNo + 1) >>> 0;
    const legacyNoTsSealed = secLeft.sealMessage(rightForLeft, legacyNoTsPacketNo, attackCommand, {
      text: '旧客户端无时间戳',
      files: [],
    });
    const legacyNoTsOpened = secRight.openMessage(leftForRight, legacyNoTsSealed.encrypted, {
      packetNo: legacyNoTsPacketNo,
      command: attackCommand,
    });
    secLeft._baseContext = baseLeftContext;
    assert.strictEqual(legacyNoTsOpened.text, '旧客户端无时间戳');
    step('加密消息时间窗口拒绝过期密文，旧客户端无 ts 仍兼容');

    // 重放记录按 10 分钟窗口清理，并受每设备 8192 条硬上限保护。
    const replayRemote = { deviceId: 'R'.repeat(24) };
    const staleKey = `message:1:${'S'.repeat(24)}:stale`;
    const replayRecord = {
      set: new Set([staleKey]),
      order: [staleKey],
      times: new Map([[staleKey, Date.now() - REPLAY_WINDOW_MS - 1000]]),
    };
    secRight.replay.set(replayRemote.deviceId, replayRecord);
    secRight._replay(
      replayRemote,
      'message',
      { packetNo: 2, sessionId: 'T'.repeat(24) },
      'fresh'
    );
    assert(!replayRecord.set.has(staleKey), '超过重放窗口的记录应被清理');
    for (let i = 0; i < MAX_REPLAY_PER_DEVICE; i++) {
      const key = `message:${i + 10}:${'U'.repeat(24)}:n${i}`;
      replayRecord.set.add(key);
      replayRecord.order.push(key);
      replayRecord.times.set(key, Date.now());
    }
    secRight._replay(
      replayRemote,
      'message',
      { packetNo: 3, sessionId: 'V'.repeat(24) },
      'newest'
    );
    assert.strictEqual(
      replayRecord.order.length,
      MAX_REPLAY_PER_DEVICE,
      '每设备重放缓存不得超过硬上限'
    );
    step(`加密重放缓存按 ${REPLAY_WINDOW_MS / 60000} 分钟窗口清理并限制为 ${MAX_REPLAY_PER_DEVICE} 条`);

    // P1-5：文件请求安全上下文绑定续传偏移，offset=0 保持旧协议兼容。
    const fileSession = 'F'.repeat(24);
    const fileId = 0x1234;
    const originalPacketNo = 0x55667788;
    const requestPacketNo = 0x55667789;
    const fileCmd = P.CMD.GETFILEDATA | P.OPT.UTF8;
    const resumedRequest = secLeft.sealFileRequest(rightForLeft, requestPacketNo, fileCmd, {
      packetNo: originalPacketNo,
      fileId,
      sessionId: fileSession,
      offset: 32768,
    });
    secRight.openFileRequest(leftForRight, resumedRequest, {
      packetNo: requestPacketNo,
      command: fileCmd,
      originalPacketNo,
      fileId,
      sessionId: fileSession,
      offset: 32768,
    });
    assert.throws(
      () => secRight.openFileRequest(leftForRight, resumedRequest, {
        packetNo: requestPacketNo,
        command: fileCmd,
        originalPacketNo,
        fileId,
        sessionId: fileSession,
        offset: 0,
      }),
      /偏移/,
      '请求偏移被篡改时必须拒绝'
    );
    const zeroRequestNo = (requestPacketNo + 1) >>> 0;
    const zeroRequest = secLeft.sealFileRequest(rightForLeft, zeroRequestNo, fileCmd, {
      packetNo: originalPacketNo,
      fileId,
      sessionId: fileSession,
      offset: 0,
    });
    secRight.openFileRequest(leftForRight, zeroRequest, {
      packetNo: zeroRequestNo,
      command: fileCmd,
      originalPacketNo,
      fileId,
      sessionId: fileSession,
      offset: 0,
    });
    step('加密文件请求绑定续传偏移，offset=0 旧协议仍兼容');

    // 非零偏移使用独立的 secretstream 密钥域，相同文件不同偏移不能互相解密。
    const resumePlain = Buffer.from('resume-secret-stream-offset-test', 'utf8');
    const encryptor = secLeft.createFileEncryptor(rightForLeft, fileSession, fileId, 4096);
    const decryptor = secRight.createFileDecryptor(
      leftForRight,
      fileSession,
      fileId,
      encryptor.header,
      4096
    );
    const resumeFrame = encryptor.push(resumePlain, true);
    const openedFrame = decryptor.pull(resumeFrame);
    assert.strictEqual(openedFrame.tag, decryptor.finalTag);
    assert.deepStrictEqual(openedFrame.message, resumePlain);
    const wrongOffsetDecryptor = secRight.createFileDecryptor(
      leftForRight,
      fileSession,
      fileId,
      encryptor.header,
      0
    );
    assert.throws(
      () => wrongOffsetDecryptor.pull(resumeFrame),
      /认证失败/,
      '错误偏移的密钥流必须认证失败'
    );
    step('加密断点续传使用偏移域分离密钥，错误偏移无法解密');

    // P1-5 端到端：首轮传输在约 256 KiB 后断开，接收方保留 .part；
    // 再次接收时发送带有真实偏移的 GETFILEDATA，最终 SHA-256 必须一致。
    const resumeFile = path.join(tmpRoot, 'resume-e2e-1.5MiB.bin');
    fs.writeFileSync(resumeFile, crypto.randomBytes(1536 * 1024 + 123));
    const originalEncryptedServe = a._serveEncryptedFile;
    const observedResumeOffsets = [];
    let interruptedOnce = false;
    a._serveEncryptedFile = function (socket, shared, size, offset) {
      observedResumeOffsets.push(Math.max(0, Number(offset) || 0));
      if (!interruptedOnce) {
        interruptedOnce = true;
        const originalWrite = socket.write.bind(socket);
        let written = 0;
        socket.write = function (data, ...args) {
          written += Buffer.isBuffer(data) ? data.length : Buffer.byteLength(String(data));
          if (written > 256 * 1024) {
            try {
              socket.destroy();
            } catch (e) {
              // 连接可能已关闭
            }
            return false;
          }
          return originalWrite(data, ...args);
        };
      }
      return originalEncryptedServe.apply(this, arguments);
    };
    let resumeSend;
    let resumeTransferId;
    let stalledTransfer;
    try {
      resumeSend = a.sendFiles(peerOnA.key, [resumeFile], '断点续传测试');
      assert(resumeSend && !resumeSend.blocked, resumeSend && resumeSend.error);
      const msg = await waitFor(
        () => contexts.get(b).messages.find((m) => m.packetNo === resumeSend.packetNo),
        5000
      );
      assert.strictEqual(msg.encrypted, true);
      stalledTransfer = await waitFor(() => {
        const item = contexts.get(b).transfers.find(
          (t) =>
            t.packetNo === resumeSend.packetNo &&
            t.status === 'waiting' &&
            t.stalled &&
            t.resumeOffset > 0
        );
        return item || null;
      }, 15000);
      resumeTransferId = stalledTransfer.id;
      const live = b.transfers.get(resumeTransferId);
      assert(live && live.partialPath, '断点后应保留 .part 记录');
      assert(fs.existsSync(live.partialPath), '断点 .part 必须仍在磁盘上');
      assert.strictEqual(fs.statSync(live.partialPath).size, stalledTransfer.resumeOffset);
      assert(live.reservedPath && fs.existsSync(live.reservedPath), '目标名占位应继续保留');
      assert.strictEqual(fs.statSync(live.reservedPath).size, 0);

      assert.strictEqual(b.acceptTransfer(resumeTransferId), true);
      const done = await waitFor(() => {
        const item = contexts.get(b).transfers.find(
          (t) => t.id === resumeTransferId && t.status === 'done'
        );
        return item || null;
      }, 15000);
      assert(done.path && fs.existsSync(done.path));
      assert.strictEqual(sha256(done.path), sha256(resumeFile));
      assert(observedResumeOffsets.length >= 2, '续传应发起第二次文件请求');
      assert(observedResumeOffsets[0] === 0, '首轮请求偏移应为 0');
      assert(observedResumeOffsets[1] > 0, '续传请求偏移必须大于 0');
      assert(!fs.existsSync(live.partialPath), '完成后 .part 应被改名清理');
    } finally {
      a._serveEncryptedFile = originalEncryptedServe;
    }
    step('大文件加密传输中断后保留断点并按偏移续传完成');

    // 明文/旧客户端路径同样必须使用 offset，而不能只给加密路径做协议占位。
    const plainResumeFile = path.join(tmpRoot, 'resume-plain-1MiB.bin');
    fs.writeFileSync(plainResumeFile, crypto.randomBytes(1024 * 1024 + 77));
    const originalPlainServe = a._serveFile;
    const observedPlainOffsets = [];
    let plainInterruptedOnce = false;
    a._serveFile = function (socket, pkt, remote) {
      const request = P.parseGetFileDataExtra(pkt.text);
      observedPlainOffsets.push(request ? request.offset : -1);
      if (!plainInterruptedOnce) {
        plainInterruptedOnce = true;
        const originalWrite = socket.write.bind(socket);
        let written = 0;
        socket.write = function (data, ...args) {
          written += Buffer.isBuffer(data) ? data.length : Buffer.byteLength(String(data));
          if (written > 128 * 1024) {
            try {
              socket.destroy();
            } catch (e) {
              // 连接可能已关闭
            }
            return false;
          }
          return originalWrite(data, ...args);
        };
      }
      return originalPlainServe.apply(this, arguments);
    };
    let plainResumeTransferId;
    try {
      const plainSend = a.sendFiles(legacyOnA.key, [plainResumeFile], '明文断点续传测试');
      assert(plainSend && !plainSend.blocked, plainSend && plainSend.error);
      const plainMsg = await waitFor(
        () => contexts.get(c).messages.find((m) => m.packetNo === plainSend.packetNo),
        5000
      );
      assert.strictEqual(plainMsg.encrypted, false);
      const stalled = await waitFor(() => {
        const item = contexts.get(c).transfers.find(
          (t) =>
            t.packetNo === plainSend.packetNo &&
            t.status === 'waiting' &&
            t.stalled &&
            t.resumeOffset > 0
        );
        return item || null;
      }, 15000);
      plainResumeTransferId = stalled.id;
      const live = c.transfers.get(plainResumeTransferId);
      assert(live && live.partialPath && fs.existsSync(live.partialPath));
      assert.strictEqual(fs.statSync(live.partialPath).size, stalled.resumeOffset);
      assert.strictEqual(c.acceptTransfer(plainResumeTransferId), true);
      const done = await waitFor(() => {
        const item = contexts.get(c).transfers.find(
          (t) => t.id === plainResumeTransferId && t.status === 'done'
        );
        return item || null;
      }, 15000);
      assert.strictEqual(sha256(done.path), sha256(plainResumeFile));
      assert(observedPlainOffsets.length >= 2);
      assert(observedPlainOffsets[0] === 0);
      assert(observedPlainOffsets[1] > 0);
      assert(!fs.existsSync(live.partialPath));
    } finally {
      a._serveFile = originalPlainServe;
    }
    step('明文大文件传输中断后按 offset 续传完成');

    // 大文件附件：加密消息里的 size 是 JSON 数字，不受 IPMsg 明文 32 位大小字段限制。
    const bigPacketNo = 0x71234568;
    const bigSize = 6 * 1024 * 1024 * 1024;
    const bigSealed = secLeft.sealMessage(rightForLeft, bigPacketNo, attackCommand, {
      text: '大文件附件',
      files: [{ id: 7, name: '超大文件.bin', size: bigSize, mtime: Math.floor(Date.now() / 1000), attr: 1 }],
    });
    const bigOpened = secRight.openMessage(leftForRight, bigSealed.encrypted, {
      packetNo: bigPacketNo,
      command: attackCommand,
    });
    assert.strictEqual(bigOpened.files[0].size, bigSize);
    const hugePacketNo = (bigPacketNo + 1) >>> 0;
    const hugeSealed = secLeft.sealMessage(rightForLeft, hugePacketNo, attackCommand, {
      text: '',
      files: [{ id: 8, name: 'x.bin', size: 2 * 1024 * 1024 * 1024 * 1024, mtime: Math.floor(Date.now() / 1000), attr: 1 }],
    });
    assert.throws(
      () =>
        secRight.openMessage(leftForRight, hugeSealed.encrypted, {
          packetNo: hugePacketNo,
          command: attackCommand,
        }),
      /附件大小/,
      '超过上限的附件必须拒绝'
    );
    step('6GiB 附件通过加密消息校验，超过上限的附件被拒绝');

    // 明文文件列表必须保留完整大小，不能被 32 位截断（11GB 截断后会变成 2.75GB）
    const hugeSize = 11 * 1024 * 1024 * 1024 + 987654;
    const wireFiles = P.buildFileList([
      { id: 9, name: 'huge.iso', size: hugeSize, mtime: 1, attr: 1 },
    ]);
    const parsedFiles = P.parseFileList(wireFiles);
    assert.strictEqual(parsedFiles[0].size, hugeSize);
    step('明文文件列表保留超过 4GB 的完整大小');

    // 大文件「本次不加密」：带 QX1 标记的明文可被加密联系人接收；下一次发送必须恢复加密。
    const onceFile = path.join(tmpRoot, 'plain-once.bin');
    fs.writeFileSync(onceFile, crypto.randomBytes(4096));
    const onceSent = await fileRoundTrip(a, b, peerOnA.key, [onceFile], '本次不加密', {
      plainOnce: true,
    });
    assert.strictEqual(onceSent.sent.encrypted, false);
    assert.strictEqual(onceSent.sent.securityState, 'plain-once');
    assert.strictEqual(onceSent.pkt.plaintextOnce, true);
    assert(!onceSent.pkt.encrypted, '本次不加密的报文不应携带加密载荷');
    assert.strictEqual(onceSent.message.encrypted, false);
    assert.strictEqual(onceSent.message.securityState, 'plain-once');
    assert.strictEqual(fs.readFileSync(onceSent.transfers[0].path).length, 4096);
    const nextSend = a.sendFiles(peerOnA.key, [onceFile], '下一次照常加密');
    assert.strictEqual(nextSend.encrypted, true, '不加密选择不能影响后续传输');
    assert.strictEqual(nextSend.securityState, 'default');
    await waitFor(
      () => contexts.get(b).messages.some((m) => m.packetNo === nextSend.packetNo),
      5000
    );
    await waitFor(
      () =>
        contexts.get(b).transfers.filter((t) => t.packetNo === nextSend.packetNo && t.status === 'done')
          .length === 1,
      10000
    );
    step('大文件本次不加密仅对当次生效，QX1 明文可接收且下次恢复加密');

    // 接收方必须知道“本次不加密”是对方为大文件传输效率而选择的，并说明原因
    const plainRendererSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/renderer.js'),
      'utf8'
    );
    assert(
      /明文·对方本次未加密/.test(plainRendererSource),
      '接收方缺少“对方本次未加密”的提示'
    );
    assert(
      /因文件较大，为提高传输效率，发送方选择了本次不加密/.test(plainRendererSource),
      '接收方缺少未加密原因说明'
    );
    assert(
      /明文·本次未加密/.test(plainRendererSource),
      '发送方缺少“本次未加密”的提示'
    );
    assert(/file-plain-note/.test(plainRendererSource), '文件卡缺少本次未加密的可见说明');
    const plainStylesSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/styles.css'),
      'utf8'
    );
    assert(/\.file-plain-note \{/.test(plainStylesSource), '缺少本次未加密说明的样式');
    assert(
      /:root\[data-colorscheme="dark"\] \.file-plain-note/.test(plainStylesSource),
      '缺少深色模式的本次未加密说明样式'
    );
    step('接收方明确告知“因文件较大，为提高传输效率，发送方选择了本次不加密”');

    // 网络层重放同一原始 UDP，以及携带合法能力广告的明文降级，都不能产生消息或 RECVMSG。
    const replayMessageCount = contexts.get(b).messages.length;
    const replayAckCount = contexts.get(a).acks.length;
    b.rate.clear();
    b._handleUdp(encryptedTextAB.raw, { address: '127.0.0.1', port: a.port, size: encryptedTextAB.raw.length });
    await delay(100);
    assert.strictEqual(contexts.get(b).messages.length, replayMessageCount);
    assert.strictEqual(contexts.get(a).acks.length, replayAckCount);
    const replayReceipts = contexts.get(b).wire.filter((item) => {
      const pkt = P.parsePacket(item.buf);
      return pkt && pkt.mode === P.CMD.RECVMSG && pkt.text === String(encryptedTextAB.sent.packetNo);
    }).length;
    assert.strictEqual(replayReceipts, 1, '重放不应重复回执');
    assert(contexts.get(b).securityEvents.some((e) => e.state === 'authentication-failed'));

    const downgradeNo = 0x62345678;
    const downgradeRaw = P.buildPacket({
      packetNo: downgradeNo,
      userName: a.accountName,
      hostName: a.userName,
      command: P.CMD.SENDMSG | P.OPT.SEND_CHECK | P.OPT.UTF8,
      extra: '明文降级绝不能显示',
      ext: P.buildSecurityExt(a.security.advertisement()),
      app: 'qiuhong',
      encodingUtf8: true,
    });
    b.rate.clear();
    b._handleUdp(downgradeRaw, { address: '127.0.0.1', port: a.port, size: downgradeRaw.length });
    await delay(100);
    assert(!contexts.get(b).messages.some((m) => m.packetNo === downgradeNo));
    assert(!contexts.get(a).acks.some((ack) => ack.packetNo === downgradeNo));
    assert(!contexts.get(b).wire.some((item) => {
      const pkt = P.parsePacket(item.buf);
      return pkt && pkt.mode === P.CMD.RECVMSG && pkt.text === String(downgradeNo);
    }));
    assert(contexts.get(b).securityEvents.some((e) => e.state === 'plaintext-downgrade'));
    step('网络层加密重放与明文降级不产生消息或 RECVMSG');

    // 对端从秋鸿换成内网通：不再声明加密能力，未配对时必须按明文通信，不能阻断
    const nwtNo = 0x62345679;
    const nwtRaw = P.buildPacket({
      packetNo: nwtNo,
      userName: a.accountName,
      hostName: a.userName,
      command: P.CMD.SENDMSG | P.OPT.SEND_CHECK | P.OPT.UTF8,
      extra: '切换到内网通后的明文消息',
      app: 'nwt',
      encodingUtf8: true,
    });
    b.rate.clear();
    b._handleUdp(nwtRaw, { address: '127.0.0.1', port: a.port, size: nwtRaw.length });
    const nwtMessage = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === nwtNo),
      3000
    );
    assert.strictEqual(nwtMessage.encrypted, false);
    assert.strictEqual(nwtMessage.securityState, 'plain');
    const nwtSidePeer = b.peers.get(peerKeyFor(a, b));
    assert.strictEqual(nwtSidePeer.security.enabled, false);
    assert.strictEqual(nwtSidePeer.security.state, 'plain');
    assert.strictEqual(nwtSidePeer.security.allowPlain, true);
    assert(!contexts.get(b).securityEvents.some((e) => e.state === 'capability-revoked'));
    // 换回秋鸿后应自动恢复默认加密
    const restore = a.sendText(peerOnA.key, '换回秋鸿后恢复加密');
    await waitFor(
      () => contexts.get(b).messages.some((m) => m.packetNo === restore.packetNo),
      5000
    );
    const restoredPeer = b.peers.get(peerKeyFor(a, b));
    assert.strictEqual(restoredPeer.security.enabled, true);
    assert.strictEqual(restoredPeer.security.state, 'default');
    step('对端切换为非秋鸿客户端自动降级明文，换回秋鸿自动恢复加密');

    assert.notStrictEqual(a.security.identityFile, b.security.identityFile);
    assert.notStrictEqual(a.security.identity.deviceId, b.security.identity.deviceId);
    assert.strictEqual(peerOnA.security.state, 'default');
    assert.strictEqual(peerOnA.security.enabled, true);
    assert.strictEqual(peerOnA.security.paired, false);
    assert.strictEqual(peerOnA.security.pairing, null);
    step('首次通信自动交换默认指纹并启用加密，无需人工确认');

    // 一端取消配对：对端应收到取消通知、清除会话，并提示“对方已取消配对”
    a.beginPairing('127.0.0.1:25002');
    await waitFor(
      () => contexts.get(b).pairings.some((e) => e.type === 'request'),
      4000
    );
    assert(a.cancelPairing('127.0.0.1:25002').ok);
    await waitFor(
      () => contexts.get(b).pairings.some((e) => e.type === 'cancelled-remote'),
      4000
    );
    assert.strictEqual(b.peers.get('127.0.0.1:25001').security.pairing, null);
    assert.strictEqual(a.peers.get('127.0.0.1:25002').security.pairing, null);
    assert.strictEqual(b.security.observe('127.0.0.1:25001', a.security.advertisement()).state, 'default');
    step('一端取消配对后对端同步取消并提示');

    // macOS 不再使用系统钥匙串：旧版受保护私钥读取一次后自动迁移为 0600 本地文件
    const migrateDir = path.join(tmpRoot, 'migrate');
    const legacy = new SecurityManager({
      dataDir: migrateDir,
      protect: (value) => Buffer.from(`p:${value}`).toString('base64'),
      unprotect: (value) => Buffer.from(value, 'base64').toString().slice(2),
    });
    await legacy.ready;
    const legacyDeviceId = legacy.identity.deviceId;
    assert.strictEqual(legacy.identity.privateKeyProtected, true);
    const migrated = new SecurityManager({
      dataDir: migrateDir,
      unprotect: (value) => Buffer.from(value, 'base64').toString().slice(2),
    });
    await migrated.ready;
    assert.strictEqual(migrated.identity.deviceId, legacyDeviceId);
    assert.strictEqual(migrated.identity.privateKeyProtected, false);
    const migratedRaw = JSON.parse(
      fs.readFileSync(path.join(migrateDir, 'security-identity.json'), 'utf8')
    );
    assert.strictEqual(migratedRaw.secret.p, false);
    // 迁移后再次启动不再需要任何系统密钥库授权
    const afterMigrate = new SecurityManager({ dataDir: migrateDir });
    await afterMigrate.ready;
    assert.strictEqual(afterMigrate.identity.deviceId, legacyDeviceId);
    step('旧版受保护私钥自动迁移为本地文件，不再触发系统授权');

    // 手动存入系统钥匙串：写入并校验成功后才覆盖本地明文，失败必须保留原文件
    const manualDir = path.join(tmpRoot, 'manual-protect');
    const manual = new SecurityManager({
      dataDir: manualDir,
      unprotect: (value) => Buffer.from(value, 'base64').toString().slice(2),
    });
    await manual.ready;
    const manualDeviceId = manual.identity.deviceId;
    const protectResult = manual.protectIdentityWith((value) =>
      Buffer.from(`p:${value}`).toString('base64')
    );
    assert(protectResult.ok);
    assert.strictEqual(manual.identity.privateKeyProtected, true);
    const manualRaw = JSON.parse(
      fs.readFileSync(path.join(manualDir, 'security-identity.json'), 'utf8')
    );
    assert.strictEqual(manualRaw.secret.p, true);
    assert.strictEqual(manualRaw.secret.m, 'manual');
    const reloadManual = new SecurityManager({
      dataDir: manualDir,
      unprotect: (value) => Buffer.from(value, 'base64').toString().slice(2),
    });
    await reloadManual.ready;
    assert.strictEqual(reloadManual.identity.deviceId, manualDeviceId);
    assert.strictEqual(reloadManual.identity.privateKeyProtected, true);

    const failDir = path.join(tmpRoot, 'manual-protect-fail');
    const failManual = new SecurityManager({ dataDir: failDir });
    await failManual.ready;
    const failResult = failManual.protectIdentityWith(() => {
      throw new Error('钥匙串拒绝');
    });
    assert.strictEqual(failResult.ok, false);
    const failRaw = JSON.parse(fs.readFileSync(path.join(failDir, 'security-identity.json'), 'utf8'));
    assert.strictEqual(failRaw.secret.p, false);
    assert.strictEqual(failManual.identity.privateKeyProtected, false);
    step('手动存入钥匙串成功后本地明文被替换，失败时保留原私钥');

    // 撤销钥匙串保护：私钥改回本地文件后，重新启动不再需要任何系统授权。
    const unprotectDir = path.join(tmpRoot, 'manual-unprotect');
    const unprotectSec = new SecurityManager({
      dataDir: unprotectDir,
      unprotect: (value) => Buffer.from(value, 'base64').toString().slice(2),
    });
    await unprotectSec.ready;
    const unprotectDeviceId = unprotectSec.identity.deviceId;
    assert(
      unprotectSec.protectIdentityWith((value) => Buffer.from('p:' + value).toString('base64')).ok
    );
    assert.strictEqual(unprotectSec.identity.privateKeyProtected, true);
    const revertResult = unprotectSec.unprotectIdentityWith((value) =>
      Buffer.from(value, 'base64').toString().slice(2)
    );
    assert.strictEqual(revertResult.ok, true);
    assert.strictEqual(unprotectSec.identity.privateKeyProtected, false);
    const revertedRaw = JSON.parse(
      fs.readFileSync(path.join(unprotectDir, 'security-identity.json'), 'utf8')
    );
    assert.strictEqual(revertedRaw.secret.p, false, '撤销后不应再标记为受保护');
    assert.strictEqual(revertedRaw.deviceId, unprotectDeviceId, '撤销不能改变设备身份');
    // 撤销后重新启动：不提供任何解密回调也必须能正常加载，说明不会再访问系统钥匙串
    const afterRevert = new SecurityManager({ dataDir: unprotectDir });
    await afterRevert.ready;
    assert.strictEqual(afterRevert.identity.deviceId, unprotectDeviceId);
    assert.strictEqual(afterRevert.identity.privateKeyProtected, false);
    // 对本来就未受保护的实例执行撤销应直接返回 already，不能报错
    const noop = await afterRevert.unprotectIdentityWith(() => '');
    assert.strictEqual(noop.ok, true);
    assert.strictEqual(noop.already, true);
    step('撤销钥匙串保护后私钥回到本地文件，启动不再需要系统授权');

    // 打开设置等只读路径不得触碰系统钥匙串：Electron 在 macOS 上探活 safeStorage 会弹密码框。
    const keychainMainSource = fs.readFileSync(
      path.join(__dirname, '../src/main/main.js'),
      'utf8'
    );
    const securityGetHandler = keychainMainSource.match(
      /ipcMain\.handle\('security:get'[\s\S]*?\n  \}\);/
    );
    assert(securityGetHandler, '未找到 security:get 处理器');
    assert(
      !/safeStorage\.[A-Za-z]/.test(securityGetHandler[0]),
      'security:get 只读路径不得调用 safeStorage，否则打开设置就会弹钥匙串密码框'
    );
    const protectHandler = keychainMainSource.match(
      /ipcMain\.handle\('security:protectIdentity'[\s\S]*?\n  \}\);/
    );
    assert(
      protectHandler && /safeStorage\.[A-Za-z]/.test(protectHandler[0]),
      '只有点击存入按钮才允许访问钥匙串'
    );
    // 平台守卫函数必须先于 safeStorage 调用短路掉 macOS
    const guardFn = keychainMainSource.match(
      /function getWindowsSystemProtection\(\)[\s\S]*?\n  \}/
    );
    assert(guardFn, '未找到系统加密探活守卫函数');
    const guardBody = guardFn[0];
    const darwinGuardAt = guardBody.indexOf("process.platform === 'darwin'");
    const safeStorageAt = guardBody.search(/safeStorage\.[A-Za-z]/);
    assert(darwinGuardAt >= 0, '探活函数缺少 macOS 平台守卫');
    assert(
      safeStorageAt < 0 || darwinGuardAt < safeStorageAt,
      'macOS 必须在调用 safeStorage 之前就返回'
    );
    assert(
      /ipcMain\.handle\('security:unprotectIdentity'/.test(keychainMainSource),
      '缺少撤销钥匙串保护的入口'
    );
    const keychainRendererSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/renderer.js'),
      'utf8'
    );
    assert(/bridge\.unprotectIdentity\(\)/.test(keychainRendererSource));
    const keychainHtml = fs.readFileSync(
      path.join(__dirname, '../src/renderer/index.html'),
      'utf8'
    );
    assert(/id="unprotectKeyBtn"/.test(keychainHtml));
    step('只读设置路径不再触发系统钥匙串，钥匙串仅在显式点击时访问');

    // 私密配对：临时密钥协商出同一确认码，双方都确认后才生效。
    const secA = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-a') });
    const secB = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-b') });
    await Promise.all([secA.ready, secB.ready]);
    const adA = secA.advertisement();
    const adB = secB.advertisement();
    assert.strictEqual(secA.observe('pair:b', adB).state, 'default');
    assert.strictEqual(secB.observe('pair:a', adA).state, 'default');
    const pairReq = secA.beginPairing('pair:b', { deviceId: adB.d, publicKey: adB.k });
    const pairAck = secB.handlePairing('pair:a', { deviceId: adA.d, publicKey: adA.k }, pairReq);
    assert(pairAck && pairAck.reply && pairAck.reply.t === 'ack');
    const codeB = pairAck.session.code;
    const ackAtA = secA.handlePairing('pair:b', { deviceId: adB.d, publicKey: adB.k }, pairAck.reply);
    assert(ackAtA && ackAtA.session.code === codeB);
    assert(/^\d{3} \d{3}$/.test(codeB), '确认码必须是 6 位短码');
    assert(codeB !== secA.pairingInfo('pair:b').fingerprint);
    step('配对确认码双方一致、不暴露私密指纹且无需展示原始指纹');

    // 篡改临时公钥（中间人）会让双方确认码不同。
    const secM = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-m') });
    const secN = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-n') });
    await Promise.all([secM.ready, secN.ready]);
    const adM = secM.advertisement();
    const adN = secN.advertisement();
    secM.observe('pair:n', adN);
    secN.observe('pair:m', adM);
    const mitmReq = secM.beginPairing('pair:n', { deviceId: adN.d, publicKey: adN.k });
    const mitmAck = secN.handlePairing('pair:m', { deviceId: adM.d, publicKey: adM.k }, mitmReq);
    const other = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-o') });
    await other.ready;
    const fakeAck = { ...mitmAck.reply, k: other.advertisement().k };
    const mitmSeen = secM.handlePairing('pair:n', { deviceId: adN.d, publicKey: adN.k }, fakeAck);
    assert(mitmSeen && mitmSeen.session.code !== mitmAck.session.code);
    step('中间人替换配对公钥导致确认码不一致');

    // 错误 HMAC 的确认包必须被拒绝，不能仅凭对端声明完成配对。
    const forgedConfirm = { t: 'confirm', d: adA.d, n: ackAtA.session.nonce, a: 'AAAAAAAAAAAAAAAAAAAAAA' };
    assert.strictEqual(secA.handlePairing('pair:b', { deviceId: adB.d, publicKey: adB.k }, forgedConfirm), null);
    step('伪造配对确认包被拒绝');

    // 取消通知必须匹配当前会话 nonce，过期取消不能清掉新会话。
    const secP = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-p') });
    const secQ = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-q') });
    await Promise.all([secP.ready, secQ.ready]);
    const adP = secP.advertisement();
    const adQ = secQ.advertisement();
    secP.observe('pair:q', adQ);
    secQ.observe('pair:p', adP);
    const pReq = secP.beginPairing('pair:q', { deviceId: adQ.d, publicKey: adQ.k });
    const qAck = secQ.handlePairing('pair:p', { deviceId: adP.d, publicKey: adP.k }, pReq);
    assert(qAck && qAck.reply && secQ.pairingInfo('pair:p'));
    const pCancel = secP.pairingCancel('pair:q');
    assert(pCancel && pCancel.t === 'cancel' && pCancel.n === pReq.n);
    assert.strictEqual(secP.pairingInfo('pair:q'), null);
    const qCancel = secQ.handlePairing('pair:p', { deviceId: adP.d, publicKey: adP.k }, pCancel);
    assert(qCancel && qCancel.cancelled);
    assert.strictEqual(secQ.pairingInfo('pair:p'), null);
    // 新的配对会话不能被之前的取消包误清
    const pReq2 = secP.beginPairing('pair:q', { deviceId: adQ.d, publicKey: adQ.k });
    const qAck2 = secQ.handlePairing('pair:p', { deviceId: adP.d, publicKey: adP.k }, pReq2);
    assert(qAck2 && qAck2.reply);
    assert.strictEqual(
      secQ.handlePairing('pair:p', { deviceId: adP.d, publicKey: adP.k }, pCancel),
      null
    );
    assert(secQ.pairingInfo('pair:p'), '过期取消不能清除新会话');
    secP.pairingCancel('pair:q');
    secQ.handlePairing('pair:p', { deviceId: adP.d, publicKey: adP.k }, {
      t: 'cancel',
      d: adP.d,
      n: pReq2.n,
    });
    step('配对取消通知清除对端会话且过期取消被忽略');

    const confirmA = secA.pairingConfirm('pair:b');
    assert(confirmA && confirmA.t === 'confirm');
    const bAfterA = secB.handlePairing('pair:a', { deviceId: adA.d, publicKey: adA.k }, confirmA);
    assert(bAfterA && !bAfterA.activated, '仅一方确认时不得生效');
    assert.strictEqual(secB.observe('pair:a', adA).state, 'default');
    const confirmB = secB.pairingConfirm('pair:a');
    assert.strictEqual(secB.observe('pair:a', adA).state, 'paired');
    const aAfterB = secA.handlePairing('pair:b', { deviceId: adB.d, publicKey: adB.k }, confirmB);
    assert(aAfterB && aAfterB.activated);
    assert.strictEqual(secA.observe('pair:b', adB).state, 'paired');
    step('双方确认后私密配对才生效');
    assert.strictEqual(secA.pairingCancel('pair:b'), null, '已生效的配对不允许再发取消通知');

    // 已配对后对方更换设备身份：通信阻止，并持续提示直到重新配对。
    const secB2 = new SecurityManager({ dataDir: path.join(tmpRoot, 'pair-b2') });
    await secB2.ready;
    const adB2 = secB2.advertisement();
    const changedA = secA.observe('pair:b', adB2);
    assert.strictEqual(changedA.state, 'key-changed-blocked');
    assert.strictEqual(changedA.enabled, false);
    assert.strictEqual(changedA.allowPlain, false);
    assert.strictEqual(changedA.requiresPairing, true);
    assert.strictEqual(secA.ignoreChange('pair:b', remoteInfo(secB2)), null);
    assert.strictEqual(secA.observe('pair:b', adB2).state, 'key-changed-blocked');
    step('私密配对后指纹变更完全阻断通信，且不允许忽略变更');

    // 已配对双方，其中一方密钥变更后：双方提示必须与各自所处的位置一致。
    // 未变更方 = 检测到对方密钥变了，因此是本方拒绝通信；
    // 变更方   = 我方密钥变了，因此是对端拒绝通信。
    const kcDirA = path.join(tmpRoot, 'kc-a');
    const kcDirB = path.join(tmpRoot, 'kc-b');
    const kcA = new SecurityManager({ dataDir: kcDirA });
    const kcB = new SecurityManager({ dataDir: kcDirB });
    await Promise.all([kcA.ready, kcB.ready]);
    const kcAd = kcA.advertisement();
    const kcBd = kcB.advertisement();
    kcA.observe('kc:b', kcBd);
    kcB.observe('kc:a', kcAd);
    const kcReq = kcA.beginPairing('kc:b', { deviceId: kcBd.d, publicKey: kcBd.k });
    const kcAck = kcB.handlePairing('kc:a', { deviceId: kcAd.d, publicKey: kcAd.k }, kcReq);
    assert(kcAck && kcAck.reply);
    kcA.handlePairing('kc:b', { deviceId: kcBd.d, publicKey: kcBd.k }, kcAck.reply);
    const kcConfirmA = kcA.pairingConfirm('kc:b');
    const kcConfirmB = kcB.pairingConfirm('kc:a');
    kcB.handlePairing('kc:a', { deviceId: kcAd.d, publicKey: kcAd.k }, kcConfirmA);
    kcA.handlePairing('kc:b', { deviceId: kcBd.d, publicKey: kcBd.k }, kcConfirmB);
    assert.strictEqual(kcA.observe('kc:b', kcBd).state, 'paired', '双方应已完成私密配对');
    assert.strictEqual(kcB.observe('kc:a', kcAd).state, 'paired');
    // 模拟变更方重装：身份文件损坏后重建，信任记录保留但密钥已变
    fs.writeFileSync(path.join(kcDirB, 'security-identity.json'), '{broken', 'utf8');
    const kcB2 = new SecurityManager({ dataDir: kcDirB });
    await kcB2.ready;
    assert.strictEqual(kcB2.recoveredIdentity, true);
    const kcBd2 = kcB2.advertisement();
    assert.notStrictEqual(kcBd2.d, kcBd.d, '重建后设备身份必须变化');
    // 未变更方：检测到对方密钥变更，本方拒绝通信
    const kcAView = kcA.observe('kc:b', kcBd2);
    assert.strictEqual(kcAView.state, 'key-changed-blocked');
    assert.strictEqual(kcAView.enabled, false);
    assert.strictEqual(kcAView.changedSide, false, '未变更方不能被标记为变更方');
    assert.strictEqual(kcAView.peerChanged, true);
    assert.strictEqual(kcAView.blockedReason, '对端安全状态已变化，需与对方重新配对才能恢复。');
    // 未变更方把变更通知发给变更方
    const kcNotice = kcA.changeNotice('kc:b', remoteInfo(kcB2));
    assert(kcNotice && kcNotice.t === 'notice');
    // 变更方：因我方安全状态变化被对端拒绝通信
    const kcBView = kcB2.handleNotice('kc:a', remoteInfo(kcA), kcNotice);
    assert(kcBView);
    assert.strictEqual(kcBView.state, 'key-changed-blocked');
    assert.strictEqual(kcBView.enabled, false);
    assert.strictEqual(kcBView.changedSide, true, '变更方必须被标记为变更方');
    assert.strictEqual(kcBView.peerChanged, false);
    assert.strictEqual(kcBView.blockedReason, '因我方安全状态变化，对端拒绝通信，需与对方重新配对才能恢复。');
    // 发送被阻止时的文案必须与位置一致
    assert.strictEqual(
      blockedSendReason(kcAView),
      '对端安全状态已变化，需与对方重新配对才能恢复。'
    );
    assert.strictEqual(
      blockedSendReason(kcBView),
      '因我方安全状态变化，对端拒绝通信，需与对方重新配对才能恢复。'
    );
    // 其他被阻止状态不能误用配对文案
    assert(
      !/重新配对/.test(blockedSendReason({ state: 'capability-revoked', enabled: false })),
      '非密钥变更的阻止状态不应提示重新配对'
    );
    // 界面文案同样要能区分两侧
    const kcRendererSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/renderer.js'),
      'utf8'
    );
    assert(/我方密钥变更·需重新配对/.test(kcRendererSource), '缺少变更方的界面文案');
    assert(/对方密钥变更·需重新配对/.test(kcRendererSource), '缺少未变更方的界面文案');
    assert(/sec\.blockedReason/.test(kcRendererSource), '界面应使用主进程给出的统一文案');
    // 两侧的完整提示语由主进程统一给出（单一来源），界面直接使用
    const kcSecuritySource = fs.readFileSync(
      path.join(__dirname, '../src/main/ipmsg/security.js'),
      'utf8'
    );
    assert(
      /BLOCK_REASON_PEER_CHANGED = '对端安全状态已变化，需与对方重新配对才能恢复。'/.test(
        kcSecuritySource
      ),
      '未变更方提示语不正确'
    );
    assert(
      /BLOCK_REASON_LOCAL_CHANGED = '因我方安全状态变化，对端拒绝通信，需与对方重新配对才能恢复。'/.test(
        kcSecuritySource
      ),
      '变更方提示语不正确'
    );
    step('已配对双方密钥变更后，未变更方与变更方的提示各自准确');

    // 重新配对即生成新的私密指纹并重新确认，完成后恢复加密。
    secB2.observe('pair:a', adA);
    const repReq = secA.beginPairing('pair:b', { deviceId: adB2.d, publicKey: adB2.k });
    secB2.pairingCancel('pair:a');
    const repAck = secB2.handlePairing('pair:a', { deviceId: adA.d, publicKey: adA.k }, repReq);
    assert(repAck && repAck.reply);
    const repAckAtA = secA.handlePairing('pair:b', { deviceId: adB2.d, publicKey: adB2.k }, repAck.reply);
    assert(repAckAtA && repAckAtA.session.code === repAck.session.code);
    const repConfirmA = secA.pairingConfirm('pair:b');
    secB2.handlePairing('pair:a', { deviceId: adA.d, publicKey: adA.k }, repConfirmA);
    const repConfirmB = secB2.pairingConfirm('pair:a');
    secA.handlePairing('pair:b', { deviceId: adB2.d, publicKey: adB2.k }, repConfirmB);
    const repAState = secA.observe('pair:b', adB2);
    assert.strictEqual(repAState.state, 'paired');
    assert.strictEqual(repAState.enabled, true);
    assert.strictEqual(repAState.requiresPairing, false);
    step('重新配对生成新私密指纹并恢复加密');

    // 未配对联系人指纹变更：自动降级明文，观察方可忽略变更或手动配对。
    const secC = new SecurityManager({ dataDir: path.join(tmpRoot, 'change-c') });
    const secD = new SecurityManager({ dataDir: path.join(tmpRoot, 'change-d') });
    await Promise.all([secC.ready, secD.ready]);
    const adC = secC.advertisement();
    const adD = secD.advertisement();
    assert.strictEqual(secC.observe('pair:c', adD).state, 'default');
    assert.strictEqual(secD.observe('pair:c', adC).state, 'default');
    const secD2 = new SecurityManager({ dataDir: path.join(tmpRoot, 'change-d2') });
    await secD2.ready;
    const adD2 = secD2.advertisement();
    const changedC = secC.observe('pair:c', adD2);
    assert.strictEqual(changedC.state, 'key-changed');
    assert.strictEqual(changedC.enabled, false);
    assert.strictEqual(changedC.allowPlain, true);
    assert.strictEqual(changedC.canIgnore, true);
    assert.strictEqual(changedC.changedSide, false);
    step('未配对指纹变更自动降级明文并允许忽略或重新配对');

    const ignoredC = secC.ignoreChange('pair:c', remoteInfo(secD2));
    assert(ignoredC);
    assert.strictEqual(ignoredC.state, 'default');
    assert.strictEqual(ignoredC.enabled, true);
    assert.strictEqual(ignoredC.allowPlain, false);
    assert.strictEqual(secC.observe('pair:c', adD2).state, 'default');
    step('未配对联系人忽略变更后恢复默认加密');

    // 变更通知：观察方告知变更方，变更方只能手动配对；忽略后双方恢复默认加密。
    const secE = new SecurityManager({ dataDir: path.join(tmpRoot, 'notice-e') });
    const secF = new SecurityManager({ dataDir: path.join(tmpRoot, 'notice-f') });
    await Promise.all([secE.ready, secF.ready]);
    const adE = secE.advertisement();
    const adF = secF.advertisement();
    secE.observe('pair:e', adF);
    secF.observe('pair:e', adE);
    const secF2 = new SecurityManager({ dataDir: path.join(tmpRoot, 'notice-f2') });
    await secF2.ready;
    const adF2 = secF2.advertisement();
    secF2.observe('pair:e', adE);
    assert.strictEqual(secE.observe('pair:e', adF2).state, 'key-changed');
    const changeNotice = secE.changeNotice('pair:e', remoteInfo(secF2));
    assert(changeNotice && changeNotice.t === 'notice');
    assert.strictEqual(secE.changeNotice('pair:e', remoteInfo(secF2)), null, '变更通知需节流');
    const tamperedNotice = { ...changeNotice, x: mutateB64Url(changeNotice.x, -1) };
    assert.strictEqual(secF2.handleNotice('pair:e', remoteInfo(secE), tamperedNotice), null);
    const localF = secF2.handleNotice('pair:e', remoteInfo(secE), changeNotice);
    assert(localF);
    assert.strictEqual(localF.state, 'key-changed-local');
    assert.strictEqual(localF.enabled, false);
    assert.strictEqual(localF.allowPlain, true);
    assert.strictEqual(localF.changedSide, true);
    assert.strictEqual(localF.canIgnore, false);
    assert.strictEqual(secF2.ignoreChange('pair:e', remoteInfo(secE)), null, '变更方不能忽略变更');
    step('指纹变更方收到认证通知后降级明文且只能手动配对');

    const ignoredE = secE.ignoreChange('pair:e', remoteInfo(secF2));
    assert(ignoredE && ignoredE.state === 'default');
    const ignoreNotice = secE.ignoreNotice('pair:e', remoteInfo(secF2));
    assert(ignoreNotice && ignoreNotice.t === 'notice');
    assert.strictEqual(secE.ignoreNotice('pair:e', remoteInfo(secF2)), null, '忽略通知需节流');
    const restoredF = secF2.handleNotice('pair:e', remoteInfo(secE), ignoreNotice);
    assert(restoredF);
    assert.strictEqual(restoredF.state, 'default');
    assert.strictEqual(restoredF.enabled, true);
    secE.confirmIgnore('pair:e');
    assert.strictEqual(secE.ignoreNotice('pair:e', remoteInfo(secF2)), null, '对端已确认后不再重发');
    step('忽略变更通知让变更方恢复默认加密');

    const trustRevoked = new SecurityManager({ dataDir: path.join(tmpRoot, 'trust-revoked') });
    await trustRevoked.ready;
    const rightAd = secRight.advertisement();
    trustRevoked.observe('route:revoked', rightAd);
    // 未配对：对方不再声明加密能力（如切到内网通）应降级明文，不能阻断通信
    const downgradedRevoke = trustRevoked.observe('route:revoked', null);
    assert.strictEqual(downgradedRevoke.state, 'plain');
    assert.strictEqual(downgradedRevoke.enabled, false);
    assert.strictEqual(downgradedRevoke.allowPlain, true);
    assert.strictEqual(downgradedRevoke.paired, false);
    assert.strictEqual(trustRevoked.observe('route:revoked', rightAd).state, 'default');
    // 已手动配对：仍必须阻断，只能重新配对
    const revokedRec = trustRevoked.trustData.devices[rightAd.d];
    revokedRec.pairing = { peerPublicKey: rightAd.k, fingerprint: 'TEST-PAIRED' };
    const revoked = trustRevoked.observe('route:revoked', null);
    assert.strictEqual(revoked.state, 'capability-revoked');
    assert.strictEqual(revoked.enabled, false);
    revokedRec.pairing = null;
    assert.strictEqual(trustRevoked.observe('route:revoked', rightAd).state, 'default');
    step('未配对断掉加密能力降级明文，已配对才阻止并等重新配对');

    // 广告自签名：合法签名可信任，被篡改的广告不能写入信任记录，无签名旧版仍兼容。
    const signedAd = secRight.advertisement();
    assert(signedAd && signedAd.sk, '广告应携带签名公钥');
    assert(/^[A-Za-z0-9+/]{86}==$/.test(signedAd.sg || ''), '广告应携带 64 字节签名');
    const sigTrust = new SecurityManager({ dataDir: path.join(tmpRoot, 'trust-signed') });
    await sigTrust.ready;
    assert.strictEqual(sigTrust.observe('route:signed', signedAd).state, 'default');
    const tamperedReasons = [
      { ...signedAd, av: '9.9.9' },
      { ...signedAd, k: secLeft.advertisement().k },
      { ...signedAd, ts: signedAd.ts - 1 },
    ];
    for (const bad of tamperedReasons) {
      const badTrust = new SecurityManager({
        dataDir: path.join(tmpRoot, `trust-signed-bad-${tamperedReasons.indexOf(bad)}`),
      });
      await badTrust.ready;
      const badState = badTrust.observe('route:bad', bad);
      assert.strictEqual(badState.state, 'plain', '篡改的广告不能启用加密');
      assert(!badTrust.trustData.devices[signedAd.d], '篡改的广告不能写入信任记录');
    }
    const legacyTrust = new SecurityManager({ dataDir: path.join(tmpRoot, 'trust-legacy-ad') });
    await legacyTrust.ready;
    const legacyAd = { v: 1, d: signedAd.d, k: signedAd.k, c: 'mf', av: '1.0.0' };
    assert.strictEqual(legacyTrust.observe('route:legacy', legacyAd).state, 'default');
    step('广告自签名校验生效，篡改被拒绝，旧版无签名广告仍可用');

    // 伪造传统 GETFILEDATA（无 QF1）请求加密附件，服务端必须无数据拒绝。
    const forgedFile = path.join(tmpRoot, 'forged-no-qf1.bin');
    fs.writeFileSync(forgedFile, crypto.randomBytes(2048));
    b.autoAccept = false;
    const forgedSend = a.sendFiles(peerOnA.key, [forgedFile], '等待伪造请求');
    const forgedMessage = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === forgedSend.packetNo),
      5000
    );
    assert.strictEqual(forgedMessage.encrypted, true);
    assert.strictEqual(forgedMessage.files[0].status, 'waiting');
    const noQf1 = P.buildPacket({
      packetNo: 0x54444444,
      userName: b.accountName,
      hostName: b.userName,
      command: P.CMD.GETFILEDATA | P.OPT.UTF8,
      extra: P.makeGetFileDataExtra(forgedSend.packetNo, forgedSend.files[0].id),
      encodingUtf8: true,
    });
    assert.strictEqual(P.parsePacket(noQf1).fileAuth, null);
    const forgedResponse = await rawTcpRequest(a.port, noQf1);
    assert.strictEqual(forgedResponse.length, 0, '无 QF1 的加密文件请求不得返回任何文件数据');
    assert.strictEqual(b.transfers.get(forgedMessage.files[0].transferId).status, 'waiting');
    b.rejectTransfer(forgedMessage.files[0].transferId);
    const forgedRejected = await waitFor(
      () => contexts.get(a).fileRejected.find((r) => r.packetNo === forgedSend.packetNo),
      5000
    );
    assert.strictEqual(forgedRejected.fileId, forgedSend.files[0].id);
    assert(!a.sharedFiles.has(forgedRejected.fileId), '拒绝后发送端应停止共享该文件');
    b.autoAccept = true;
    step('伪造无 QF1 GETFILEDATA 被加密文件服务端拒绝');
    step('对方拒绝文件后发送方识别为已拒绝');

    // 对端重启或切换网卡后端口会变化，拒收通知按同一内网 IP 仍必须识别。
    b.autoAccept = false;
    const driftFile = path.join(tmpRoot, 'drift-port.bin');
    fs.writeFileSync(driftFile, crypto.randomBytes(1024));
    const driftSend = a.sendFiles(peerOnA.key, [driftFile], '端口漂移拒收');
    assert(driftSend && driftSend.files.length === 1);
    const driftPkt = P.parsePacket(
      P.buildPacket({
        packetNo: 0x5a5a5a5a,
        userName: b.accountName,
        hostName: b.userName,
        command: P.CMD.RELEASEFILES | P.OPT.UTF8,
        extra: driftSend.files[0].id.toString(16),
        encodingUtf8: true,
      })
    );
    a._handleReleaseFiles(driftPkt, '127.0.0.1:1', '127.0.0.1');
    assert(!a.sharedFiles.has(driftSend.files[0].id), '端口变化后仍应识别拒收');
    assert(contexts.get(a).fileRejected.some((r) => r.packetNo === driftSend.packetNo));
    b.autoAccept = true;
    step('对端端口变化时拒收通知仍能识别');

    // 内网通等客户端拒收时不带文件号，按该联系人唯一的待取文件识别
    const noIdFile = path.join(tmpRoot, 'no-id-release.bin');
    fs.writeFileSync(noIdFile, crypto.randomBytes(512));
    a.sharedFiles.clear();
    const noIdSend = a.sendFiles(peerOnA.key, [noIdFile], '无文件号拒收');
    assert(noIdSend && noIdSend.files.length === 1);
    const noIdPkt = P.parsePacket(
      P.buildPacket({
        packetNo: 0x5b5b5b5b,
        userName: b.accountName,
        hostName: b.userName,
        command: P.CMD.RELEASEFILES | P.OPT.UTF8,
        extra: '',
        encodingUtf8: true,
      })
    );
    a._handleReleaseFiles(noIdPkt, peerOnA.key, '127.0.0.1');
    assert(!a.sharedFiles.has(noIdSend.files[0].id), '无文件号拒收应匹配唯一待取文件');
    assert(contexts.get(a).fileRejected.some((r) => r.packetNo === noIdSend.packetNo));
    step('拒收通知不带文件号时仍能识别');

    // 回归：拒绝通知会重发多次。第一次处理后，后续带文件号的重复通知
    // 不能因为“找不到该文件”而回退到同联系人另一个仍在等待的文件。
    const keepFile = path.join(tmpRoot, 'keep-pending.bin');
    fs.writeFileSync(keepFile, crypto.randomBytes(1024));
    const keepSend = a.sendFiles(peerOnA.key, [keepFile], '保留待取文件');
    assert(keepSend && keepSend.files.length === 1);
    const dupReleasePkt = P.parsePacket(
      P.buildPacket({
        packetNo: 0x5c5c5c5c,
        userName: b.accountName,
        hostName: b.userName,
        command: P.CMD.RELEASEFILES | P.OPT.UTF8,
        extra: 'fffff',
        encodingUtf8: true,
      })
    );
    const rejectedBefore = contexts.get(a).fileRejected.length;
    a._handleReleaseFiles(dupReleasePkt, peerOnA.key, '127.0.0.1');
    assert(a.sharedFiles.has(keepSend.files[0].id), '未知文件号的重复通知不能误删其他共享文件');
    assert.strictEqual(
      contexts.get(a).fileRejected.length,
      rejectedBefore,
      '未知文件号的重复通知不能误标其他文件为拒收'
    );
    a.sharedFiles.delete(keepSend.files[0].id);
    step('重复的拒收通知不会误伤同一联系人的其他文件');

    // 接收方点击“停止”：发送方应识别为已停止，而不是一直等待
    b.autoAccept = false;
    const stopRxFile = path.join(tmpRoot, 'receiver-stop.bin');
    fs.writeFileSync(stopRxFile, crypto.randomBytes(1024));
    const stopRxSend = a.sendFiles(peerOnA.key, [stopRxFile], '接收方停止');
    const stopRxMessage = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === stopRxSend.packetNo),
      5000
    );
    assert(b.cancelTransfer(stopRxMessage.files[0].transferId));
    const stopRxRejected = await waitFor(
      () => contexts.get(a).fileRejected.find((r) => r.cancelled && r.fileId === stopRxSend.files[0].id),
      5000
    );
    assert.strictEqual(stopRxRejected.cancelled, true);
    assert(!a.sharedFiles.has(stopRxSend.files[0].id), '停止后发送端不再共享文件');
    assert.strictEqual(b.transfers.get(stopRxMessage.files[0].transferId).status, 'cancelled');
    step('接收方停止后发送方识别为已停止');

    // 发送方点击“停止”：接收方对应传输应标记为已停止
    const stopTxFile = path.join(tmpRoot, 'sender-stop.bin');
    fs.writeFileSync(stopTxFile, crypto.randomBytes(1024));
    const stopTxSend = a.sendFiles(peerOnA.key, [stopTxFile], '发送方停止');
    const stopTxMessage = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === stopTxSend.packetNo),
      5000
    );
    const stopTxId = stopTxMessage.files[0].transferId;
    assert(a.cancelSend(peerOnA.key, stopTxSend.packetNo, stopTxSend.files[0].id));
    await waitFor(() => b.transfers.get(stopTxId) && b.transfers.get(stopTxId).status === 'cancelled', 5000);
    assert.strictEqual(b.transfers.get(stopTxId).status, 'cancelled');
    step('发送方停止后接收方标记为已停止');
    b.autoAccept = true;

    // 秋鸿之间发送文件夹：接收端必须按原目录结构落盘，而不是拆平成一层
    const folderRoot = path.join(tmpRoot, '资料');
    const subDoc = path.join(folderRoot, '文档');
    const subImg = path.join(folderRoot, '图片');
    fs.mkdirSync(subDoc, { recursive: true });
    fs.mkdirSync(subImg, { recursive: true });
    const folderA = path.join(subDoc, '说明.txt');
    const folderB = path.join(subImg, '示意图.bin');
    const folderC = path.join(folderRoot, '目录.txt');
    fs.writeFileSync(folderA, '文件夹结构测试-A');
    fs.writeFileSync(folderB, crypto.randomBytes(4096));
    fs.writeFileSync(folderC, '文件夹结构测试-C');
    const relativeNames = {
      [folderA]: '资料/文档/说明.txt',
      [folderB]: '资料/图片/示意图.bin',
      [folderC]: '资料/目录.txt',
    };
    const folderSend = a.sendFiles(peerOnA.key, [folderA, folderB, folderC], '文件夹', {
      relativeNames,
    });
    assert(folderSend, '文件夹发送应返回结果');
    assert.deepStrictEqual(
      folderSend.files.map((f) => f.name).sort(),
      ['资料/图片/示意图.bin', '资料/文档/说明.txt', '资料/目录.txt'],
      '发送端文件应携带相对路径'
    );
    const folderMessage = await waitFor(
      () => contexts.get(b).messages.find((m) => m.packetNo === folderSend.packetNo),
      5000
    );
    await waitFor(
      () =>
        folderMessage.files.every((f) => {
          const rec = b.transfers.get(f.transferId);
          return rec && rec.status === 'done';
        }),
      20000
    );
    assert.strictEqual(
      fs.readFileSync(path.join(dirB, '资料', '文档', '说明.txt'), 'utf8'),
      '文件夹结构测试-A'
    );
    assert.strictEqual(
      sha256(path.join(dirB, '资料', '图片', '示意图.bin')),
      sha256(folderB)
    );
    assert.strictEqual(
      fs.readFileSync(path.join(dirB, '资料', '目录.txt'), 'utf8'),
      '文件夹结构测试-C'
    );
    step('文件夹发送保留目录层级并正确落盘');

    // 相对路径中的 .. 必须被拒绝，回退成普通文件名，不能跳出下载目录
    const traversalFile = path.join(tmpRoot, 'traversal.txt');
    fs.writeFileSync(traversalFile, '越级路径');
    const traversalSend = a.sendFiles(peerOnA.key, [traversalFile], '越级', {
      relativeNames: { [traversalFile]: '../逃逸.txt' },
    });
    assert.strictEqual(traversalSend.files[0].name, 'traversal.txt', '越级路径应回退为文件名');
    await waitFor(
      () => {
        const msg = contexts.get(b).messages.find((m) => m.packetNo === traversalSend.packetNo);
        if (!msg) return false;
        const rec = b.transfers.get(msg.files[0].transferId);
        return rec && rec.status === 'done';
      },
      10000
    );
    assert(fs.existsSync(path.join(dirB, 'traversal.txt')));
    assert(!fs.existsSync(path.join(tmpRoot, '逃逸.txt')), '不得写出下载目录');
    step('相对路径越级被拒绝且不写出下载目录');

    // 临时替换发送端出口，分别注入密文帧篡改与截断；接收端不得留下目标或 .part。
    async function corruptedFileRoundTrip(mode) {
      const source = path.join(tmpRoot, `corrupt-${mode}.bin`);
      fs.writeFileSync(source, crypto.randomBytes(4096));
      const originalServe = a._serveEncryptedFile;
      a._serveEncryptedFile = function (socket, shared, size) {
        const originalWrite = socket.write;
        let headerSeen = false;
        socket.write = function (data) {
          const out = Buffer.from(data);
          if (!headerSeen && out.length === 24) {
            headerSeen = true;
            return originalWrite.call(socket, data);
          }
          if (out.length > 24) {
            if (mode === 'tamper') {
              out[out.length - 1] ^= 1;
              return originalWrite.call(socket, out);
            }
            return originalWrite.call(socket, out.slice(0, 8));
          }
          return originalWrite.call(socket, data);
        };
        return originalServe.call(this, socket, shared, size);
      };
      let failure;
      let corruptSend;
      const expected = mode === 'truncate' ? 'waiting' : 'failed';
      try {
        corruptSend = a.sendFiles(peerOnA.key, [source], `损坏帧 ${mode}`);
        const corruptMessage = await waitFor(
          () => contexts.get(b).messages.find((m) => m.packetNo === corruptSend.packetNo),
          5000
        );
        assert.strictEqual(corruptMessage.encrypted, true);
        failure = await waitFor(() => {
          const items = contexts
            .get(b)
            .transfers.filter(
              (t) =>
                t.packetNo === corruptSend.packetNo &&
                t.status === expected &&
                (mode !== 'truncate' || !!t.stalled)
            );
          return items.length ? items[0] : null;
        }, 10000);
      } finally {
        a._serveEncryptedFile = originalServe;
      }
      // 篡改是真实认证失败；截断属于“长时间无进展”，对用户不可见，回到等待接收
      assert.strictEqual(failure.status, expected, `${mode} 状态应变为 ${expected}`);
      assert(failure.path, '失败事件应携带目标路径供清理检查');
      assert(!fs.existsSync(failure.path), '认证失败或中断后不得留下目标文件');
      const leftovers = fs.readdirSync(dirB).filter(
        (name) => name.includes(path.basename(source)) && (name === path.basename(source) || name.endsWith('.part'))
      );
      assert.deepStrictEqual(leftovers, [], '认证失败或中断后不得残留 .part');
      if (mode === 'tamper') {
        await waitFor(
          () => contexts.get(a).fileReceived.some(
            (item) => item.packetNo === corruptSend.packetNo && item.ok === false
          ),
          5000
        );
      }
    }

    await corruptedFileRoundTrip('tamper');
    await corruptedFileRoundTrip('truncate');
    step('加密文件帧篡改接收失败、截断静默回到等待接收，且目标/.part 不残留');

    // 群扩展并行携带稳定设备 id：members 保持旧格式，ids 逐位对齐，非法 id 被清空
    const stableId = 'D'.repeat(24);
    const gxExt = P.buildGroupExt({
      id: 'g-550e8400-e29b-41d4-a716-446655440000',
      name: '稳定性测试群',
      members: ['u1@甲', 'u2@乙'],
      ids: [stableId, ''],
    });
    const gxParsed = P.parseGroupExt(gxExt);
    assert.deepStrictEqual(gxParsed.members, ['u1@甲', 'u2@乙']);
    assert.deepStrictEqual(gxParsed.ids, [stableId, '']);
    const badIdExt = P.buildGroupExt({
      id: 'g-bad-id',
      name: '非法 id',
      members: ['a@b'],
      ids: ['../escape'],
    });
    assert.deepStrictEqual(P.parseGroupExt(badIdExt).ids, ['']);
    const legacyGroupExt = `\nGX:${Buffer.from(
      JSON.stringify({ id: 'g-legacy', name: '旧群', members: ['a@b'] }),
      'utf8'
    ).toString('base64')}`;
    const legacyGroupParsed = P.parseGroupExt(legacyGroupExt);
    assert.deepStrictEqual(legacyGroupParsed.members, ['a@b']);
    assert.deepStrictEqual(legacyGroupParsed.ids, ['']);
    step('群扩展 members 兼容旧格式，ids 逐位对齐且非法 id 被清空');

    // 广告时间戳偏差只标记 stale，不阻断加密
    const clockSec = new SecurityManager({ dataDir: path.join(tmpRoot, 'clock-skew') });
    await clockSec.ready;
    const freshAd = clockSec.advertisement();
    assert.strictEqual(clockSec.observe('clock:fresh', freshAd).stale, false);
    const realDateNow = Date.now;
    Date.now = () => realDateNow() - 11 * 60 * 1000;
    let staleAd;
    try {
      staleAd = clockSec.advertisement();
    } finally {
      Date.now = realDateNow;
    }
    const staleState = clockSec.observe('clock:stale', staleAd);
    assert.strictEqual(staleState.stale, true, '超过 10 分钟应标记 stale');
    assert.strictEqual(staleState.enabled, true, '时间偏差不能阻断加密');
    assert.strictEqual(staleState.signed, true);
    step('广告时间偏差超过 10 分钟仅标记 stale，不阻断通信');

    // 去重窗口：10 分钟内命中，超过 10 分钟自动清理，总量不超过 5000
    const seenProbe = Object.create(IpmsgClient.prototype);
    seenProbe.seenPackets = new Map();
    seenProbe.seenPacketOrder = [];
    assert.strictEqual(seenProbe._markSeen('probe-1'), true);
    assert.strictEqual(seenProbe._markSeen('probe-1'), false);
    seenProbe.seenPackets.set('probe-old', Date.now() - 11 * 60 * 1000);
    seenProbe.seenPacketOrder.unshift('probe-old');
    assert.strictEqual(seenProbe._markSeen('probe-2'), true);
    assert(!seenProbe.seenPackets.has('probe-old'), '超过 10 分钟的摘要应被清理');
    for (let i = 0; i < 5200; i++) seenProbe._markSeen(`probe-bulk-${i}`);
    assert(seenProbe.seenPackets.size <= 5000, '去重窗口不能无限增长');
    assert(seenProbe.seenPacketOrder.length <= 5000);
    step('去重窗口按 10 分钟/5000 条上限清理');

    // 文件落盘确认（QA1）编解码
    const ackExt = P.buildFileAckExt({ f: 12, p: 3456 });
    const ackParsed = P.parsePacket(
      P.buildPacket({
        packetNo: 0x12345678,
        userName: 'u',
        hostName: 'h',
        command: P.CMD.SENDMSG | P.OPT.UTF8,
        extra: '',
        ext: ackExt,
        encodingUtf8: true,
      })
    );
    assert.deepStrictEqual(
      { f: ackParsed.fileAck.f, p: ackParsed.fileAck.p },
      { f: 12, p: 3456 }
    );
    step('FILE_ACK（QA1）扩展可正确编解码');

    // 单调消息状态机：迟到 ACK 不能降级已读，终止态也不能被普通回执复活
    const stateEntry = { status: 'sending' };
    assert.strictEqual(advanceMessageStatus(stateEntry, 'delivered'), true);
    assert.strictEqual(stateEntry.status, 'delivered');
    assert.strictEqual(advanceMessageStatus(stateEntry, 'read'), true);
    assert.strictEqual(advanceMessageStatus(stateEntry, 'delivered'), false);
    assert.strictEqual(stateEntry.status, 'read');
    const deliveredEntry = { status: 'delivered' };
    assert.strictEqual(failMessageStatus(deliveredEntry, 'failed'), false);
    assert.strictEqual(deliveredEntry.status, 'delivered');
    const sentEntry = { status: 'sent' };
    assert.strictEqual(failMessageStatus(sentEntry, 'cancelled'), true);
    assert.strictEqual(advanceMessageStatus(sentEntry, 'read'), false);
    assert.strictEqual(sentEntry.status, 'cancelled');
    assert.strictEqual(groupReceiptStatus(2, 2, 1), 'delivered');
    assert.strictEqual(groupReceiptStatus(2, 2, 2), 'read');
    step('消息状态机保持单调，迟到回执不能降级');

    // 群回执 Set 去重、超时只淘汰尚未确认的成员
    const receiptState = createGroupReceiptState();
    const receiptMembers = [
      { peerKey: 'p1', status: 'sent' },
      { peerKey: 'p2', status: 'sent' },
    ];
    recordGroupReceipt(receiptState, 'p1', 'ack');
    recordGroupReceipt(receiptState, 'p1', 'ack');
    assert.strictEqual(receiptState.delivered.size, 1, '重复 ACK 不能虚增送达成员数');
    recordGroupReceipt(receiptState, 'p1', 'read');
    assert.strictEqual(receiptState.read.size, 1);
    assert.strictEqual(markUnconfirmedReceiptsFailed(receiptState, receiptMembers), 1);
    assert.strictEqual(receiptMembers[0].status, 'sent');
    assert.strictEqual(receiptMembers[1].status, 'failed');
    step('群回执按成员去重，超时仅标记未确认成员');

    // 群文件任何成员落盘失败都不能把聚合结果算成已接收；TCP 完成也只算 transferred
    const groupFile = { status: 'sent', progress: 0 };
    const groupFileState = createGroupFileState();
    groupFileState.delivered.add('p1');
    groupFileState.delivered.add('p2');
    groupFileState.failed.add('p3');
    recomputeGroupFile(groupFile, groupFileState, 3);
    assert.strictEqual(groupFile.status, 'failed', '部分成员失败时不得聚合为已接收');
    groupFileState.failed.clear();
    groupFileState.delivered.add('p3');
    recomputeGroupFile(groupFile, groupFileState, 3);
    assert.strictEqual(groupFile.status, 'delivered');
    const transferredFile = { status: 'sent', progress: 0 };
    const transferredState = createGroupFileState();
    transferredState.transferred.add('p1');
    transferredState.transferred.add('p2');
    recomputeGroupFile(transferredFile, transferredState, 2);
    assert.strictEqual(transferredFile.status, 'transferred', 'TCP 完成不能冒充落盘成功');
    step('群文件聚合区分传输完成与落盘成功，失败优先');

    // 文件号跨实例持久递增，重启后不会从 1 开始复用旧消息文件号
    const idDir = path.join(tmpRoot, 'file-id-state');
    fs.mkdirSync(idDir);
    fs.writeFileSync(path.join(idDir, 'file-ids.json'), JSON.stringify({ last: 41 }), 'utf8');
    const idClient1 = new IpmsgClient({
      security: false,
      securityDir: idDir,
      downloadDir: dirA,
    });
    await idClient1.security.ready;
    const fileId1 = idClient1.nextFileId();
    idClient1.security.dispose();
    const idClient2 = new IpmsgClient({
      security: false,
      securityDir: idDir,
      downloadDir: dirA,
    });
    await idClient2.security.ready;
    const fileId2 = idClient2.nextFileId();
    assert.strictEqual(fileId1, 42);
    assert.strictEqual(fileId2, 43);
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(idDir, 'file-ids.json'), 'utf8')).last, 43);
    idClient2.security.dispose();
    step('文件号跨实例持久递增，避免重启后复用');

    // 同名并发下载：O_EXCL 原子占位必须分到不同目标文件，不能算出同一路径后互相覆盖
    const reserveDir = path.join(tmpRoot, 'reserve');
    fs.mkdirSync(reserveDir);
    const dest1 = reserveUniquePath(reserveDir, '同名.txt');
    const dest2 = reserveUniquePath(reserveDir, '同名.txt');
    assert.notStrictEqual(dest1, dest2, '并发占位必须返回不同路径');
    assert(fs.existsSync(dest1) && fs.existsSync(dest2), '占位文件应已创建');
    const reserveMarkers = fs.readdirSync(reserveDir).filter((name) => name.endsWith('.reserve'));
    assert.strictEqual(reserveMarkers.length, 2, '每个占位都应有可恢复的隐藏标记');
    releaseUniquePath(dest1, true);
    releaseUniquePath(dest2, true);
    assert(!fs.existsSync(dest1) && !fs.existsSync(dest2), '释放占位应删除 0 字节目标');
    step('同名并发下载使用 O_EXCL 原子占位，不再互相覆盖');

    // 崩溃残留清理：只删仍属于占位 inode 的空目标；已完成空文件与用户空文件必须保留
    const cleanupDir = path.join(tmpRoot, 'reservation-cleanup');
    fs.mkdirSync(cleanupDir);
    const staleReservation = reserveUniquePath(cleanupDir, '崩溃残留.txt');
    const completedEmpty = reserveUniquePath(cleanupDir, '合法空文件.txt');
    const completedTemp = path.join(cleanupDir, '.completed.empty.part');
    fs.writeFileSync(completedTemp, '');
    fs.renameSync(completedTemp, completedEmpty);
    const activeReservation = reserveUniquePath(cleanupDir, '正在接收.txt');
    const userEmpty = path.join(cleanupDir, '用户文件.txt');
    fs.writeFileSync(userEmpty, '');
    const cleaned = cleanupReservations(
      cleanupDir,
      0,
      new Set([path.resolve(activeReservation)])
    );
    assert(cleaned >= 2, '应清理两个已失效的占位标记');
    assert(!fs.existsSync(staleReservation), '崩溃前的 0 字节占位应被删除');
    assert(fs.existsSync(activeReservation), '正在接收中的占位不能被周期清理误删');
    assert(fs.existsSync(completedEmpty), '已经完成落盘的合法空文件必须保留');
    assert(fs.existsSync(userEmpty), '用户自己的空文件必须保留');
    releaseUniquePath(activeReservation, true);
    step('占位清理只删除崩溃残留，不误删活动占位与合法空文件');

    // 文件名冒号：秋鸿之间用 :: 转义并可原样还原，旧客户端仍替换成 _
    const colonName = '报告:2026:最终版.txt';
    const colonList = P.buildFileList(
      [{ id: 1, name: colonName, size: 10, mtime: 1, attr: 1 }],
      { colonEscape: true }
    );
    assert(colonList.includes('报告::2026::最终版.txt'), '秋鸿文件名应使用 :: 转义');
    assert.strictEqual(P.parseFileList(colonList)[0].name, colonName);
    const legacyList = P.buildFileList([{ id: 2, name: colonName, size: 10, mtime: 1, attr: 1 }]);
    assert(legacyList.includes('报告_2026_最终版.txt'), '旧客户端文件名仍替换成 _');
    step('文件名冒号在秋鸿间转义还原，旧客户端保持 _');

    // 文件号必须是 uint32，超出范围的畸形条目直接丢弃
    const badFileList = `1:ok.txt:a:1:1\x07fffffffff:bad.txt:1:1:1`;
    const parsedBad = P.parseFileList(badFileList);
    assert.strictEqual(parsedBad.length, 1);
    assert.strictEqual(parsedBad[0].name, 'ok.txt');
    step('超出 uint32 的文件号被丢弃');

    // 群名单精简：slim 只带版本，不带 members/ids；旧客户端仍能收到全量
    const rosterMembers = ['u1@甲', 'u2@乙'];
    const rosterIds = ['D'.repeat(24), ''];
    const rosterVersion = P.groupRosterVersion(rosterMembers, rosterIds);
    const slimExt = P.buildGroupExt({
      id: 'g-slim',
      name: '精简群',
      members: rosterMembers,
      ids: rosterIds,
      version: rosterVersion,
      slim: true,
    });
    const slimParsed = P.parseGroupExt(slimExt);
    assert.deepStrictEqual(slimParsed.members, [], 'slim GX 不应重复携带成员');
    assert.strictEqual(slimParsed.version, rosterVersion);
    assert(slimExt.length < 200, '精简 GX 应显著小于全量');
    const fullExt2 = P.buildGroupExt({
      id: 'g-full',
      name: '全量群',
      members: rosterMembers,
      ids: rosterIds,
      version: rosterVersion,
    });
    assert.deepStrictEqual(P.parseGroupExt(fullExt2).members, rosterMembers);
    assert(fullExt2.length > slimExt.length);
    assert.notStrictEqual(
      P.groupRosterVersion(['u1@甲'], ['']),
      rosterVersion,
      '名单变化必须产生新版本'
    );
    const tooLongId = `\nGX:${Buffer.from(
      JSON.stringify({ id: 'a'.repeat(65), name: 'x' }),
      'utf8'
    ).toString('base64')}`;
    assert.strictEqual(P.parseGroupExt(tooLongId), null, '超过 64 位的群 id 必须拒绝');
    step('群名单 slim GX 带版本且旧客户端全量，群 id 长度校验一致');

    // 200 人群：每条消息的 GX 从全量名单降到百字节级
    const manyMembers = Array.from({ length: 200 }, (_, i) => `u${i}@成员${i}`);
    const manyIds = manyMembers.map((_, i) => `D${String(i).padStart(3, '0')}`.padEnd(24, 'x'));
    const manyVersion = P.groupRosterVersion(manyMembers, manyIds);
    const manySlim = P.buildGroupExt({
      id: 'g-200',
      name: '200人群',
      members: manyMembers,
      ids: manyIds,
      version: manyVersion,
      slim: true,
    });
    const manyFull = P.buildGroupExt({
      id: 'g-200',
      name: '200人群',
      members: manyMembers,
      ids: manyIds,
      version: manyVersion,
    });
    assert(manySlim.length < 200, '200 人精简 GX 应在百字节级');
    assert(manyFull.length > 5000, '全量 GX 应包含完整名单');
    step(`200 人群名单：全量 ${manyFull.length} 字节 → 精简 ${manySlim.length} 字节`);

    // 文件复活请求/确认扩展编解码
    const reviveDevice = 'R'.repeat(24);
    const reviveReqBuf = P.buildPacket({
      packetNo: 1,
      userName: 'u',
      hostName: 'h',
      command: P.CMD.REVIVE_REQ | P.OPT.UTF8,
      extra: '',
      ext: P.buildReviveRequestExt({ p: 12, f: 34, d: reviveDevice, s: 100, n: 'a:b.txt' }),
      encodingUtf8: true,
    });
    const reviveReq = P.parsePacket(reviveReqBuf).reviveRequest;
    assert.deepStrictEqual(
      { p: reviveReq.p, f: reviveReq.f, d: reviveReq.d, s: reviveReq.s, n: reviveReq.n },
      { p: 12, f: 34, d: reviveDevice, s: 100, n: 'a:b.txt' }
    );
    const reviveResBuf = P.buildPacket({
      packetNo: 2,
      userName: 'u',
      hostName: 'h',
      command: P.CMD.REVIVE_RES | P.OPT.UTF8,
      extra: '',
      ext: P.buildReviveResponseExt({ p: 12, f: 34, ok: 1, n: 'a:b.txt', s: 100 }),
      encodingUtf8: true,
    });
    const reviveRes = P.parsePacket(reviveResBuf).reviveResponse;
    assert.deepStrictEqual(
      { p: reviveRes.p, f: reviveRes.f, ok: reviveRes.ok, n: reviveRes.n, s: reviveRes.s },
      { p: 12, f: 34, ok: true, n: 'a:b.txt', s: 100 }
    );
    step('文件复活请求/确认扩展可正确编解码');

    // P1-4：群发按小批次顺序执行，并在批次间让出事件循环。
    const batchOrder = [];
    let yieldCount = 0;
    await runInBatches(
      [1, 2, 3, 4, 5, 6, 7],
      3,
      (value) => {
        batchOrder.push(value);
        return value * 2;
      },
      () => {
        yieldCount += 1;
        return Promise.resolve();
      }
    );
    assert.deepStrictEqual(batchOrder, [1, 2, 3, 4, 5, 6, 7]);
    assert.strictEqual(yieldCount, 2, '7 条数据按每批 3 条应让出 2 次');
    step('群发按批次执行并在批次间让出事件循环');

    // P1-6：sharedFiles 不能按 300 条硬裁剪；只有超时且不在发送中的记录可回收。
    const pruneClient = new IpmsgClient({
      userName: '裁剪测试',
      port: 25999,
      security: false,
      securityDir: path.join(tmpRoot, 'prune-security'),
      downloadDir: dirA,
    });
    const pruneNow = Date.now();
    for (let i = 1; i <= 360; i++) {
      pruneClient.sharedFiles.set(i, {
        id: i,
        peerKey: 'peer:1',
        packetNo: 100 + i,
        at: pruneNow,
      });
    }
    pruneClient.sharedFiles.set(1000, {
      id: 1000,
      peerKey: 'peer:1',
      packetNo: 2000,
      at: pruneNow - 11 * 60 * 1000,
    });
    pruneClient.sharedFiles.set(1001, {
      id: 1001,
      peerKey: 'peer:1',
      packetNo: 2001,
      at: pruneNow - 11 * 60 * 1000,
    });
    pruneClient.activeServes.set('peer:1#1001', new Set([{ socket: null, stream: null }]));
    pruneClient._pruneMaps();
    assert.strictEqual(pruneClient.sharedFiles.size, 361, '近期 360 个文件不能被 300 条上限误删');
    assert(!pruneClient.sharedFiles.has(1000), '超时且空闲的共享记录应释放');
    assert(pruneClient.sharedFiles.has(1001), '仍在发送中的共享记录不能被 TTL 清理');
    assert.strictEqual(MAX_SHARED_FILES, 20000, '极端内存保护上限不应退回 300 条级别');
    step('sharedFiles 不再按 300 条误裁剪，仅清理超时空闲记录');

    // P1-7：本地建群、远端协议群与渲染层使用同一 256 人上限。
    assert.strictEqual(P.MAX_GROUP_MEMBERS, 256);
    const overLimitMembers = Array.from({ length: 300 }, (_, i) => `u${i}@成员${i}`);
    const cappedGroup = P.parseGroupExt(
      P.buildGroupExt({ id: 'g-cap-256', name: '上限群', members: overLimitMembers })
    );
    assert.strictEqual(cappedGroup.members.length, 256);
    const mainSource = fs.readFileSync(path.join(__dirname, '../src/main/main.js'), 'utf8');
    const rendererSource = fs.readFileSync(path.join(__dirname, '../src/renderer/renderer.js'), 'utf8');
    assert(/const MAX_GROUP_MEMBERS = P\.MAX_GROUP_MEMBERS/.test(mainSource));
    assert(/const MAX_REMOTE_GROUP_MEMBERS = P\.MAX_GROUP_MEMBERS/.test(mainSource));
    assert(/const GROUP_MEMBER_LIMIT = 256/.test(rendererSource));
    step('本地群与远端协议群成员上限统一为 256');

    // UI 提示音：旧峰值 0.13 在低系统音量下容易被忽略；新版必须明显增益并有压缩器防削波。
    const peakMatch = rendererSource.match(/primaryPeak:\s*([0-9.]+)/);
    const masterMatch = rendererSource.match(/masterGain:\s*([0-9.]+)/);
    assert(peakMatch && Number(peakMatch[1]) >= 0.3, '提示音峰值应至少提升到 0.30');
    assert(masterMatch && Number(masterMatch[1]) >= 0.9, '提示音总线不应再次压低增益');
    assert(/createDynamicsCompressor/.test(rendererSource), '提示音必须经过动态压缩器');
    assert(/BEEP_PROFILE\.notes/.test(rendererSource), '提示音应使用可配置的双音序列');
    assert(!/exponentialRampToValueAtTime\(0\.13/.test(rendererSource), '旧版低增益路径不能残留');
    step('提示音提升到可感知音量并经压缩器限峰');

    // 深色主题：最终覆盖层必须统一使用青玉 accent，关键组件不能遗留旧棕色/浅蓝硬编码。
    const stylesSource = fs.readFileSync(path.join(__dirname, '../src/renderer/styles.css'), 'utf8');
    const b4Start = stylesSource.lastIndexOf('B4：深色主题质感收口');
    assert(b4Start > 0, '缺少深色主题最终覆盖层');
    const darkFinal = stylesSource.slice(b4Start);
    assert(/--surface:\s*#0d1418/.test(stylesSource), '深色背景 token 未生效');
    assert(/--accent:\s*#48d7c1/.test(stylesSource), '深色主色 token 未生效');
    for (const selector of ['.profile', '.sidebar', '.contact.selected', '.msg-row.out .bubble', '.tab.active']) {
      assert(darkFinal.includes(selector), `深色最终覆盖层缺少 ${selector}`);
    }
    assert(!/#3a2f1c|#5a4a28|#f0dfb8|#c9a35f|#332a1a/i.test(darkFinal), '最终深色层仍遗留旧棕色');
    assert((stylesSource.match(/data-colorscheme="dark"/g) || []).length >= 100, '深色组件覆盖不足');
    for (const [fg, bg] of [
      ['#edf6f3', '#0d1418'],
      ['#b8c9c4', '#121c21'],
      ['#849891', '#121c21'],
      ['#effbf7', '#1b453f'],
    ]) {
      assert(contrastRatio(fg, bg) >= 4.5, `深色对比度不足：${fg} on ${bg}`);
    }
    step('深色主题 token 与关键组件已统一，文字对比度达到 WCAG AA');

    // 渲染层直接 $('id') 引用的控件必须全部存在于 index.html，防止初始化时静默拿到 null。
    const htmlSource = fs.readFileSync(path.join(__dirname, '../src/renderer/index.html'), 'utf8');
    const rawHtmlIds = Array.from(htmlSource.matchAll(/id="([^"]+)"/g), (m) => m[1]);
    const htmlIds = new Set(rawHtmlIds);
    assert.strictEqual(htmlIds.size, rawHtmlIds.length, '页面中存在重复控件 ID');
    const rendererIds = Array.from(rendererSource.matchAll(/\$\('([^']+)'\)/g), (m) => m[1]);
    const missingIds = Array.from(new Set(rendererIds.filter((id) => !htmlIds.has(id))));
    assert.deepStrictEqual(missingIds, [], `渲染层引用了不存在控件：${missingIds.join(', ')}`);
    step('渲染层控件 ID 与页面结构一致');

    // 协议入口拒绝空/非数字/溢出的 uint32 头字段；再做 500 轮随机报文健壮性检查。
    const badHeaders = [
      '1:x:u:h:32:',
      '1:2:u:h:abc:',
      'abc:2:u:h:32:',
      '1::u:h:32:',
      '1:4294967296:u:h:32:',
      '1:2:u:h:4294967296:',
    ];
    for (const raw of badHeaders) assert.strictEqual(P.parsePacket(Buffer.from(raw)), null, raw);
    for (let i = 0; i < 500; i++) {
      const size = (i * 37 + crypto.randomBytes(1)[0]) % 257;
      const raw = crypto.randomBytes(size);
      assert.doesNotThrow(() => P.parsePacket(raw), '随机畸形报文不应抛异常');
    }
    step('畸形协议头被拒绝且随机报文解析不抛异常');

    // 包号不依赖墙上时钟：模拟时间回拨后连续生成仍保持唯一、递增。
    const rollbackClient = new IpmsgClient({
      userName: '回拨测试',
      port: 25998,
      security: false,
      securityDir: path.join(tmpRoot, 'rollback-security'),
      downloadDir: dirA,
    });
    const realNowForPackets = Date.now;
    const packetSeen = new Set();
    try {
      Date.now = () => 0;
      for (let i = 0; i < 10000; i++) {
        const no = rollbackClient.nextPacketNo();
        assert(!packetSeen.has(no), `时间回拨后包号重复：${no}`);
        packetSeen.add(no);
      }
    } finally {
      Date.now = realNowForPackets;
    }
    assert.strictEqual(packetSeen.size, 10000);
    step('时间回拨不会影响包号生成与进程内唯一性');

    // 刷新好友列表必须能识别对端下线：对端异常退出（没有 BR_EXIT）时也要判定为离线。
    const probeA = new IpmsgClient({
      userName: '探测甲',
      port: 26011,
      security: false,
      securityDir: path.join(tmpRoot, 'probe-a'),
      downloadDir: dirA,
    });
    const probeB = new IpmsgClient({
      userName: '探测乙',
      port: 26012,
      security: false,
      securityDir: path.join(tmpRoot, 'probe-b'),
      downloadDir: dirB,
    });
    clients.push(probeA, probeB);
    await Promise.all([probeA.start(), probeB.start()]);
    probeA.sendEntryTo('127.0.0.1', 26012);
    await waitFor(() => probeA.peers.has('127.0.0.1:26012'), 3000);
    const probeOfflineEvents = [];
    probeA.on('peer-offline', (peer) => probeOfflineEvents.push(peer.key));
    // 对方在线时刷新不能误判成离线
    await probeA.probePeers(600);
    assert(probeA.peers.has('127.0.0.1:26012'), '在线联系人不能被刷新误判为离线');
    assert.strictEqual(probeOfflineEvents.length, 0, '在线时不应产生离线事件');
    // 模拟对端崩溃/断网：直接关掉套接字，不广播 BR_EXIT
    probeB.started = false;
    if (probeB.entryTimer) {
      clearInterval(probeB.entryTimer);
      probeB.entryTimer = null;
    }
    if (probeB.entryBurst) {
      probeB.entryBurst.forEach(clearTimeout);
      probeB.entryBurst = null;
    }
    await new Promise((resolve) => {
      try {
        probeB.udp.close(() => resolve());
      } catch (e) {
        resolve();
      }
    });
    await new Promise((resolve) => {
      try {
        probeB.tcp.close(() => resolve());
      } catch (e) {
        resolve();
      }
    });
    probeB.udp = null;
    probeB.tcp = null;
    // 刷新好友列表必须识别出下线
    await probeA.probePeers(600);
    assert(!probeA.peers.has('127.0.0.1:26012'), '对端已关闭后刷新必须识别为离线');
    assert.deepStrictEqual(probeOfflineEvents, ['127.0.0.1:26012'], '应广播一次离线事件');
    step('刷新好友列表能识别对端异常退出，且不误判在线联系人');

    // 对方已下线时的文案必须与事实一致，不能再显示“未收到对方确认”
    const offlineMainSource = fs.readFileSync(path.join(__dirname, '../src/main/main.js'), 'utf8');
    const offlineRendererSource = fs.readFileSync(
      path.join(__dirname, '../src/renderer/renderer.js'),
      'utf8'
    );
    assert(
      /const PEER_OFFLINE_TEXT = '对方已下线，消息无法发送'/.test(offlineMainSource),
      '缺少“对方已下线，消息无法发送”的统一文案'
    );
    assert(
      /const PEER_OFFLINE_FILE = '对方已下线，文件无法发送'/.test(offlineMainSource),
      '缺少文件发送的离线文案'
    );
    // 刷新接口必须走主动探测
    const refreshHandler = offlineMainSource.match(
      /ipcMain\.handle\('peer:refresh'[\s\S]*?\n  \}\);/
    );
    assert(refreshHandler && /probePeers/.test(refreshHandler[0]), '刷新接口必须主动探测在线状态');
    // ACK 超时时要先看对方是否已下线，再决定文案
    assert(
      /const peerNow = client\.peers\.get\(peerKey\);/.test(offlineMainSource) &&
        /const offline = !peerNow \|\| peerNow\.online === false;/.test(offlineMainSource),
      'ACK 超时前必须先判断对方是否已下线'
    );
    assert(
      /target\.failReason = peerSec\.blockedReason;/.test(offlineMainSource),
      'ACK 超时必须优先使用对方安全状态给出的文案'
    );
    assert(
      /target\.failReason = PEER_OFFLINE_TEXT;/.test(offlineMainSource) &&
        /target\.failReason = '发送失败：未收到对方确认';/.test(offlineMainSource),
      'ACK 超时文案必须区分“对方已下线”和“未收到对方确认”'
    );
    // 对端下线事件要立刻结束等待中的消息
    assert(
      /client\.on\('peer-offline'[\s\S]{0,400}?failPendingMessagesForOffline\(peer\.key\)/.test(
        offlineMainSource
      ),
      '对方下线时应立即结束等待回执的消息'
    );
    assert(
      /人已下线/.test(offlineRendererSource) && /对方已下线，消息无法发送/.test(offlineRendererSource),
      '界面缺少刷新统计或离线提示文案'
    );
    step('对方下线时消息与文件文案准确，且等待中的消息立即结束');

    // 身份/信任 JSON 损坏：隔离为 .corrupt-时间戳 后重建，应用仍可启动
    const corruptDir = path.join(tmpRoot, 'corrupt');
    fs.mkdirSync(corruptDir);
    fs.writeFileSync(path.join(corruptDir, 'security-identity.json'), '{broken', 'utf8');
    fs.writeFileSync(path.join(corruptDir, 'security-trust.json'), 'not json', 'utf8');
    const corruptSec = new SecurityManager({ dataDir: corruptDir });
    await corruptSec.ready;
    assert.strictEqual(corruptSec.recoveredIdentity, true);
    assert.strictEqual(corruptSec.recoveredTrust, true);
    assert(corruptSec.quarantined.length >= 2, '损坏文件应被隔离保留现场');
    assert(corruptSec.localInfo() && corruptSec.localInfo().deviceId, '应重建出可用身份');
    assert(fs.existsSync(path.join(corruptDir, 'security-identity.json')));
    corruptSec.dispose();
    step('身份/信任文件损坏时隔离并重建，不再阻止启动');

    console.log('\n全部通过：', results.length, '项');
  } finally {
    for (const client of clients) {
      try {
        client.stop();
      } catch (e) {
        // 自测清理不覆盖原始断言
      }
    }
    fs.rmdirSync(tmpRoot, { recursive: true });
  }
}

main().catch((err) => {
  console.error('\nFAIL', err);
  process.exit(1);
});
