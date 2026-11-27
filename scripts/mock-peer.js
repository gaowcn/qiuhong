'use strict';

// 模拟一台运行「飞鸽 / 飞秋 / 内网通」的 Windows 电脑，用于本机联调
const path = require('path');
const fs = require('fs');
const os = require('os');
const { IpmsgClient } = require('../src/main/ipmsg/client');

const appPort = Number(process.env.APP_PORT || 2425);
const testFile = path.join(os.tmpdir(), '秋鸿联调文件.txt');
fs.writeFileSync(
  testFile,
  '这是从模拟客户端发送的文件。\n' + 'IPMsg file transfer OK\n'.repeat(200)
);

const client = new IpmsgClient({
  userName: '王经理',
  hostName: 'WANG-PC',
  groupName: '设计部',
  port: 2426,
  downloadDir: os.tmpdir(),
  autoAccept: false,
});

client.on('error', (e) => console.error('mock error', e.message));
client.on('ack', ({ packetNo }) => console.log('收到送达回执', packetNo));
client.on('read', ({ packetNo }) => console.log('收到已读回执', packetNo));

(async () => {
  await client.start();
  console.log('模拟客户端已启动，UDP/TCP 端口 2426');
  client.sendEntryTo('127.0.0.1', appPort);

  const start = Date.now();
  while (client.peers.size === 0 && Date.now() - start < 5000) {
    await new Promise((r) => setTimeout(r, 200));
  }
  if (client.peers.size === 0) {
    console.error('未能发现目标客户端');
    process.exit(1);
  }
  const key = Array.from(client.peers.keys())[0];
  console.log('已发现目标客户端', key);

  const text = client.sendText(key, '你好，我用局域网客户端给你发消息，收到请回复。');
  console.log('文本消息已发送，包号', text.packetNo);

  const files = client.sendFiles(key, [testFile], '再发你一个测试文件。');
  console.log('文件消息已发送', files && files.files);

  setTimeout(() => {
    console.log('模拟客户端退出');
    client.stop();
    process.exit(0);
  }, Number(process.env.LIFETIME || 15000));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
