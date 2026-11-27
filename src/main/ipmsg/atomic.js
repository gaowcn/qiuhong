'use strict';

// 统一原子写：临时文件 + fsync + rename。
// 崩溃/断电时只会留下 .tmp 残留，不会把目标文件写成半截。
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');

function tempPath(file) {
  return `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 8)}.tmp`;
}

function atomicJsonSync(file, value) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = tempPath(file);
  const data = JSON.stringify(value, null, 2);
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  try {
    fs.chmodSync(file, 0o600);
  } catch (e) {
    // Windows 不支持 POSIX 权限，原子写入仍然有效
  }
}

// 先序列化再 await：避免写盘期间对象被并发修改，导致写出的 JSON 自相矛盾
async function atomicJson(file, value) {
  const data = JSON.stringify(value, null, 2);
  const dir = path.dirname(file);
  await fsp.mkdir(dir, { recursive: true });
  const tmp = tempPath(file);
  const handle = await fsp.open(tmp, 'w', 0o600);
  try {
    await handle.writeFile(data, 'utf8');
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fsp.rename(tmp, file);
  try {
    await fsp.chmod(file, 0o600);
  } catch (e) {
    // 同上
  }
}

module.exports = { atomicJson, atomicJsonSync };
