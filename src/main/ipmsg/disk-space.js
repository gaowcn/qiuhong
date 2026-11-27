'use strict';

const fs = require('fs');
const cp = require('child_process');
const path = require('path');

const DISK_ERROR = '磁盘空间不足';

function safetyMargin(bytes) {
  // 除文件本体外还要留出文件系统元数据、日志及临时写入空间。
  // 小文件至少保留 8 MiB，大文件按 2% 预留但最多 256 MiB，避免误判。
  const n = Math.max(0, Number(bytes) || 0);
  return Math.min(256 * 1024 * 1024, Math.max(8 * 1024 * 1024, Math.ceil(n * 0.02)));
}

function availableFromStatfs(stat) {
  if (!stat) return null;
  const blockSize = Number(stat.bsize || stat.blksize || 0);
  const availableBlocks = Number(stat.bavail);
  if (!(blockSize > 0) || !Number.isFinite(availableBlocks)) return null;
  return Math.max(0, Math.trunc(blockSize * availableBlocks));
}

// Node 12 没有 fs.statfsSync；在 macOS/Linux 上使用 POSIX df，在 Windows 上
// 使用 PowerShell 的 DriveInfo。查询失败时返回 null，调用方按未知可用空间继续。
function availableBytes(dir) {
  const target = String(dir || '.');
  if (typeof fs.statfsSync === 'function') {
    try {
      return availableFromStatfs(fs.statfsSync(target));
    } catch (e) {
      // 交给 df 回退
    }
  }
  if (process.platform !== 'win32') {
    try {
      const out = cp.execFileSync('df', ['-Pk', target], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const lines = String(out).trim().split(/\r?\n/);
      const last = lines[lines.length - 1] || '';
      const fields = last.trim().split(/\s+/);
      // Filesystem 1024-blocks Used Available Capacity Mounted-on
      const availableKb = Number(fields[3]);
      if (Number.isFinite(availableKb) && availableKb >= 0) return availableKb * 1024;
    } catch (e) {
      // 查询失败不应阻止用户使用应用
    }
  }
  if (process.platform === 'win32') {
    const root = path.parse(path.resolve(target)).root.replace(/\\$/, '');
    if (/^[A-Za-z]:$/.test(root)) {
      try {
        const script = `(New-Object System.IO.DriveInfo('${root}')).AvailableFreeSpace`;
        const out = cp.execFileSync('powershell.exe', [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          script,
        ], {
          encoding: 'utf8',
          timeout: 5000,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
        const value = Number(String(out).trim());
        if (Number.isFinite(value) && value >= 0) return value;
      } catch (e) {
        // Windows 精简环境可能没有 PowerShell；走未知空间兼容路径
      }
    }
  }
  return null;
}

function ensureDiskSpace(dir, bytes, options = {}) {
  const needed = Math.max(0, Math.trunc(Number(bytes) || 0));
  const margin = safetyMargin(needed);
  const required = needed + margin;
  let available = null;
  try {
    available = typeof options.availableBytes === 'function'
      ? options.availableBytes(dir)
      : options.availableBytes != null
        ? Number(options.availableBytes)
        : availableBytes(dir);
  } catch (e) {
    available = null;
  }
  if (available == null || !Number.isFinite(Number(available))) {
    return { ok: true, available: null, required, margin };
  }
  available = Math.max(0, Math.trunc(Number(available)));
  if (available < required) {
    return {
      ok: false,
      available,
      required,
      margin,
      error: `${DISK_ERROR}：需要 ${formatBytes(required)}，可用 ${formatBytes(available)}`,
    };
  }
  return { ok: true, available, required, margin };
}

function formatBytes(bytes) {
  const n = Math.max(0, Number(bytes) || 0);
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${Math.trunc(n)} B`;
}

module.exports = {
  DISK_ERROR,
  safetyMargin,
  availableBytes,
  ensureDiskSpace,
  formatBytes,
};
