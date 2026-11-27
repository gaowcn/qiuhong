'use strict';

// 群文件聚合只认“落盘成功”作为 delivered；TCP 完成单独记为 transferred。
// 任一成员明确失败时优先展示失败，绝不能因为其他成员成功就聚合成已接收。
function createGroupFileState() {
  return {
    delivered: new Set(),
    rejected: new Set(),
    stopped: new Set(),
    failed: new Set(),
    transferred: new Set(),
    progress: new Map(),
  };
}

function recomputeGroupFile(file, state, total) {
  if (!file || !state) return null;
  const expected = Math.max(1, Number(total) || 0);
  if (state.failed.size) {
    file.status = 'failed';
    file.rejectedByPeer = false;
    file.error = `${state.failed.size} 位成员接收文件失败`;
  } else if (state.rejected.size) {
    file.status = 'rejected';
    file.rejectedByPeer = true;
    file.error = '';
  } else if (state.stopped.size) {
    file.status = 'cancelled';
    file.rejectedByPeer = true;
    file.error = '';
  } else if (state.delivered.size >= expected) {
    file.status = 'delivered';
    file.rejectedByPeer = false;
    file.error = '';
    file.progress = 100;
  } else if (state.transferred.size >= expected) {
    file.status = 'transferred';
    file.rejectedByPeer = false;
    file.error = '';
    file.progress = 100;
  } else if (state.progress.size || state.delivered.size || state.transferred.size) {
    let max = 0;
    for (const value of state.progress.values()) max = Math.max(max, value);
    if (state.delivered.size || state.transferred.size) max = 99;
    file.status = 'sending';
    file.progress = Math.min(99, max);
    file.rejectedByPeer = false;
    file.error = '';
  }
  return file;
}

module.exports = { createGroupFileState, recomputeGroupFile };
