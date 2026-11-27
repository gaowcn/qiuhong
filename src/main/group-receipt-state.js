'use strict';

// 群回执按 peerKey 去重：同一成员重复 ACK/READ 不能虚增计数。
function createGroupReceiptState() {
  return {
    expected: new Set(),
    delivered: new Set(),
    read: new Set(),
    timer: null,
  };
}

function recordGroupReceipt(state, peerKey, kind) {
  if (!state || !peerKey || (kind !== 'ack' && kind !== 'read')) return false;
  const before = `${state.delivered.size}:${state.read.size}`;
  state.delivered.add(peerKey);
  if (kind === 'read') state.read.add(peerKey);
  return before !== `${state.delivered.size}:${state.read.size}`;
}

function markUnconfirmedReceiptsFailed(state, memberResults) {
  let failed = 0;
  for (const result of memberResults || []) {
    if (!result || state.delivered.has(result.peerKey) || result.status !== 'sent') continue;
    result.status = 'failed';
    result.error = '未收到送达确认';
    failed += 1;
  }
  return failed;
}

module.exports = { createGroupReceiptState, recordGroupReceipt, markUnconfirmedReceiptsFailed };
