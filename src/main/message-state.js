'use strict';

// 消息状态只允许单向推进：sending/sent -> delivered -> read。
// rejected / cancelled / failed 是终止态，迟到的 ACK/READ 不能把它们改回普通送达状态。
const MESSAGE_STATUS_RANK = {
  sending: -1,
  sent: 0,
  delivered: 1,
  read: 2,
};
const TERMINAL_MESSAGE_STATUSES = new Set(['rejected', 'cancelled', 'failed']);

function advanceMessageStatus(entry, nextStatus) {
  if (!entry || !Object.prototype.hasOwnProperty.call(MESSAGE_STATUS_RANK, nextStatus)) return false;
  const current = entry.status || 'sent';
  if (TERMINAL_MESSAGE_STATUSES.has(current)) return false;
  if (!Object.prototype.hasOwnProperty.call(MESSAGE_STATUS_RANK, current)) return false;
  if (MESSAGE_STATUS_RANK[nextStatus] <= MESSAGE_STATUS_RANK[current]) return false;
  entry.status = nextStatus;
  return true;
}

// 文件落盘失败只应淘汰尚未送达的消息；已经送达/已读的消息保留较高状态，
// 文件本身的失败由 file.status / error 表达。
function failMessageStatus(entry, nextStatus) {
  if (!entry || !TERMINAL_MESSAGE_STATUSES.has(nextStatus)) return false;
  const current = entry.status || 'sent';
  if (TERMINAL_MESSAGE_STATUSES.has(current)) return false;
  if (!Object.prototype.hasOwnProperty.call(MESSAGE_STATUS_RANK, current)) return false;
  if (MESSAGE_STATUS_RANK[current] > MESSAGE_STATUS_RANK.sent) return false;
  entry.status = nextStatus;
  return true;
}

function groupReceiptStatus(total, deliveredCount, readCount) {
  const expected = Math.max(1, Number(total) || 0);
  if ((Number(readCount) || 0) >= expected) return 'read';
  if ((Number(deliveredCount) || 0) >= expected) return 'delivered';
  return 'sending';
}

module.exports = { advanceMessageStatus, failMessageStatus, groupReceiptStatus };
