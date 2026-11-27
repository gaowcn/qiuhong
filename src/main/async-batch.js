'use strict';

const DEFAULT_BATCH_SIZE = 8;

function yieldToEventLoop() {
  return new Promise((resolve) => setImmediate(resolve));
}

// 群发本身是同步加密 + UDP 发送；按小批次执行并在批次之间让出事件循环，
// 避免 200 人消息一次性阻塞窗口、托盘和网络事件处理。
async function runInBatches(items, batchSize, worker, yieldFn) {
  const list = Array.isArray(items) ? items : [];
  const size = Math.max(1, Number(batchSize) || DEFAULT_BATCH_SIZE);
  const results = [];
  for (let i = 0; i < list.length; i++) {
    results.push(await worker(list[i], i));
    if ((i + 1) % size === 0 && i + 1 < list.length) await (yieldFn || yieldToEventLoop)();
  }
  return results;
}

module.exports = { runInBatches, yieldToEventLoop, DEFAULT_BATCH_SIZE };
