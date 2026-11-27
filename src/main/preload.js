'use strict';

const { contextBridge, ipcRenderer } = require('electron');

const EVENT_CHANNELS = new Set([
  'peer:update',
  'peer:offline',
  'peer:migrated',
  'message:new',
  'message:status',
  'message:file-rejected',
  'file:send-progress',
  'file:delivered',
  'file:reset',
  'transfer:update',
  'app:error',
  'app:ready',
  'app:open-settings',
  'app:open-about',
  'group:status',
  'security:event',
  'security:pair',
  'app:maximized',
  'theme:change',
]);

contextBridge.exposeInMainWorld('api', {
  isScreenshot: process.argv.includes('--screenshot'),
  bootstrap: () => ipcRenderer.invoke('app:bootstrap'),
  uiReady: () => ipcRenderer.send('ui:ready'),
  on: (channel, callback) => {
    // 未放行的频道会被静默丢弃，这里写一条日志，避免界面状态不更新却查不到原因
    if (!EVENT_CHANNELS.has(channel)) {
      ipcRenderer.send('log:renderer', { level: 'error', message: `事件频道未在 preload 放行：${channel}` });
      return () => {};
    }
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  },
  saveConfig: (patch) => ipcRenderer.invoke('config:save', patch),
  getTheme: () => ipcRenderer.invoke('theme:get'),
  setTheme: (theme) => ipcRenderer.invoke('theme:set', { theme }),
  restartNetwork: () => ipcRenderer.invoke('config:restart'),
  chooseDir: () => ipcRenderer.invoke('config:chooseDir'),
  refreshPeers: () => ipcRenderer.invoke('peer:refresh'),
  listPeers: () => ipcRenderer.invoke('peer:list'),
  getSecurityInfo: (peerKey) => ipcRenderer.invoke('security:get', { peerKey }),
  beginPairing: (peerKey) => ipcRenderer.invoke('security:pair', { peerKey }),
  confirmPairing: (peerKey) => ipcRenderer.invoke('security:pairConfirm', { peerKey }),
  cancelPairing: (peerKey) => ipcRenderer.invoke('security:pairCancel', { peerKey }),
  ignorePeerChange: (peerKey) => ipcRenderer.invoke('security:ignoreChange', { peerKey }),
  readLicense: () => ipcRenderer.invoke('app:license'),
  protectIdentity: () => ipcRenderer.invoke('security:protectIdentity'),
  unprotectIdentity: () => ipcRenderer.invoke('security:unprotectIdentity'),
  sendText: (peerKey, text, needRead) =>
    ipcRenderer.invoke('message:send', { peerKey, text, needRead }),
  chooseFiles: () => ipcRenderer.invoke('file:choose'),
  chooseFolder: () => ipcRenderer.invoke('file:chooseFolder'),
  sendFiles: (peerKey, paths, text, options) =>
    ipcRenderer.invoke('file:send', {
      peerKey,
      paths,
      text,
      plainOnce: !!(options && options.plainOnce),
      relativeNames: (options && options.relativeNames) || null,
    }),
  fileTotalSize: (paths) => ipcRenderer.invoke('file:totalSize', { paths }),
  cancelSend: (peerKey, packetNo, fileId) =>
    ipcRenderer.invoke('file:cancelSend', { peerKey, packetNo, fileId }),
  acceptTransfer: (transferId, meta) =>
    ipcRenderer.invoke('transfer:accept', {
      transferId,
      peerKey: (meta && meta.peerKey) || '',
      packetNo: (meta && meta.packetNo) != null ? meta.packetNo : null,
      fileId: (meta && meta.fileId) != null ? meta.fileId : null,
      name: (meta && meta.name) || '',
      size: (meta && meta.size) || 0,
    }),
  cancelTransfer: (transferId) => ipcRenderer.invoke('transfer:cancel', { transferId }),
  acceptMessageFiles: (peerKey, packetNo) =>
    ipcRenderer.invoke('transfer:acceptMessage', { peerKey, packetNo }),
  rejectTransfer: (transferId) => ipcRenderer.invoke('transfer:reject', { transferId }),
  reviveTransfer: (peerKey, packetNo, fileId, meta) =>
    ipcRenderer.invoke('transfer:revive', {
      peerKey,
      packetNo,
      fileId,
      name: (meta && meta.name) || '',
      size: (meta && meta.size) || 0,
    }),
  clearUnread: (peerKey) => ipcRenderer.invoke('unread:clear', { peerKey }),
  getHistory: (peerKey) => ipcRenderer.invoke('history:get', { peerKey }),
  clearHistory: (peerKey) => ipcRenderer.invoke('history:clear', { peerKey }),
  listGroups: () => ipcRenderer.invoke('group:list'),
  createGroup: (name, members, ids) =>
    ipcRenderer.invoke('group:create', { name, members, ids }),
  removeGroup: (groupId) => ipcRenderer.invoke('group:remove', { groupId }),
  getGroupHistory: (groupId) => ipcRenderer.invoke('group:history', { groupId }),
  clearGroupUnread: (groupId) => ipcRenderer.invoke('group:clearUnread', { groupId }),
  clearGroupHistory: (groupId) => ipcRenderer.invoke('group:clearHistory', { groupId }),
  sendGroupText: (groupId, text, needRead) =>
    ipcRenderer.invoke('group:sendText', { groupId, text, needRead }),
  sendGroupFiles: (groupId, paths, text) =>
    ipcRenderer.invoke('group:sendFiles', { groupId, paths, text }),
  openPath: (target) => ipcRenderer.invoke('shell:openPath', { target }),
  showItem: (target) => ipcRenderer.invoke('shell:showItem', { target }),
  openExternal: (url) => ipcRenderer.invoke('shell:openExternal', { url }),
  quit: () => ipcRenderer.invoke('app:quit'),
  minimize: () => ipcRenderer.invoke('app:minimize'),
  toggleMaximize: () => ipcRenderer.invoke('app:toggleMaximize'),
  closeWindow: () => ipcRenderer.invoke('app:close'),
  version: () => ipcRenderer.invoke('app:version'),
  openLogs: () => ipcRenderer.invoke('app:openLogs'),
  log: (level, message) => ipcRenderer.send('log:renderer', { level, message }),
});
