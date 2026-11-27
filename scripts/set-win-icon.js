'use strict';

// 把秋鸿图标写入 Windows exe 资源，无需 wine / rcedit
const fs = require('fs');

function main() {
  const [exePath, icoPath] = process.argv.slice(2);
  if (!exePath || !icoPath) {
    throw new Error('用法: node set-win-icon.js <exe> <ico>');
  }
  const { NtExecutable, NtExecutableResource, Resource, Data } = require('resedit');
  const exe = NtExecutable.from(fs.readFileSync(exePath), { ignoreCert: true });
  const res = NtExecutableResource.from(exe);
  const iconFile = Data.IconFile.from(fs.readFileSync(icoPath));
  const icons = iconFile.icons.map((icon) => icon.data);
  const groups = Resource.IconGroupEntry.fromEntries(res.entries);
  if (!groups.length) throw new Error('exe 中没有图标资源组');
  for (const group of groups) {
    Resource.IconGroupEntry.replaceIconsForResource(res.entries, group.id, group.lang, icons);
  }
  res.outputResource(exe);
  fs.writeFileSync(exePath, Buffer.from(exe.generate()));
  console.log('已写入 exe 图标:', exePath);
}

try {
  main();
} catch (err) {
  console.error('写入 exe 图标失败:', err && err.message ? err.message : err);
  process.exit(1);
}
