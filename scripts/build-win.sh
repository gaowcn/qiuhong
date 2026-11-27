#!/usr/bin/env bash
# 构建 Windows 免安装包（zip）：在 macOS 上即可完成，无需 Windows 机器
# 用法: build-win.sh [x64|ia32|arm64|all]
# zip 内层目录固定为 qiuhong-<版本号>-<内核标识>，解压后不会出现一堆散文件。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/release/packages"        # 最终安装包
WORK="$ROOT/release/work"            # 中间产物
CACHE="$ROOT/release/cache/electron" # Electron 发行版缓存
VERSION=$(node -p "require('$ROOT/package.json').version")
ELECTRON_VERSION=$(node -p "require('$ROOT/package.json').devDependencies.electron.replace(/^[^0-9]*/, '')")
ARCH="${1:-x64}"

mkdir -p "$BUILD" "$WORK" "$CACHE"

build_one() {
  local ARCH="$1"
  local ZIP="electron-v$ELECTRON_VERSION-win32-$ARCH.zip"
  local OUT="$WORK/win-$ARCH"
  # 内层目录名：qiuhong-版本号-内核标识
  local FOLDER="qiuhong-$VERSION-$ARCH"
  local PACKAGE="$BUILD/$FOLDER.zip"

  if [ ! -f "$CACHE/$ZIP" ]; then
    echo "==> 下载 Electron $ELECTRON_VERSION win32-$ARCH"
    curl -fL --retry 2 -o "$CACHE/$ZIP" \
      "https://npmmirror.com/mirrors/electron/$ELECTRON_VERSION/$ZIP" \
      || curl -fL --retry 2 -o "$CACHE/$ZIP" \
      "https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION/$ZIP"
  fi

  echo "==> 组装 Windows 目录 ($ARCH)"
  rm -rf "$OUT"
  mkdir -p "$OUT"
  ditto -x -k "$CACHE/$ZIP" "$OUT"

  RES="$OUT/resources"
  rm -rf "$RES/app" "$RES/default_app.asar"
  mkdir -p "$RES/app"
  cp "$ROOT/package.json" "$RES/app/package.json"
  cp -R "$ROOT/src" "$RES/app/src"
  # 许可协议必须随包分发：放进 asar 供程序读取，同时在 resources 下留一份可见副本
  cp "$ROOT/LICENSE" "$RES/app/LICENSE"
  cp "$ROOT/LICENSE" "$RES/LICENSE.txt"
  mkdir -p "$RES/app/node_modules"
  cp -R "$ROOT/node_modules/iconv-lite" "$RES/app/node_modules/iconv-lite"
  # iconv-lite 0.6 依赖 safer-buffer，漏拷会导致主进程启动时报 Cannot find module
  cp -R "$ROOT/node_modules/safer-buffer" "$RES/app/node_modules/safer-buffer"
  cp -R "$ROOT/node_modules/libsodium-wrappers-sumo" "$RES/app/node_modules/libsodium-wrappers-sumo"
  cp -R "$ROOT/node_modules/libsodium-sumo" "$RES/app/node_modules/libsodium-sumo"

  node "$ROOT/scripts/make-icons.js"

  # .DS_Store 清理必须在 asar 打包之前，否则会被封进 asar 内部再也清不掉
  find "$RES/app" -name ".DS_Store" -delete 2>/dev/null || true

  if [ -x "$ROOT/node_modules/.bin/asar" ]; then
    "$ROOT/node_modules/.bin/asar" pack "$RES/app" "$RES/app.asar" >/dev/null
    rm -rf "$RES/app"
  fi

  # 语言包只保留中英文，删掉无关文件
  find "$OUT/locales" -type f ! -name 'en-US.pak' ! -name 'zh-CN.pak' -delete 2>/dev/null || true
  find "$OUT" -name '.DS_Store' -delete 2>/dev/null || true

  mv "$OUT/electron.exe" "$OUT/qiuhong.exe"

  # exe 内嵌图标：用 resedit 直接改写 PE 资源，macOS 上无需 wine
  if [ -f "$ROOT/node_modules/resedit/package.json" ]; then
    node "$ROOT/scripts/set-win-icon.js" "$OUT/qiuhong.exe" "$ROOT/src/renderer/assets/icon.ico"
  else
    echo "未安装 resedit，exe 将保留 Electron 默认图标（执行 npm install 后可修复）" >&2
  fi

  STAGE="$WORK/.stage-windows-$ARCH"
  rm -rf "$STAGE"
  mkdir -p "$STAGE"
  cp -R "$OUT" "$STAGE/$FOLDER"

  cd "$STAGE"
  rm -f "$PACKAGE"
  zip -qr "$PACKAGE" "$FOLDER"
  cd "$ROOT"
  rm -rf "$STAGE"
  echo "已生成: $PACKAGE"
  du -sh "$PACKAGE"
}

case "$ARCH" in
  all)
    build_one x64
    build_one ia32
    build_one arm64
    ;;
  x64 | ia32 | arm64) build_one "$ARCH" ;;
  *)
    echo "用法: $0 [x64|ia32|arm64|all]" >&2
    exit 1
    ;;
esac
