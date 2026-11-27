#!/bin/bash
set -euo pipefail

# 用法: build-app.sh [arm64|x64|all]
# 不带参数时构建当前机器架构的包
# 产物输出到 release/packages/（最终包）与 release/work/（中间产物），均不上传开源仓库。

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/release/packages"      # 最终安装包
WORK="$ROOT/release/work"          # 中间产物（.app 等）
CACHE="$ROOT/release/cache/electron" # Electron 发行版缓存
VERSION="$(node -p "require('$ROOT/package.json').version")"
ELECTRON_VERSION="$(node -p "require('$ROOT/node_modules/electron/package.json').version")"
ELECTRON_APP="$ROOT/node_modules/electron/dist/Electron.app"

mkdir -p "$BUILD" "$WORK" "$CACHE"

if [ ! -d "$ELECTRON_APP" ]; then
  echo "未找到 Electron，请先执行 npm install" >&2
  exit 1
fi

host_arch() {
  case "$(uname -m)" in
    arm64 | aarch64) echo arm64 ;;
    *) echo x64 ;;
  esac
}

binary_arch() {
  case "$1" in
    arm64) echo arm64 ;;
    x64) echo x86_64 ;;
  esac
}

# 返回指定架构的 Electron.app 路径；本机没有时从镜像下载到缓存目录
ensure_electron() {
  local arch="$1"
  local want
  want="$(binary_arch "$arch")"
  local bin="$ELECTRON_APP/Contents/MacOS/Electron"

  if [ -f "$bin" ] && file "$bin" | grep -q "$want"; then
    echo "$ELECTRON_APP"
    return 0
  fi

  local dir="$CACHE/electron-$ELECTRON_VERSION-darwin-$arch"
  if [ ! -d "$dir/Electron.app" ]; then
    mkdir -p "$CACHE"
    local zip="$CACHE/electron-v$ELECTRON_VERSION-darwin-$arch.zip"
    if [ ! -f "$zip" ]; then
      echo "下载 Electron $ELECTRON_VERSION ($arch)…" >&2
      curl -fL --retry 3 --connect-timeout 20 -o "$zip.part" \
        "https://npmmirror.com/mirrors/electron/$ELECTRON_VERSION/electron-v$ELECTRON_VERSION-darwin-$arch.zip" ||
        curl -fL --retry 3 --connect-timeout 20 -o "$zip.part" \
          "https://github.com/electron/electron/releases/download/v$ELECTRON_VERSION/electron-v$ELECTRON_VERSION-darwin-$arch.zip"
      mv "$zip.part" "$zip"
    fi
    rm -rf "$dir"
    mkdir -p "$dir"
    unzip -q "$zip" -d "$dir"
  fi
  echo "$dir/Electron.app"
}

build_one() {
  local ARCH="$1"
  local OUT="$WORK/$ARCH"
  local APP="$OUT/秋鸿.app"
  local SRC
  SRC="$(ensure_electron "$ARCH")"

  echo "==> 构建 $ARCH 包"
  rm -rf "$OUT"
  mkdir -p "$OUT"
  cp -R "$SRC" "$APP"

  local RES="$APP/Contents/Resources"
  mkdir -p "$RES/app"
  cp "$ROOT/package.json" "$RES/app/package.json"
  cp -R "$ROOT/src" "$RES/app/src"
  # 许可协议必须随包分发：放进 asar 供程序读取，同时在 Resources 下留一份可见副本
  cp "$ROOT/LICENSE" "$RES/app/LICENSE"
  cp "$ROOT/LICENSE" "$RES/LICENSE.txt"
  mkdir -p "$RES/app/node_modules"
  cp -R "$ROOT/node_modules/iconv-lite" "$RES/app/node_modules/iconv-lite"
  # iconv-lite 0.6 依赖 safer-buffer，漏拷会导致主进程启动时报 Cannot find module
  cp -R "$ROOT/node_modules/safer-buffer" "$RES/app/node_modules/safer-buffer"
  cp -R "$ROOT/node_modules/libsodium-wrappers-sumo" "$RES/app/node_modules/libsodium-wrappers-sumo"
  cp -R "$ROOT/node_modules/libsodium-sumo" "$RES/app/node_modules/libsodium-sumo"

  # .DS_Store 清理必须在 asar 打包之前，否则会被封进 asar 内部再也清不掉
  find "$RES/app" -name ".DS_Store" -delete 2>/dev/null || true
  # 打包为 asar：文件数从上千降到 1 个，减少安装与首次启动的 IO 开销
  if [ -x "$ROOT/node_modules/.bin/asar" ]; then
    "$ROOT/node_modules/.bin/asar" pack "$RES/app" "$RES/app.asar" >/dev/null
    rm -rf "$RES/app"
  fi

  # 生成应用图标与托盘图标（秋鸿飞鸟标识）
  node "$ROOT/scripts/make-icons.js"

  # 生成 icns
  local ICONSET="$WORK/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  # 1024 母版由 make-icons 生成于 scripts/assets（不进包），运行期 icon.png 仅 256
  local ICON_MASTER="$ROOT/scripts/assets/icon-1024.png"
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" "$ICON_MASTER" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    local d=$((s * 2))
    sips -z "$d" "$d" "$ICON_MASTER" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$RES/AppIcon.icns"
  rm -rf "$ICONSET"
  # 自造 AppIcon.icns 后，Electron 自带的 electron.icns（约 268KB）成为死文件
  rm -f "$RES/electron.icns"

  local PLIST="$APP/Contents/Info.plist"
  local PB=/usr/libexec/PlistBuddy
  $PB -c "Set :CFBundleName 秋鸿" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleName string 秋鸿" "$PLIST"
  $PB -c "Set :CFBundleDisplayName 秋鸿" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleDisplayName string 秋鸿" "$PLIST"
  # Bundle ID 变更说明：macOS 按 Bundle ID 缓存应用图标，旧 id 一旦缓存错误图标很难刷掉。
  $PB -c "Set :CFBundleIdentifier com.qiuhong.im" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleIdentifier string com.qiuhong.im" "$PLIST"
  $PB -c "Set :CFBundleShortVersionString $VERSION" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleShortVersionString string $VERSION" "$PLIST"
  $PB -c "Set :CFBundleVersion $VERSION" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleVersion string $VERSION" "$PLIST"
  $PB -c "Set :CFBundleIconFile AppIcon" "$PLIST" 2>/dev/null || $PB -c "Add :CFBundleIconFile string AppIcon" "$PLIST"
  $PB -c "Set :NSLocalNetworkUsageDescription 秋鸿需要在局域网内发现同事并直接传输消息和文件。" "$PLIST" 2>/dev/null || $PB -c "Add :NSLocalNetworkUsageDescription string 秋鸿需要在局域网内发现同事并直接传输消息和文件。" "$PLIST"
  $PB -c "Set :NSHighResolutionCapable true" "$PLIST" 2>/dev/null || true

  # 裁剪 Electron 自带的多语言资源与无关文件（仅保留中英文，减小约 20MB）
  find "$APP" -type d -name "*.lproj" 2>/dev/null | while read -r lproj; do
    case "$(basename "$lproj")" in
      en.lproj | zh_CN.lproj | Base.lproj) ;;
      *) rm -rf "$lproj" ;;
    esac
  done
  find "$APP" -name ".DS_Store" -delete 2>/dev/null || true
  rm -f "$RES/default_app.asar"

  # 清理原有签名并做 ad-hoc 签名，避免本机运行被直接拦截
  codesign --remove-signature "$APP" 2>/dev/null || true
  find "$APP/Contents/Frameworks" -name "*.app" -maxdepth 3 -type d 2>/dev/null | while read -r helper; do
    codesign --remove-signature "$helper" 2>/dev/null || true
  done
  codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true

  # 只为本机架构的包注册 LaunchServices，避免两个同 Bundle ID 的应用互相覆盖
  if [ "$ARCH" = "$(host_arch)" ]; then
    touch "$APP"
    local LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
    if [ -x "$LSREGISTER" ]; then
      "$LSREGISTER" -f "$APP" >/dev/null 2>&1 || true
    fi
  fi

  # 打包 DMG：卷内为「秋鸿.app + Applications 快捷方式」，按 macOS 习惯拖拽安装
  local DMG="$BUILD/秋鸿-$VERSION-$ARCH.dmg"
  local STAGE="$WORK/.stage-$ARCH"
  rm -f "$DMG"
  rm -rf "$STAGE"
  mkdir -p "$STAGE"
  ditto "$APP" "$STAGE/秋鸿.app"
  ln -s /Applications "$STAGE/Applications"
  # 系统磁盘映像服务异常时 hdiutil 会无限挂起，先探测，不可用就改出 ZIP
  if dmg_available; then
    hdiutil create -volname "秋鸿" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
    echo "已生成: $DMG"
    du -sh "$DMG"
  else
    local ZIP="$BUILD/秋鸿-$VERSION-$ARCH.zip"
    rm -f "$ZIP"
    ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"
    echo "磁盘映像服务不可用，已改为 ZIP: $ZIP"
    du -sh "$ZIP"
  fi
  rm -rf "$STAGE"
  echo "已生成: $APP"
  du -sh "$APP"
}

# 探测系统磁盘映像服务是否可用（异常时 hdiutil 会永久挂起）
dmg_available() {
  local probe="$WORK/.dmg-probe.dmg"
  rm -f "$probe"
  hdiutil create -size 20m -fs HFS+ -volname qh-probe "$probe" >/dev/null 2>&1 &
  local pid=$!
  local i=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$i" -ge 20 ]; then
      kill -9 "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      rm -f "$probe"
      return 1
    fi
    sleep 1
    i=$((i + 1))
  done
  wait "$pid" 2>/dev/null
  local rc=$?
  rm -f "$probe"
  return $rc
}

ARG="${1:-}"
case "$ARG" in
  "") build_one "$(host_arch)" ;;
  all)
    build_one arm64
    build_one x64
    ;;
  arm64 | x64) build_one "$ARG" ;;
  *)
    echo "用法: $0 [arm64|x64|all]" >&2
    exit 1
    ;;
esac
