#!/usr/bin/env bash
# Nekoray CI build + publish — ALL variable logic lives here and in
# ci/release_config.txt / release_channel.txt. The frozen workflow
# shell only checks out the repo and runs this script; it must never
# need editing again. Muse can edit/push this file freely.
# Env in: INPUT_VERSION (optional), REF_TYPE, REF_NAME, GH_TOKEN,
#         GITHUB_REPOSITORY, GITHUB_WORKSPACE.
# CI_DRY_RUN=1: resolve version/channel/title/publish plan, print, exit.
set -euo pipefail
ROOT="$(pwd)"
# shellcheck disable=SC1091
source "$ROOT/ci/release_config.txt"
# Repo checkout sits at $ROOT; build steps expect build-root/nekoray
# with pinned sibling repos next to it.
mkdir -p build-root
[ -e build-root/nekoray ] || ln -s "$ROOT" build-root/nekoray

if [ -n "${INPUT_VERSION:-}" ]; then
  V="${INPUT_VERSION:-}"
elif [ "${REF_TYPE:-branch}" = "tag" ]; then
  V="${REF_NAME:-}"
else
  V="$(cat build-root/nekoray/nekoray_version.txt)"
fi
V="${V#v}"                      # v2.28-mod7 -> 2.28-mod7
VERSION="$V"
if [ "${REF_TYPE:-branch}" = "tag" ]; then
  TAG="${REF_NAME:-}"
else
  TAG="$V"
fi
# CMake reads this at configure time; make title match the tag.
printf '%s' "$V" > build-root/nekoray/nekoray_version.txt
# Channel from editable repo file; missing file = prerelease.
CHANNEL="prerelease"
if [ -f build-root/nekoray/release_channel.txt ]; then
  CHANNEL="$(awk 'NF && $1 !~ /^#/ {print tolower($1); exit}' \
    build-root/nekoray/release_channel.txt)"
fi
case "$CHANNEL" in
  prerelease)
    PRERELEASE="true"
    MAKE_LATEST="false"
    TITLE="Nekoray $V — PRE-RELEASE"
    BANNER="PRE-RELEASE (untested): modded Nekoray $V for Windows x64 (portable). Promote to latest only after Windows test (edit release_admin.txt, no rebuild)."
    ;;
  stable)
    PRERELEASE="false"
    MAKE_LATEST="true"
    TITLE="Nekoray $V"
    BANNER="Stable release: modded Nekoray $V for Windows x64 (portable)."
    ;;
  *)
    echo "::error::release_channel.txt must contain 'prerelease' or 'stable', got '$CHANNEL'"
    exit 1
    ;;
esac
echo "Building Nekoray $V (channel: $CHANNEL)"

if [ "${CI_DRY_RUN:-}" = "1" ]; then
  echo "DRY-RUN version=$VERSION tag=$TAG prerelease=$PRERELEASE make_latest=$MAKE_LATEST"
  echo "DRY-RUN title=$TITLE"
  echo "DRY-RUN banner=$BANNER"
  echo "DRY-RUN publish: gh release create/edit $TAG nekoray-$VERSION-windows64.zip SHA256SUMS.txt"
  exit 0
fi

echo "== Install cross toolchain (MinGW + host Qt tools) =="
sudo apt-get update -qq
sudo apt-get install -y -qq \
  mingw-w64 qtbase5-dev qttools5-dev-tools \
  ninja-build p7zip-full innoextract zip unzip curl git
x86_64-w64-mingw32-g++-posix --version | head -1
echo "== Restore binary assets + submodules from upstream+patch =="
V="$VERSION"
PATCH="build-root/nekoray/patches/nekoray-${V}.patch"
if [ ! -f "$PATCH" ]; then
  echo "::error::Missing $PATCH — push the patch for $V before tagging."
  ls build-root/nekoray/patches/ || true
  exit 1
fi
git clone --branch 2.28 --depth 1 https://github.com/MatsuriDayo/nekoray.git upstream
git -C upstream submodule update --init --depth 1
git -C upstream apply "$(pwd)/$PATCH"
# submodules (not present in this repo)
rm -rf build-root/nekoray/3rdparty/QHotkey build-root/nekoray/3rdparty/qjs
cp -a upstream/3rdparty/QHotkey upstream/3rdparty/qjs build-root/nekoray/3rdparty/
# binary assets only (png/ico/qm/icns), never overwrite text
(cd upstream && find . -path ./.git -prune -o -type f \
   \( -iname '*.png' -o -iname '*.ico' -o -iname '*.qm' -o -iname '*.icns' \) -print) |
while read -r f; do
  mkdir -p "build-root/nekoray/$(dirname "$f")"
  cp "upstream/$f" "build-root/nekoray/$f"
done
echo "flags restored: $(ls build-root/nekoray/res/flags/*.png | wc -l)"
echo "== Fetch pinned Go sibling repos + apply core patches =="
cd build-root
fetch_pinned() {  # name url sha
  git clone --no-checkout "$2" "$1"
  git -C "$1" checkout -q "$3" || { git -C "$1" fetch -q origin "$3" && git -C "$1" checkout -q "$3"; }
}
fetch_pinned sing-box-extra https://github.com/MatsuriDayo/sing-box-extra.git ae31f9f1f745c88fc9430ad5903116536e88bab4
fetch_pinned sing-box  https://github.com/MatsuriDayo/sing-box.git  6a21c618413c25c026953ce754c0ddfb1187c426
fetch_pinned sing-dns  https://github.com/SagerNet/sing-dns.git     63790a1843f8255ef4eae2e35e072c37ba8b72d1
fetch_pinned libneko   https://github.com/MatsuriDayo/libneko.git   9d7e3f3a79d170452e08c2ca926dcd8c4f9ff061
fetch_pinned v2ray-core https://github.com/MatsuriDayo/v2ray-core.git 8134d3cc23aa6b8e2a056887addf22d7d22bd969
git -C v2ray-core apply ../nekoray/patches/v2ray-core-process-routing.patch
git -C sing-box   apply ../nekoray/patches/sing-box-process-case.patch
cd "$ROOT"  # mod32 fix: all later paths are repo-root relative (cache too)
echo "== Install Go 1.20.14 + 1.23.4 =="
mkdir -p "$HOME/go-dist"
curl -fsSL https://go.dev/dl/go1.20.14.linux-amd64.tar.gz | tar -xz -C "$HOME/go-dist"
mv "$HOME/go-dist/go" "$HOME/go-dist/go1.20"
curl -fsSL https://go.dev/dl/go1.23.4.linux-amd64.tar.gz | tar -xz -C "$HOME/go-dist"
mv "$HOME/go-dist/go" "$HOME/go-dist/go1.23"
"$HOME/go-dist/go1.20/bin/go" version
"$HOME/go-dist/go1.23/bin/go" version
echo "== Download Qt 5.15.2 MinGW x64 =="
if [ ! -d toolchain/qt/5.15.2/mingw81_64 ]; then
  mkdir -p toolchain/qt
  base="https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt5_5152/qt.qt5.5152.win64_mingw81"
  for m in qtbase qtsvg qttools qtimageformats; do
    # Archive names per qt5_5152/Updates.xml (note the doubled
    # "-Windows-Windows_10" segments; dropping one 404s).
    url="$base/5.15.2-0-202011130602${m}-Windows-Windows_10-Mingw-Windows-Windows_10-X86_64.7z"
    echo "Downloading $url"
    if ! curl -fsSL -o "/tmp/$m.7z" "$url"; then
      echo "::error::Qt download failed for module $m: $url"
      exit 1
    fi
    7z x -y -otoolchain/qt "/tmp/$m.7z" >/dev/null
  done
fi
ls toolchain/qt/5.15.2/mingw81_64/bin/Qt5Core.dll
echo "== Build C++ deps (zxing-cpp, yaml-cpp, protobuf) =="
PREFIX="$ROOT/deps-built"
cat > "$ROOT/mingw-toolchain.cmake" <<EOF
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc-posix)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++-posix)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32
    $ROOT/toolchain/qt/5.15.2/mingw81_64
    $PREFIX)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
EOF
if [ -f "$PREFIX/bin/protoc.exe" ] && [ -d "$PREFIX/lib/cmake" ]; then
  echo "deps restored from cache"
else
mkdir -p deps-src "$PREFIX"
cd deps-src
curl -fsSL -o zxing.zip https://github.com/zxing-cpp/zxing-cpp/archive/refs/tags/v2.0.0.zip
curl -fsSL -o yaml.zip  https://github.com/jbeder/yaml-cpp/archive/refs/tags/yaml-cpp-0.7.0.zip
unzip -q zxing.zip; unzip -q yaml.zip
git clone --depth 1 --branch v21.4 https://github.com/protocolbuffers/protobuf.git
cd "$ROOT"
# host protoc first (same version) for code generation
cmake -S deps-src/protobuf -B build-protobuf-host -GNinja \
  -DCMAKE_BUILD_TYPE=Release -Dprotobuf_BUILD_TESTS=OFF -Dprotobuf_BUILD_SHARED_LIBS=OFF
cmake --build build-protobuf-host -j"$(nproc)" --target protoc
for spec in "zxing-cpp-2.0.0:-DBUILD_EXAMPLES=OFF -DBUILD_BLACKBOX_TESTS=OFF" \
            "yaml-cpp-yaml-cpp-0.7.0:-DBUILD_TESTING=OFF -DYAML_CPP_BUILD_TESTS=OFF"; do
  src="${spec%%:*}"; opts="${spec#*:}"
  cmake -S "deps-src/$src" -B "build-$src" -GNinja \
    -DCMAKE_TOOLCHAIN_FILE="$ROOT/mingw-toolchain.cmake" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF $opts \
    -DCMAKE_INSTALL_PREFIX="$PREFIX"
  cmake --build "build-$src" -j"$(nproc)"
  cmake --install "build-$src"
done
cmake -S deps-src/protobuf -B build-protobuf-cross -GNinja \
  -DCMAKE_TOOLCHAIN_FILE="$ROOT/mingw-toolchain.cmake" \
  -DCMAKE_BUILD_TYPE=Release -Dprotobuf_BUILD_TESTS=OFF \
  -Dprotobuf_BUILD_SHARED_LIBS=OFF -Dprotobuf_MSVC_STATIC_RUNTIME=OFF \
  -DCMAKE_INSTALL_PREFIX="$PREFIX"
cmake --build build-protobuf-cross -j"$(nproc)"
cmake --install build-protobuf-cross
# protobuf_generate() invokes the installed protoc.exe; wrap host protoc
[ -f "$PREFIX/bin/protoc.exe" ] && mv "$PREFIX/bin/protoc.exe" "$PREFIX/bin/protoc-windows.exe"
# versioned name is what the imported protobuf::protoc target points at
for n in protoc.exe protoc.exe-3.21.4.0; do
  printf '#!/bin/sh\nexec %s/build-protobuf-host/protoc "$@"\n' "$ROOT" > "$PREFIX/bin/$n"
  chmod +x "$PREFIX/bin/$n"
done
ls "$PREFIX/lib/cmake"
fi
echo "== Build GUI (nekoray.exe) =="
cmake -S build-root/nekoray -B build-gui -GNinja \
  -DCMAKE_TOOLCHAIN_FILE="$PWD/mingw-toolchain.cmake" \
  -DCMAKE_BUILD_TYPE=Release \
  -DNKR_CROSS=1 \
  -DNKR_LIBS="$PWD/deps-built" \
  -DCMAKE_PREFIX_PATH="$PWD/toolchain/qt/5.15.2/mingw81_64;$PWD/deps-built"
cmake --build build-gui -j"$(nproc)"
x86_64-w64-mingw32-strip build-gui/nekoray.exe
ls -lh build-gui/nekoray.exe
echo "== Build original Go cores (nekoray_core / nekobox_core / updater) =="
(cd build-root/nekoray && GOOS=windows GOARCH=amd64 PATH="$HOME/go-dist/go1.20/bin:$PATH" bash libs/build_go.sh)
ls -lh build-root/nekoray/deployment/windows64/
echo "== Build sshcore + wgcore + appcore + dnstt-client =="
export PATH="$HOME/go-dist/go1.23/bin:$PATH"
export GOTOOLCHAIN=auto   # wgcore needs Go 1.25; fetched automatically
mkdir -p extra-cores
(cd build-root/nekoray/go/cmd/sshcore && \
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o "$ROOT/extra-cores/sshcore.exe" .)
(cd build-root/nekoray/go/cmd/wgcore && \
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o "$ROOT/extra-cores/wgcore.exe" .)
(cd build-root/nekoray/go/cmd/appcore && \
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o "$ROOT/extra-cores/appcore.exe" .)
git clone https://www.bamsoftware.com/git/dnstt.git dnstt-src
git -C dnstt-src checkout -q v1.20260501.0
(cd dnstt-src && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" \
  -o "$ROOT/extra-cores/dnstt-client.exe" ./dnstt-client)
ls -lh extra-cores/
echo "== Download pinned official cores + DLLs (hash-verified) =="
mkdir -p dl bundle/nekoray
dl() { curl -fsSL -o "dl/$1" "$2"; echo "$3  dl/$1" | sha256sum -c -; }
dl hysteria2.exe        "$HYSTERIA_URL"      "$HYSTERIA_SHA256"
dl xray.zip             "$XRAY_URL"          "$XRAY_ZIP_SHA256"
dl xray-legacy.zip      "$XRAY_LEGACY_URL"   "$XRAY_LEGACY_ZIP_SHA256"
dl sing-box.zip         "$SINGBOX_URL"       "$SINGBOX_ZIP_SHA256"
dl slipstream-client.exe "$SLIPSTREAM_URL"   "$SLIPSTREAM_SHA256"
dl official228.zip      "$OFFICIAL228_URL"   "$OFFICIAL228_SHA256"
dl openssl.exe          "$OPENSSL_URL"       "$OPENSSL_SHA256"
dl python-embed.zip     "$PYTHON_EMBED_URL"  "$PYTHON_EMBED_SHA256"
dl windivert.zip        "$WINDIVERT_URL"     "$WINDIVERT_ZIP_SHA256"
unzip -q -o dl/xray.zip xray.exe -d dl/xray
unzip -q -o dl/xray-legacy.zip xray.exe -d dl/xray-legacy
unzip -q -o dl/sing-box.zip -d dl/sing-box
unzip -q -o dl/official228.zip -d dl/official228
unzip -q -o dl/python-embed.zip vcruntime140.dll -d dl/python
unzip -q -o dl/windivert.zip -d dl/windivert
innoextract -q -d dl/openssl dl/openssl.exe
cp dl/hysteria2.exe dl/slipstream-client.exe bundle/nekoray/
cp dl/xray/xray.exe bundle/nekoray/xray.exe
cp dl/xray-legacy/xray.exe bundle/nekoray/xray-legacy.exe
cp "$(find dl/sing-box -name sing-box.exe | head -1)" bundle/nekoray/ovpncore.exe
# mod39: VPN sidecar = same official sing-box 1.14.11 as its own
# exe (main/private nekobox_core stays old format). libcronet is
# its dynamically-loaded companion from the same verified ZIP.
cp "$(find dl/sing-box -name sing-box.exe | head -1)" bundle/nekoray/singbox_core.exe
cp "$(find dl/sing-box -name libcronet.dll | head -1)" bundle/nekoray/libcronet.dll
cp "$(find dl/sing-box -name LICENSE | head -1)" bundle/nekoray/LICENSE-sing-box.txt
cp dl/python/vcruntime140.dll bundle/nekoray/
cp dl/windivert/WinDivert-2.2.2-A/x64/WinDivert.dll \
   dl/windivert/WinDivert-2.2.2-A/x64/WinDivert64.sys bundle/nekoray/
cp dl/windivert/WinDivert-2.2.2-A/LICENSE bundle/nekoray/WinDivert-LICENSE.txt
cp dl/openssl/app/bin/libssl-1_1-x64.dll dl/openssl/app/bin/libcrypto-1_1-x64.dll bundle/nekoray/
# geo data + icons + translation: unchanged from official 2.28 ZIP
OFF="$(find dl/official228 -name geoip.dat | head -1 | xargs dirname)"
cp "$OFF"/geoip.dat "$OFF"/geosite.dat "$OFF"/geoip.db "$OFF"/geosite.db \
   "$OFF"/nekoray.png "$OFF"/nekobox.png "$OFF"/qtbase_zh_CN.qm bundle/nekoray/
echo "== Assemble portable bundle + ZIP + checksums =="
V="$VERSION"
B=bundle/nekoray
cp build-gui/nekoray.exe "$B/"
cp build-root/nekoray/deployment/windows64/nekoray_core.exe \
   build-root/nekoray/deployment/windows64/nekobox_core.exe \
   build-root/nekoray/deployment/windows64/updater.exe "$B/"
cp extra-cores/sshcore.exe extra-cores/wgcore.exe extra-cores/appcore.exe extra-cores/dnstt-client.exe "$B/"
QT=toolchain/qt/5.15.2/mingw81_64
cp "$QT"/bin/Qt5Core.dll "$QT"/bin/Qt5Gui.dll "$QT"/bin/Qt5Widgets.dll \
   "$QT"/bin/Qt5Network.dll "$QT"/bin/Qt5Svg.dll \
   "$QT"/bin/libEGL.dll "$QT"/bin/libGLESv2.dll "$B/"
mkdir -p "$B/platforms" "$B/styles" "$B/imageformats" "$B/iconengines" "$B/bearer"
cp "$QT"/plugins/platforms/qwindows.dll "$B/platforms/"
cp "$QT"/plugins/styles/qwindowsvistastyle.dll "$B/styles/"
cp "$QT"/plugins/imageformats/qgif.dll "$QT"/plugins/imageformats/qico.dll \
   "$QT"/plugins/imageformats/qjpeg.dll "$QT"/plugins/imageformats/qsvg.dll \
   "$QT"/plugins/imageformats/qwebp.dll "$B/imageformats/"
cp "$QT"/plugins/iconengines/qsvgicon.dll "$B/iconengines/"
cp "$QT"/plugins/bearer/qgenericbearer.dll "$B/bearer/"
# MinGW runtime DLLs from the runner's mingw-w64
for dll in libgcc_s_seh-1.dll libstdc++-6.dll libwinpthread-1.dll; do
  src="$(find /usr/lib/gcc/x86_64-w64-mingw32 /usr/x86_64-w64-mingw32 \
          -name "$dll" 2>/dev/null | grep -v debug | head -1)"
  [ -n "$src" ] || { echo "::error::missing MinGW runtime $dll"; exit 1; }
  cp "$src" "$B/"
done
cp build-root/nekoray/README.md "$B/README-${V}.md"
# completeness gate: every file the shipped ZIP has must exist
for f in nekoray.exe nekoray_core.exe nekobox_core.exe updater.exe \
         sshcore.exe wgcore.exe appcore.exe WinDivert.dll WinDivert64.sys \
         WinDivert-LICENSE.txt dnstt-client.exe slipstream-client.exe \
         hysteria2.exe xray.exe xray-legacy.exe ovpncore.exe singbox_core.exe \
         libcronet.dll LICENSE-sing-box.txt \
         geoip.dat geosite.dat geoip.db geosite.db \
         nekoray.png nekobox.png qtbase_zh_CN.qm \
         Qt5Core.dll Qt5Gui.dll Qt5Widgets.dll Qt5Network.dll Qt5Svg.dll \
         libEGL.dll libGLESv2.dll libgcc_s_seh-1.dll libstdc++-6.dll \
         libwinpthread-1.dll libssl-1_1-x64.dll libcrypto-1_1-x64.dll \
         vcruntime140.dll platforms/qwindows.dll \
         styles/qwindowsvistastyle.dll imageformats/qgif.dll \
         imageformats/qico.dll imageformats/qjpeg.dll \
         imageformats/qsvg.dll imageformats/qwebp.dll \
         iconengines/qsvgicon.dll bearer/qgenericbearer.dll \
         "README-${V}.md"; do
  [ -s "$B/$f" ] || { echo "::error::bundle missing $f"; exit 1; }
done
ZIP="nekoray-${V}-windows64.zip"
(cd bundle && zip -qr "../$ZIP" nekoray)
sha256sum "$ZIP" > SHA256SUMS.txt
cat SHA256SUMS.txt; ls -lh "$ZIP"
ZIP_NAME="$ZIP"

echo "== Publish GitHub Release =="
NOTES="$BANNER
Original look and behavior kept, with modern protocol support
and UI/routing improvements added.

Download \`$ZIP_NAME\`, extract fresh, and copy your old \`config\`
folder over. Unsigned exe; SmartScreen may warn. Verify the
download against \`SHA256SUMS.txt\`.

Built automatically by GitHub Actions from this repository's
source (see REBUILD.md). Source: this repo at this tag."
if gh release view "$TAG" >/dev/null 2>&1; then
  gh release upload "$TAG" "$ZIP_NAME" SHA256SUMS.txt --clobber
  gh release edit "$TAG" --title "$TITLE" --notes "$NOTES" \
    --prerelease="$PRERELEASE" --latest="$MAKE_LATEST"
else
  gh release create "$TAG" "$ZIP_NAME" SHA256SUMS.txt \
    --title "$TITLE" --notes "$NOTES" \
    --prerelease="$PRERELEASE" --latest="$MAKE_LATEST"
fi
echo "Published $TITLE (tag $TAG, prerelease=$PRERELEASE, latest=$MAKE_LATEST)"
