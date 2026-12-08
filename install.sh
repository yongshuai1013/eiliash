#!/bin/sh
# eiliash 安裝腳本（iSH 專用）
# 從 eiliash 自己的 GitHub 倉庫下載二進制，驗 SHA-256 後裝到家目錄。
# 用法：sh install.sh
set -eu

VERSION="v0.3.10"
URL="https://raw.githubusercontent.com/yongshuai1013/eiliash/${VERSION}/eiliash"
SHA256="379a69f8486b262eb6fe2d6c1daf991ca95163b70005c5016b0af88c1935d32f"
DEST="${HOME}/eiliash"
TMP="${DEST}.download"

echo "eiliash 安裝（${VERSION}）"

# 1. 環境偵測：iSH 是 Alpine 底
if [ ! -d "${HOME}" ]; then
  echo "錯誤：找不到家目錄 HOME=${HOME}" >&2
  exit 1
fi
if [ -f /etc/alpine-release ]; then
  echo "環境：Alpine（iSH）$(cat /etc/alpine-release)"
else
  echo "警告：沒看到 /etc/alpine-release；本腳本是給 iSH（Alpine）用的，仍繼續試。" >&2
fi

# 2. 挑下載工具（wget 優先，沒有才用 curl）
if command -v wget >/dev/null 2>&1; then
  dl() { wget -q -O "$2" "$1"; }
elif command -v curl >/dev/null 2>&1; then
  dl() { curl -fsSL -o "$2" "$1"; }
else
  echo "錯誤：沒有 wget 也沒有 curl；先跑 apk add curl 再重試。" >&2
  exit 1
fi

# 3. 下載
echo "下載：${URL}"
rm -f "${TMP}"
dl "${URL}" "${TMP}"

# 4. SHA-256 驗證，不符即停並刪檔
if ! command -v sha256sum >/dev/null 2>&1; then
  echo "錯誤：沒有 sha256sum 可用；先跑 apk add coreutils 再重試。" >&2
  rm -f "${TMP}"
  exit 1
fi
if echo "${SHA256}  ${TMP}" | sha256sum -c - >/dev/null 2>&1; then
  echo "SHA-256：驗證通過"
else
  echo "錯誤：SHA-256 對不上，下載不完整或檔案被動過手腳，已刪除。" >&2
  rm -f "${TMP}"
  exit 1
fi

# 5. 安裝
mv "${TMP}" "${DEST}"
chmod +x "${DEST}"
echo "已安裝：${DEST}"

# 6. 收尾：有配對檔就直接跑連線測試（probe）
PAIRING="${HOME}/pairing.plist"
if [ -f "${PAIRING}" ]; then
  echo "找到配對檔：${PAIRING}"
  echo "即將執行連線測試（probe）。請先確認 LocalDevVPN 已連上；若連線失敗會回結束碼 3。"
  rc=0
  "${DEST}" probe --pairing "${PAIRING}" || rc=$?
  exit "${rc}"
fi

cat <<'EOF'

還差配對檔，這次先到這裡：
1. 配對檔請自行準備：用「檔案」App 把你的配對檔（.plist）放進 iSH，
   並改名為 pairing.plist、放在家目錄。
   （本腳本不下載、也不產生任何配對檔。）
2. 連上 Wi-Fi，在 LocalDevVPN 按 Connect。
3. 重跑本腳本，就會接著執行連線測試（probe）。
EOF
exit 0
