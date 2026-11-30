# eiliash — 自家殼安裝器（iSH 版，期一：連線格）

我們自己寫的裝置安裝殼。裝置通道走**經典 lockdown**：配對檔（經典
plist）＋ LocalDevVPN 回環 10.7.0.1:62078 ＋ StartSession /
StartService。架構案頭見 `OWN-DESK.md`。

期一做的事：讀經典配對檔 → 經 LocalDevVPN 回環連本機 lockdownd
（10.7.0.1:62078）→ StartSession（同連線升 TLS）→
StartService(com.apple.mobile.installation_proxy) 拿到埠。
四格逐格印行，死在哪格就停在哪格、結束碼對版（見文末）。

## 一鍵安裝（在 iSH 裡）

```
wget -qO- https://raw.githubusercontent.com/yongshuai1013/eiliash/main/install.sh | sh
```

`install.sh` 會從本倉庫下載二進制、驗 SHA-256、裝到家目錄，並印
出下一步。腳本不下載、也不產生任何配對檔——配對檔請自行用「檔案」
App 放進 iSH 並改名 `pairing.plist`。

## 二進制

- 版本：`v0.1.2`；二進制即倉庫根目錄的 `eiliash` 檔（i686 musl 全靜態、非 PIE，3,243,444 bytes；iSH 只能跑 32 位 x86，見 OWN-DESK 勘誤）
- 直鏈：https://raw.githubusercontent.com/yongshuai1013/eiliash/v0.1.2/eiliash
- SHA-256：`5faa6d5afe51118185b5c9891a7dc552491c4c66b9c455634d138a0b4ede742e`

## 手動跑法（指令可直接貼）

前置：Wi-Fi 已連、LocalDevVPN 已按 Connect。
把 `eiliash` 和你的配對檔（UDID 命名的那份 .plist）放進 iSH 家目錄，
配對檔順手複製成固定名字：

```
cp <你的配對檔>.plist pairing.plist
chmod +x eiliash
./eiliash probe --pairing ~/pairing.plist
```

全過時的輸出長這樣（後三行是裝置自報，用來對版）：

```
[1/4] pairing file: ok (HostID ..., SystemBUID ..., UDID ...)
[2/4] connect 10.7.0.1:62078: ok
[3/4] StartSession: ok (session live, connection now TLS)
       UniqueDeviceID = ...
       ProductVersion = 15.8.8
       DeviceName = ...
[4/4] StartService(com.apple.mobile.installation_proxy): PORT <數字> (EnableServiceSSL: true)
PHASE1 OK: pairing -> connect -> StartSession(TLS) -> StartService port <數字>
```

## 量測模式（v0.1.2 起）

`./eiliash probe --pairing ~/pairing.plist --diag`：預設 probe 不變，
diag 額外開 idevice 的 tracing（全文 XML 走 stderr）、錯誤印 Debug
（露出 io kind），再以手寫明文段逐包逐 read 量測（QueryType →
GetValue → StartSession，長度＋本體單次合併寫入），明文全過才跑
TLS A/B（基線／1.2-only／附根鏈／去 SNI）。結束碼 6 ＝ 明文段全過
但 TLS 基線形握手失敗（看 DIAG SUMMARY 行分開關生死）。

## 結束碼

- 0 ＝ 四格全過
- 2 ＝ 配對檔讀不到／格式不對（第 1 格）
- 3 ＝ 連不到 62078（第 2 格；先查 LocalDevVPN 與 Wi-Fi）
- 4 ＝ StartSession 或 TLS 升級失敗（第 3 格）
- 5 ＝ StartService 沒給埠（第 4 格）
- 6 ＝ 僅 --diag：明文段全過、TLS 基線形失敗
- 64 ＝ 用法錯誤

## 重編

源碼在 `installer/`，`installer/build-i686.sh` 一鍵重編 iSH 版
（i686-unknown-linux-musl；工具鏈：rustup musl target ＋ clang/llvm
wrapper）。`installer/build.sh` 是 x86_64 版，iSH 跑不了、勿裝。
本機驗證：`installer/tests/` 有 mock lockdownd 與合成配對檔產生器，
期一流程已對 mock 全程跑通（含真 TLS）。
