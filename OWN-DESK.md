# eiliash 自家安裝器 — 架構案頭

日期：2026-11-29。永帥正名 **eiliash**。方向：不移植任何現成商店本體，
照 idevice（裝置側）與 isideload（登入／簽名側）兩家的架構自己寫。
參考材料：`PORT-DESK.md`（前一輪盤點，僅參考）、idevice 0.1.68 與
isideload 0.5.2 的 crates.io 公開源碼（本文 API 以實際下載源碼為準）。

## 1. 目標與分期

目標裝置：iPhone 7／iOS 15.8.8。宿主：先 iSH（x86_64 Linux 模擬、
Alpine musl），原生 Rust 程式。裝置通道：**經典 lockdown**——配對檔
（經典 plist）＋ LocalDevVPN 回環 10.7.0.1:62078 ＋ StartSession /
StartService。今晚真機已證 iSH 內可 TCP 連到 10.7.0.1:62078。

- **期一（本輪）**：連線格。讀配對檔 → TCP 連 62078 → StartSession
  （含 TLS 升級）→ StartService(com.apple.mobile.installation_proxy)
  拿到埠。完成定義即此四格逐格亮。
- **期二**：登入格。照 isideload 架構接 GrandSlam 登入＋anisette＋
  開發者服務（團隊／憑證／App ID／profile），只到「能向 Apple 拿到
  一張可用 profile」為止。
- **期三**：安裝格。簽名（照 isideload 的簽名流程）＋ AFC 上傳 ＋
  installation_proxy Install，一個 IPA 裝上裝置；misagent 刷新路徑
  隨後。

## 2. 模組切分（自家殼）

單一 binary `eiliash`，子命令分期長大：

- `probe`（期一）：上面的連線格，逐格印行、每格獨立結束碼。
- `login`（期二）：帳號登入與 session 保存（憑據不經手落盤以外的
  任何地方；密碼不存）。
- `install <ipa>`（期三）：簽名＋安裝。
- `refresh`（期三後）：misagent 只換 profile。

殼的職責只有：參數／狀態目錄／流程編排／把每格結果印給人看。
協議與密碼學全部交給公開 crate（§3），殼不自寫協議。

## 3. crate 選型

### 裝置側：idevice 0.1.68（jkcoxson，MIT）
- `provider::TcpProvider`：以 IP:port 直連裝置服務——正好對上回環
  10.7.0.1，不經 usbmuxd。`IdeviceProvider` 抽象可換傳輸。
- `pairing_file::PairingFile::read_from_file`：解析經典配對 plist
  （DeviceCertificate／HostCertificate／HostPrivateKey／
  RootCertificate／RootPrivateKey／SystemBUID／HostID／EscrowBag／
  WiFiMACAddress／UDID），與永帥現有那份同格式。
- `services::lockdown::LockdownClient`：connect（埠 62078）、
  start_session（送 StartSession、EnableSessionSSL 後以配對身份做
  rustls TLS 升級，SNI "Device"）、get_value、start_service →
  (port, ssl)。
- 服務客戶端現成：`installation_proxy`、`afc`、`misagent`、
  `house_arrest`（期三用），feature 開關逐個點名，不開 full。
- TLS 後端選 **ring** feature（不用預設 aws-lc）：ring 的 C 組件
  以 clang 交叉編譯可控（§5），且 idevice 會自行 install_default
  對應的 CryptoProvider。

### 登入／簽名側：isideload 0.5.2（nab138，期二才引入）
- GrandSlam（SRP）登入、anisette 供應、開發者服務 API、憑證與
  profile 申請、Mach-O 簽名——即 ipaloader 已在用的同一套生態，
  介面形狀與經驗可複用。期一不引入，避免無謂的相依面。

### 基礎
- tokio（full，殼的 main runtime）、plist 1（配對檔與服務訊息）、
  serde/serde_json（狀態檔，期二起）。

## 4. 經典 lockdown 通道（期一的線）

1. 配對檔：自檔案路徑（參數或狀態目錄）讀入，欄位如 §3；這是
   iOS 15 唯一認的經典記錄（Remote Pairing 記錄不通用）。
2. TCP 連 10.7.0.1:62078（LocalDevVPN 把 10.7.0.1 回環到裝置自身；
   無 VPN 時連不到，錯誤要明說是這一格）。
3. LockdownClient 連上後先 GetValue(ProductVersion) 判 legacy，
   再 StartSession（HostID＋SystemBUID）→ SessionID ＋
   EnableSessionSSL=true → 同連線升 TLS（客戶端憑證＝配對檔
   HostCertificate/HostPrivateKey；伺服端驗證以配對檔信任根為錨、
   不驗名稱——idevice 的 NoServerNameVerification）。
4. TLS 上 GetValue 驗身（UniqueDeviceID／ProductVersion／
   DeviceName 印出對版）。
5. StartService(com.apple.mobile.installation_proxy) → 裝置回
   Port（多半帶 EnableServiceSSL=true）——**拿到埠即期一完成**；
   真的連進該服務是期三的事。

## 5. iSH 宿主承接

- 目標 target：`x86_64-unknown-linux-musl`，全靜態（iSH 的 Alpine
  只有 musl；靜態免 ld 問題）。
- 工具鏈現況（本機實測）：rustup 已有 musl target；musl.cc 的
  gcc 是 32-bit binary、在本 VM segfault，不可用。改用自製
  wrapper（~/workspace/tools/musl/bin/）：clang 18
  `--target=x86_64-linux-musl --sysroot=<musl.cc sysroot>` 做
  CC／連結驅動，rust-lld 做 ld，llvm-ar 做 AR。已驗證可編出並
  執行靜態 musl 程式。build.sh 把這些環境變數釘在專案裡。
- TLS：程式內 rustls（ring），不依賴宿主 OpenSSL／iSH 憑證庫；
  對 Apple 的 HTTPS（期二）同理由 rustls＋webpki-roots 承接。
- 檔案與狀態目錄：`$EILIASH_HOME`，否則 `~/.eiliash`：配對檔、
  session、簽名材料、log。iSH 內即家目錄下一般檔案，Files 可見
  與否由 iSH 的目錄共享決定，非協議面。
- 網路：iSH 的 socket 是真宿主 socket（今晚實測通），無 rootshell
  式分片／broker 限制；連線逾時自設（idevice TcpProvider 的
  TcpStream::connect 無逾時，殼外層以 tokio timeout 包住）。

## 6. a-Shell 版：維持未解

WASI Preview 1 規格層沒有出站 socket 與宿主 TLS 的承接（見
PORT-DESK §2.1/2.2 定讞），a-Shell 又無公開的私有宿主綁定可供
第三方 wasm。本輪不編一個連不了線的模組充數；此格留待 a-Shell
宿主面有新事實再開。

## 7. 紀律

- 憑據與帳號不經手：配對檔由永帥自放，登入密碼不落盤。
- 逐格如實：期一四格哪格沒過就停在哪格報，不拿下格的成功冒充。
- 本機驗證：以本機 mock lockdownd（自寫、說真 lockdown 協議＋
  真 TLS）跑完整期一流程，只證明客戶端邏輯；真機變數（LocalDevVPN
  回環、真配對檔欄位形狀、裝置 TLS 口味）仍須永帥在 iSH 實跑一槍。

## 8. 勘誤（2026-11-30）：期一首發架構錯誤，v0.1.1 改 i686

- 事實：iSH 是 32 位 x86 宿主（其模擬環境只執行 i686 程式）。
  本案頭前文寫 iSH 為 x86_64 宿主、目標定 `x86_64-unknown-linux-musl`
  是我方規格錯誤，期一首發（v0.1.0）因此出了一個 iSH 永遠跑不了的
  binary。
- 真機槍證據（2026-11-30 10:02、iPhone 7／iSH、Alpine 3.14.3）：
  install.sh 全鏈通過（下載 install.sh 與 binary、SHA-256 驗證通過、
  安裝到 /root/eiliash、找到 /root/pairing.plist），但執行 binary 時
  shell 報 `line 1: syntax error: unterminated quoted string`——exec
  遭 ENOEXEC，shell 把 binary 當腳本讀。x86_64 binary 從未被執行；
  期一四格的本機驗證是 x86_64 版對 mock 跑的，客戶端邏輯結論不變，
  但「iSH 能跑這個 binary」從未成立。
- 修法（v0.1.1）：目標改 `i686-unknown-linux-musl`；產物硬性四項
  ——ELF 32-bit、Intel 80386、statically linked、ET_EXEC
  （`relocation-model=static`＋`-no-pie`，不用 static-pie）。C 依賴
  （ring）以 clang `-target i686-linux-musl`＋32 位 musl sysroot 編；
  wrapper 在 `~/workspace/tools/musl/bin/i686-linux-musl-*`，重編
  腳本 `installer/build-i686.sh`。
- 本機重驗：本 VM 跑不了 32 位 binary（最小 32 位 C 程式同樣
  segfault，屬 VM 限制、非 binary 缺陷），改以 qemu-i386 實跑新
  binary 對 mock 四格全過（probe exit 0；mock 端確認 TLS 升級、
  客戶端憑證有呈遞、StartService 回 Port 43210）。真機 iSH 實跑
  仍待下一槍。
