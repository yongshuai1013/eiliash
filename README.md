# eiliash — 自家殼安裝器（iSH 版，期一：連線格）

我們自己寫的裝置安裝殼。裝置通道走**經典 lockdown**：配對檔（經典
plist）＋ LocalDevVPN 回環 10.7.0.1:62078 ＋ StartSession /
StartService。架構案頭見 `OWN-DESK.md`。

期一做的事：讀經典配對檔 → 經 LocalDevVPN 回環連本機 lockdownd
（10.7.0.1:62078）→ StartSession（同連線升 TLS，session 沿用）
→ TLS 內以 GetValue 驗證原 session。
四格逐格印行，死在哪格就停在哪格、結束碼對版（見文末）。
v0.2.0 起正式 probe 的 TLS 走自寫軟體 AES-GCM（ring 的 AES 硬體
路徑在 iSH 內算錯、裝置又只認 AES 套件，詳 TLS-DESK §10/§11）。
v0.2.1 起 [4/4] 不再於 TLS 內重開 StartSession：真裝置驗收定讞
session 綁連線、升級後沿用明文段的 SessionID，重送只會被回
Error "SessionActive"；改以 GetValue（ProductType）驗證原
session 在加密通道內仍可用。

## 一鍵安裝（在 iSH 裡）

```
wget -qO- https://raw.githubusercontent.com/yongshuai1013/eiliash/main/install.sh | sh
```

`install.sh` 會從本倉庫下載二進制、驗 SHA-256、裝到家目錄，並印
出下一步。腳本不下載、也不產生任何配對檔——配對檔請自行用「檔案」
App 放進 iSH 並改名 `pairing.plist`。

## 二進制

- 版本：`v0.2.1`；二進制即倉庫根目錄的 `eiliash` 檔（i686 musl 全靜態、非 PIE，3,508,876 bytes；iSH 只能跑 32 位 x86，見 OWN-DESK 勘誤）
- 直鏈：https://raw.githubusercontent.com/yongshuai1013/eiliash/v0.2.1/eiliash
- SHA-256：`3d3b8b598fefe021faf40837b5e68cd8ebb62113f9e4f55e47efeff7b1aa94fb`

## 手動跑法（指令可直接貼）

前置：Wi-Fi 已連、LocalDevVPN 已按 Connect。
把 `eiliash` 和你的配對檔（UDID 命名的那份 .plist）放進 iSH 家目錄，
配對檔順手複製成固定名字：

```
cp <你的配對檔>.plist pairing.plist
chmod +x eiliash
./eiliash probe --pairing ~/pairing.plist
```

全過時的輸出長這樣：

```
[1/4] pairing file: ok (HostID ..., SystemBUID ..., UDID ...)
[2/4] connect 10.7.0.1:62078: ok
[3/4] StartSession: ok (SessionID = <SessionID>); TLS upgrade (software AES-GCM): ok (negotiated version Some(TLSv1_2), cipher Some(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384))
[4/4] session check (over TLS): ok (SessionID = <SessionID>, ProductType = <值>)
PHASE1 OK: pairing -> connect -> StartSession -> TLS (software AES-GCM) -> session check (GetValue); SessionID <SessionID>
```

## 量測模式（v0.1.2 起；v0.1.3 二輪；v0.1.4 三輪；v0.1.5 四輪；v0.1.6 五輪；v0.1.7 六輪；v0.1.8 七輪）

`./eiliash probe --pairing ~/pairing.plist --diag`：預設 probe 不變，
diag 先做配對自檢（TLS 實際選中的鑰與 host 證書的公鑰指紋比對、
只印指紋不印鑰），再開 idevice 的 tracing（全文 XML 走 stderr）、
錯誤印 Debug（露出 io kind），以手寫明文段逐包逐 read 量測
（QueryType → GetValue → StartSession，長度＋本體單次合併寫入），
另有 2.3 KB 墊包寫入探針（獨立連線、獨立判讀）。明文全過才跑
TLS 量測：全部嘗試走位元組計數流（握手死時 received=0 ＝ 裝置
沒回半個字就關線；received 約 1–2 KB ＝ 裝置證書環節才棄連），
形狀共九種——tls-0 基線／tls-a 1.2-only／tls-b 附根鏈／tls-c
去 SNI／tls-d 極簡 hello（1.2、兩支 GCM suite、kx 只留 P-256、
resumption 關）／tls-e 阻塞 io（std socket＋同步 rustls、基線
config）／tls-f 延遲 flight（手驅阻塞 io、flight 備妥後人為
等 2000 ms 才送出、附分段計時）／tls-g 單寫 flight（手驅
阻塞 io、整份 flight 先組進記憶體再單筆寫出、附送出
flight 的 record 走讀與全量 hex）／tls-h 單寫 flight＋CV 強制 SHA256（手驅阻塞 io、與 tls-g 同形、只把 CertificateVerify 簽名算法強制為 RSA_PKCS1_SHA256）。結束碼 6 ＝ 明文段全過
但 TLS 基線形握手失敗（看 DIAG SUMMARY 行分開關生死）。

三輪（v0.1.4）加兩件：(1) 每個 TLS 嘗試的收到的位元組會被捕獲
並走讀——印伺服器 flight 的 record／handshake 訊息清單、
ServerHello 的版本與 cipher、CertificateRequest 的
signature_algorithms 清單與可接受 CA 的 DN 筆數／總位元組，
以及最後一個 record 的解碼（fatal alert 的代碼與名稱，或尾段
原始 hex）。(2) 日誌導出：`--diag` 執行時全部輸出（stdout＋
stderr，與畫面逐字一致）同步寫入 `~/eiliash-diag.log`，跑完
把該檔從「檔案」App 傳出即可，不用再拍照；`--log <路徑>` 可
改寫入位置，一般 probe 也可用。

四輪（v0.1.5）加兩件（TLS-DESK §7）：(1) RSA 簽名計時台
`[bench]`：phase C 開頭以配對檔的 host 私鑰實簽三次
RSA_PKCS1_SHA256 並印每次耗時——把 v0.1.4 量到的
413–420 ms flight 準備時間裡「簽名佔多少」獨立標價。
(2) tls-f 延遲對照形：手驅 rustls（write_tls／read_tls／
process_new_packets）逐步握手，印 `[tls-f timing]` 分段
計時（ClientHello 送出／伺服器 flight 收完／客戶端 flight
備妥／flight 送出），並在 flight 備妥後人為等 2000 ms
才送出、期間輪詢對端是否先開口或先關線——判裝置是按
計時關門、還是看 flight 內容關門。真機判讀：裝置耐心
約 60 秒、計時說判死（詳 TLS-DESK），prep 415 ms 裡
RSA 簽名約佔 295 ms。

五輪（v0.1.6）只加 tls-g 一形（TLS-DESK §8）：手驅
rustls、把整份客戶端 flight 先組進記憶體再單筆寫出
（明文段證明的形狀），並把送出的 flight 位元組全量留
底（record 走讀＋hex）——判「裝置嫌的是 flight 被切成
五筆小寫入」這一格；同形死則切法排除、留底位元組轉
作本體對照材料。真機判讀：tls-g 同形死、切法排除
（詳 TLS-DESK）。

六輪（v0.1.7）只加 tls-h 一形（TLS-DESK §8）：與
tls-g 完全同形（手驅、單寫、留底），唯一變量是
CertificateVerify 的簽名算法——以包裝 key provider
把 rustls 的選擇強制為 RSA_PKCS1_SHA256（裝置
CertificateRequest 清單首位的 PKCS1 方案；此前各輪
rustls 按自家偏好選的是 SHA512）。判準：過＝簽名
算法格成立；同形死＝內容嫌疑轉下一格（證書編碼
本體）。

七輪（v0.1.8）不加新形，只加 `--port <n>`（TLS-DESK §9）：
diag 各連線的目標埠可改（預設 62078 不變；一般 probe
不受影響、仍走 idevice 固定 62078），為的是讓 diag 能
撥向架在其他埠的 mock（如 a-Shell 上的 62079）做跨殼
判別。phase A（idevice 路）仍固定 62078、非預設埠時
必敗、不列入判讀。

第八輪（v0.1.10）加 tls-i：與 tls-g 同形（手驅、單寫、留底），
唯一變量是 provider 只留 ChaCha20-Poly1305 套件（TLS 1.3／1.2
各一）。起因是 KAT 真機場定罪 AES-GCM 在 iSH 內算錯（§10）：
金鑰導出與簽名皆對、唯 AES-GCM seal 為垃圾，伺服器驗不過
Finished 才回 bad_record_mac。tls-i 繞開 AES 硬體路；
kat 同版加第十項 chacha20-poly1305 seal 自檢。

第九輪（v0.1.12）加 tls-j：與 tls-g 同形，provider 只留兩套
RSA AES-GCM（0xc030／0xc02f），但 AEAD 換成自寫的純軟體
AES-GCM（src/swgcm.rs）。起因：真裝置不收 ChaCha（hello 階
段即關門），而 ring 的 AES 硬體路徑在 iSH 內被 KAT 定罪——
裝置只認 AES，就讓 AES 改走軟體算。kat 同版加四項 sw 自檢
（雙零向量、AAD 向量、open 往返）。

另有獨立子命令 `./eiliash kat`（v0.1.9，非量測輪次）：
crypto 已知答案自檢十四項（SHA-256/384、HMAC、AES-GCM、
P-256 ECDH 一致性＋ECDSA 驗證、TLS1.2 PRF-SHA384、
RSA 簽名），期望值由 OpenSSL 產出；無網路、無配對檔，
專為分離「執行環境內密碼學計算」與其他嫌疑（TLS-DESK §9）。

## 結束碼

- 0 ＝ 四格全過
- 2 ＝ 配對檔讀不到／格式不對（第 1 格）
- 3 ＝ 連不到 62078（第 2 格；先查 LocalDevVPN 與 Wi-Fi）
- 4 ＝ StartSession 或 TLS 升級失敗（第 3 格）
- 5 ＝ TLS 內 session 驗證（GetValue）失敗（第 4 格）
- 6 ＝ 僅 --diag：明文段全過、TLS 基線形失敗
- 64 ＝ 用法錯誤

## 重編

源碼在 `installer/`，`installer/build-i686.sh` 一鍵重編 iSH 版
（i686-unknown-linux-musl；工具鏈：rustup musl target ＋ clang/llvm
wrapper）。`installer/build.sh` 是 x86_64 版，iSH 跑不了、勿裝。
本機驗證：`installer/tests/` 有 mock lockdownd 與合成配對檔產生器，
期一流程已對 mock 全程跑通（含真 TLS）。
