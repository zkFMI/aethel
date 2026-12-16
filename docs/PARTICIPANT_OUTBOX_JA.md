# 参加者側の送信・復旧

`aethel-defmi-host::outbox` と `aethel-outbox` は、既存の Aethel application RPC に送る承認済み命令を、参加者のローカルディスクへ先に保存する。台帳・残高の正本は既存の DeFMI / Aethel host のまま。秘密鍵の管理・承認の生成・外部サービスの認証を代替しない。

## 操作

`command.json` は既存 RPC の `{ "method": "defmivm.issueAethel...", "params": { ... } }`。既存 SDK で作成した request・approval・expectedBeforeRoot をそのまま使う。Aethel のメソッド名は既存の `defmivm.issueApplication` envelope に変換する。基盤の承認付き issue 命令も扱う。

```sh
aethel-outbox enqueue /private/path/outbox https://node.example/ext/bc/CHAIN command.json
aethel-outbox send /private/path/outbox https://node.example/ext/bc/CHAIN TX_ID
aethel-outbox reconcile /private/path/outbox https://node.example/ext/bc/CHAIN TX_ID
aethel-outbox show /private/path/outbox TX_ID
```

保存先の親ディレクトリは事前に用意する。保存先自体は mode 0700 で作成される。既存ディレクトリも 0700 が必要。ファイルは 0600。ローカル検証時のみ `--allow-local-http` で loopback HTTP を許可できる。通常は基盤の TLS 検証付き RPC クライアントを使う。

- enqueue は送信しない。canonical bytes、取引 ID、network/subnet/chain を固定して fsync する。
- send はネットワークを照合し、まず txStatus を照会する。unknown の場合だけ、保存した同一命令を送る。送信前に Submitted を永続化する。
- reconcile は照会だけを行う。通信エラー時は確定／失敗を推測しない。再起動後に同じ保存先・取引 ID で実行できる。
- accepted は txID、署名対象 statement、beforeRoot、blockID の形式、height を検査して保存する。RPC への到達・送信受付は決済完了ではない。
- accepted と矛盾する応答はエラーにし、再送しない。rejected はノードの一時的な判定の場合もあるため、`retry-rejected DIRECTORY ENDPOINT TX_ID` で明示的に再試行できる。最後の拒否応答と送信試行回数は保存し、通常の send では拒否済み命令を再送しない。stale root を新しい root に書き換えたり、operation ID を変更したり、再署名したりしない。
- 同じ保存先の複数プロセスは OS のロックで排他する。プロセス停止後はロックが解放される。保存は同一ディレクトリでの rename と fsync を使う。

`send` / `reconcile` / `retry-rejected` の終了コードは確定済みが 0、未確定が 2、ノードの拒否が 3、通信・保存・検証エラーが 1。`enqueue` / `show` の 0 は保存／読出しの完了だけを表す。照会・送信時に存在しない保存先を作成しない。

## 境界

これは信頼するノードの確定済み receipt を照合するクライアントであり、独立したライトクライアント証明ではない。参加者は接続先・chain ID を運用上確認する。保存データは OS のアクセス権で保護するため、実運用では暗号化ストレージとバックアップの方針も必要になる。

四つの業務 book に含まれる平文数量・支払予定を公開合意状態へ移さない。外部企業の接続、資金脚の選択、C-Chain USDC と Aethel 間の DvP、資金脚の秘匿化は、この送信機構だけでは実現しない。

## 実ノードでの復旧確認

Linux の既存ビルド環境で `cargo build -p aethel-defmi-host --bins --example prepare_local_outbox` を実行し、`tools/verify_outbox_local_l1.py` に `--vm`、`--client`、`--prepare`、`--runner`、`--avalanchego`、`--output` の各パスを渡す。出力先は新しいディレクトリを指定する。

この確認は新規の network 1337 を起動し、生成したハイブリッド鍵で基盤の参加者登録と Aethel 提供者登録を実行する。実際のノード応答だけを落とし、保存した命令と確定ブロック内の bytes を照合してから node1 を再起動する。クライアントも毎回別プロセスで起動する。拒否経路には、意図的に承認と一致しない命令を使う。外部企業による受入や資金移動を表す実証ではない。

AvalancheGo のプラグイン起動では `LD_LIBRARY_PATH` に依存できない。使用する MP-SPDZ と OpenSSL の共有ライブラリをプラグインから解決できるよう、検証用コンテナの loader 設定を用意する。スクリプトはネットワーク起動前にこの条件を確認する。network-runner の制約に合わせた `aetheloutbox` の VM 別名で同一の Aethel バイナリを登録し、出力には元の VM ID・別名・バイナリ SHA-256 を記録する。
