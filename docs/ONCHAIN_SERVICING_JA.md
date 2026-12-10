# オンチェーン入金と保証請求

Aethel の DeFMI ホストは、契約の返済回ごとにオンチェーンに記録した入金を保証判定の正本にする。銀行などで受け取った入金は債権者がオンチェーンに登録する。債権者が登録するまで、その入金はオンチェーンの支払済額に含まれない。

## 契約時

1. 返済回ごとに契約通貨の専用入金口座を用意する。アドレスは他の返済回と共用しない。収受額、当初残高、約定額は Pedersen コミットメントで扱う。
2. `CollectionTerms` に各期日、口座、約定額のコミットメント、債権者の登録 ID、猶予・治癒期間、必要な未払い回数、元の契約条件のダイジェストを入れる。元の stream 登録時に、この値の `digest()` を `termsDigest` として署名する。
3. 最初の期日前、かつ入金口座が初期シーケンスにある間に `ServicingAction::Register` を発行する。約定額は各回とも64ビット非負整数であることを証明する。登録した契約には、その時点から保証判定の検証が適用される。
4. ネットワーク内のすべての新規デフォルト認定・保証請求にこの条件を必須化するときは、ガバナンス承認付きの `Activate` を1回実行する。以後は対応する契約を登録していない stream の認定・請求も拒否される。旧契約の条件ダイジェスト・口座・既存債務の移行を先に確認する。

これらの操作は通常の `defmivm.issueApplication` で送る。アプリ名は `aethel.v1`、メソッドは `defmivm.issueAethelServicing`。内側の `params` は `request`、その `statement()` と親の状態ルートへの通常の `approval`、`expectedBeforeRoot`。Rust では既存の `transaction::TransactionEnvelope::new` と公開モジュール `onchain_servicing` を使える。

## 入金記録

- **DeFMI の入金**。通常の口座決済で実行した `SettlementOrder` を `Movement` に渡す。ホストが確定済み操作、nullifier、資産、対象口座、直前の残高・シーケンスを照合する。差額の向きは64ビットの範囲証明で確認する。入金を累計し、後日の出金も順番に記録する。出金で過去の返済実績は減少しない。専用口座への入金はその返済回へ全額充当する。
- **債権者が別途受領した入金**。契約で定めた債権者が `CreditorReceipt::statement(terms.digest())` に署名し、`Post` を送る。元取引に一貫した不透明な `source_id` を付け、金額のコミットメントと範囲証明を渡す。同一債権者の同じ元記録は一度だけ計上される。銀行 API 等の取込処理と元取引との照合は債権者の担当になる。分割入金は別々の真正な受領記録で扱う。DeFMI ですでに計上した入金を債権者が重ねて登録しないようにする。
- **ウォレット側**。`incoming_payment::prove_native_payment_delta` で当事者が残高差の証明を作る。`servicing_payment::apply_native_servicing_payment` は、指定した DeFMI のチェーンで確定した支払指図・口座・金額・時刻を確認して、秘密のウォレットと返済予定へ反映する。同じ受領証を再処理しても二重計上しない。

約定額、入出金の向き、未払額と保証回収額の範囲証明には、DeFMI と同じ Pedersen 生成元と Bulletproofs 5.0 の検証器を使う。 [RangeProof](https://docs.rs/bulletproofs/5.0.0/bulletproofs/struct.RangeProof.html)

資産額や銀行明細を公開する必要はない。期日、仮名の専用口座、返済回と取引の対応、未払いと判定した回は検証者に見える。

## 状態照会と保証

`defmivm.queryApplication` に `{"application":"aethel.v1","method":"servicing","streamID":"<32バイトのhex>"}` を渡す。`result.book` には各回の入金・保証回収額のコミットメント、最後に確認したシーケンス、未反映の口座変動、現在有効な未払判定が入る。同じ応答に確定ブロック ID、高さ、状態ルートが付く。

1. 猶予・治癒期間の経過後、必要回数以上について `Assess` を発行する。各回で「約定額 − 累計入金 − 1」が非負であることを証明する。完済後や過払いの場合は成立しない。参照する口座の確定シーケンスが一つでも未反映なら判定を保留する。
2. 照会で得た `eventDigest` を stream のデフォルト遷移の `sourceEvidenceDigest` に使う。登録済み servicer は同じ判定の `eventDigest` と `reasonDigest` を認定に署名する。新しい入金や未処理の口座変動により古くなった判定は保証請求にも使用できない。
3. 既存の `issueAethelGuaranteeClaim` に `allocations` を加える。各返済回について、配賦額と「約定額 − 累計入金 − 既回収額 − 今回の配賦額」の範囲証明を検査する。各配賦コミットメントの和は DeFMI で指定した請求額に一致する必要がある。保証を複数設定しても同じ不足額の二重回収を防ぐ。確定した claim と配賦は同じ Aethel 状態更新に保存する。

現行の DeFMI・deCCP 連携は全額カバーの保証枠について、基盤で消費済みの hold を確認する方式である。未払額が保証枠より小さい場合の一部取立て、基盤の資金移動と Aethel 判定を一つの取引に束ねる処理は今後の実装となる。
