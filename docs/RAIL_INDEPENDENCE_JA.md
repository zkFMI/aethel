# Aethel を zkFMI から切り離す: レールとポートの設計

作成日: 2026-09-13。`FOUNDATION_INDEPENDENCE_JA.md`（2026-09-05）は基盤側から Aethel 依存を消す作業の記録で、方向が逆である。本書はその残り半分、Aethel 側から zkFMI 依存を消し、zkFMI を「接続できる一実装」に落とす設計と受入基準を定める。

## 1. 目的

- Aethel の業務クレート（types, provider-sdk, core, tokenization, distribution, obligation-wallet, servicing, aethel）を、zkFMI のどのクレートにも依存せずにビルド・テストできるようにする。
- 決済先（settlement rail）と保証枠・資金予約の裏付け先を、実行時に差し替えられるようにする。zkFMI（zkPI + DeFMI + DeCCP）はそのうちの一つ。
- 資格確認（DeKYX）も同じくポートにし、従来型の資格証明（署名付き KYB 結果）でも動くようにする。
- どの種類の支払ストリーム（請求書、リース料、サブスク、家賃）を債権化してよいかを、シリーズ方針で選べるようにする。
- 「検証済みの証跡を受け取るまで最終状態へ進めない」という不変条件は維持する。何が証跡かを決めるのはレールである。

## 2. 現状の結合（コードで確認したもの）

| 種類 | 場所 | 内容 |
| --- | --- | --- |
| コンパイル依存 | aethel-core, aethel-provider-sdk | `dekyx-core` / `aethel-dekyx`。SubjectKind、Qualification、IssuerDirectory、PresentationLedger、AnonymousPresentation が AethelBook と SeriesPolicy に直接入っている |
| コンパイル依存 | aethel-provider-sdk, aethel-obligation-wallet | `zkfmi-crypto`。ハイブリッド署名鍵（KeyRecord）と検証器 |
| 意味上の前提 | ReceivableIssuance, GuaranteeClaim, GuaranteeRelease | `zkpi_digest`、`defmi_settlement_digest`、`relation_proof_digest` がゼロ不可 |
| 意味上の前提 | GuaranteeCommitment, ProviderDefinition | `defmi_facility_id`、`defmi_hold_id`、`defmi_guarantor_id` |
| 意味上の前提 | FundingQuote | `cash_asset_id`、`cash_reservation_id`（DeFMI の note 予約） |
| 意味上の前提 | ReceivableIssuance, IssuanceAuthorization | `note_id`（DeFMI の note） |
| 検証の所在 | aethel-defmi-host | zkPI の検証、DeFMI の note・hold・予約との突合、DeCCP の予約・請求。core は「ゼロでない」以上を見ていない |

zkPI・DeFMI・DeCCP のクレート自体は業務クレートから import されていない。結合は「証跡の形」と「名前」である。`AssetLedgerPort`（tokenization）だけが既にポートの形になっており、これを雛形にする。

金額はすべて `Commitment`（32 バイト）であり、これはレール中立である。Pedersen コミットメントと関係証明を要求するのは zkFMI レールの決定で、ハッシュコミットメント（値と salt のダイジェスト）を使うレールも同じ型で動く。したがって金額表現は変えない。

## 3. 設計

### 3.1 レール中立の型（aethel-types に追加）

```text
RailId = Identifier                       レールの識別子（ドメイン分離したダイジェスト）

SettlementEvidence {                      価値を動かした証跡。Book はこれを保存し、レールが検証する
  rail_id, instruction_digest,            instruction: レールの指図（zkPI の wire ダイジェスト、送金指図番号のダイジェスト）
  settlement_digest,                      settlement: レールで確定した決済（DeFMI の settlement digest、入金確認のダイジェスト）
  proof_digest: Option<Commitment> }      関係証明があれば
GuaranteeBacking { rail_id, facility_id, hold_id }        保証枠と予約（DeFMI facility/hold、銀行保証枠と保証書番号）
FundingBacking   { rail_id, asset_id, reservation_id }    資金予約（DeFMI note 予約、資金提供者の引当）
GuaranteeAuthority { rail_id, authority_id }              保証者がレール側で登録されている主体
SubjectKind, Qualification { namespace, predicate_digest } Aethel 所有の資格の語彙（DeKYX と同形、adapter が変換）
SubjectBinding { request_id, issuer_provider_id, issuer_key_epoch, issuer_namespace_digest,
  subject_kind, subject_commitment, scope_digest, policy_digest, subject_nullifier,
  proof_digest, subject_line_id, valid_until }             資格確認の結果。Book が保存する唯一の主体情報
QualificationRequest { request_id, issuer_provider_id, subject_kind, policy_digest,
  required_qualifications, accepted_issuer_namespace_digest, audience_digest, action_digest,
  artifact_digest, challenge_nonce, valid_until }         Book がポートへ渡す検証依頼
```

### 3.2 ポート（aethel-core に定義）

```text
trait SettlementRail {
  type Witness;                            レール固有の検証入力。Book には保存しない（zkPI の wire、署名付き決済証明）
  type Error: Display;
  fn rail_id(&self) -> RailId;
  fn verify_guarantee_backing(&self, ctx: &GuaranteeBackingContext) -> Result<(), Error>;
  fn verify_funding_backing(&self, ctx: &FundingBackingContext) -> Result<(), Error>;
  fn verify_issuance(&self, ctx: &IssuanceContext, witness: &Witness) -> Result<(), Error>;
  fn verify_release(&self, ctx: &ReleaseContext, witness: &Witness) -> Result<(), Error>;
  fn verify_claim(&self, ctx: &ClaimContext, witness: &Witness) -> Result<(), Error>;
}
trait QualificationPort {
  type Presentation;                       DeKYX の匿名提示、または署名付き資格証明
  type Error: Display;
  fn verify(&self, request: &QualificationRequest, presentation: &Presentation, now) -> Result<SubjectBinding, Error>;
}
```

Context 構造体は Book が自分の状態（シリーズ、ストリーム状態、結び付く判断・保証・見積、主体 binding、変更前の book root）から組み立てて渡す。レールはそれと自分の台帳を突き合わせる。ホストが今 `validate_issuance_binding` 等でやっている照合が、そのまま zkFMI レールの実装になる。

Book の API は次のように変わる。

| 旧 | 新 |
| --- | --- |
| `record_guarantee(g, now)` | `record_guarantee(rail, g, now)`: 裏付けをレールが検証してから記録 |
| `record_funding_quote(q, now)` | `record_funding_quote(rail, q, now)` |
| `issue_receivable(i, now)` | `issue_receivable(rail, i, witness, now)` |
| `release_guarantee(r, now)` | `release_guarantee(rail, r, witness, now)` |
| `claim_guarantee(c, now)` | `claim_guarantee(rail, c, witness, now)` |
| `record_confidential_credit_decision(presentation, d, now)` | `record_confidential_credit_decision(port, presentation, d, now)` |
| `record_confidential_guarantee(presentation, g, now)` | `record_confidential_guarantee(port, presentation, g, now)` |
| `register_credential_issuer` / `publish_credential_status` / `presentation_context` | Book から削除。DeKYX adapter の操作になる。Book は `qualification_request(artifact)` を提供する |

Book が失う状態: `credential_issuers`（IssuerDirectory）、`consumed_presentations`（PresentationLedger）。これらは DeKYX の状態であり、adapter が所有し、ホストが `aethel.dekyx.v1` として別に保存する。Book に残す状態: `confidential_subjects: SubjectBinding`、`used_subject_nullifiers`、新設の `used_presentations`（proof_digest の再利用拒否。レール中立の再生防止）。

### 3.3 レコードの変更（wire 互換は切れる）

| レコード | 変更 |
| --- | --- |
| ProviderDefinition | `defmi_guarantor_id` → `guarantee_authority: Option<GuaranteeAuthority>` |
| GuaranteeCommitment | `defmi_facility_id, defmi_hold_id` → `backing: GuaranteeBacking`。`relation_proof_digest` → `proof_digest: Option` |
| GuaranteeRelease | `defmi_settlement_digest, relation_proof_digest` → `evidence: SettlementEvidence` |
| GuaranteeClaim | 同上 + `zkpi_digest` → `evidence` |
| ReceivableIssuance | `note_id` → `receivable_reference`。`zkpi_digest, relation_proof_digest` → `evidence` |
| FundingQuote | `cash_asset_id, cash_reservation_id` → `backing: FundingBacking` |
| CreditDecision, RegisterStream, StreamTransition | `relation_proof_digest` → `proof_digest: Option` |
| StreamState | `kind_digest` を追加（債権の種類。版をまたいで不変） |
| SeriesPolicy | `subject_kind`, `required_qualifications` を Aethel 所有の型へ。`accepted_stream_kind: Option<Commitment>` を追加 |
| IssuanceAuthorization（tokenization） | `note_id` → `receivable_reference`。`authorization_digest` は `evidence.instruction_digest` と一致 |

Book が保証する不変条件は変えない: 受理済み成果物の署名の再検証、ストリーム状態の版と root の一致、nullifier と参照の一意性、方針が求める成果物の存在と相互整合、レールの検証を通った証跡がある遷移だけが最終状態に進むこと。

### 3.4 実装（レール）

- `aethel-defmi-host`: `DefmiRail<'_>`（DeFMI 台帳状態を持つ）が `SettlementRail` を実装する。zkPI の検証と note・hold・予約・delivery entitlement との突合を今の関数から移す。DeCCP の予約・束縛・請求・解放はホストの前後処理のまま。DeKYX adapter の状態を `aethel.dekyx.v1` に保存する。
- `aethel-dekyx`: `DeKyxQualification { directory: IssuerDirectory }` が `QualificationPort` を実装する。`RegisterCredentialIssuer` と `PublishCredentialStatus` はここへ移り、`ProviderRegistry` で CredentialIssuer 権限と署名を検証してから directory を更新する。
- 新クレート `aethel-rail-attested`: zkFMI を使わない二つ目のレール。登録された決済オペレーター鍵（Ed25519）が署名した決済証明・保証枠の記録・資金予約の記録を証跡として受け付ける。ホストがこの adapter の状態（オペレーター、保証 hold、資金予約）を保存する。これは模擬ではなく、銀行や会計システムの確定結果を署名付きで Aethel に渡す実運用の形である。同時に `AttestedQualification`（CredentialIssuer 権限の提供者が署名した資格証明）を `QualificationPort` として実装する。

### 3.5 署名スイート（第 3 段階）

provider-sdk と obligation-wallet の鍵を `ArtifactKey { Ed25519 { public_key } | Hybrid(KeyRecord) }` の enum にし、Hybrid を cargo feature `hybrid`（zkfmi-crypto）で有効化する。既定の feature では業務クレートの依存木に zkFMI 組織のクレートが現れない。zkFMI ホストは feature を有効にし、参加者の量子耐性鍵との一致を今までどおり検査する。

## 4. 実装順

1. aethel-types: レール中立の型。
2. aethel-provider-sdk: レコードの改名・`proof_digest: Option`、DeKYX 型の除去（credential.rs を aethel-dekyx へ）。
3. aethel-core: ポート定義、Book の API 変更、DeKYX 状態の除去。
4. aethel-tokenization / distribution / servicing / obligation-wallet / aethel: 改名追従、e2e テスト。
5. aethel-dekyx: QualificationPort 実装と issuer 登録操作。
6. aethel-rail-attested: 二つ目のレール。
7. aethel-defmi-host: DefmiRail、DeKYX 状態の名前空間、メソッド追従。既存の reducer テストを通す。
8. 署名スイートの feature 化。
9. 文書・サイトの更新。

## 5. 受入基準

- `cargo tree -p aethel --edges normal` に zkFMI 組織のクレート（zkfmi-*, zkpi*, defmi*, deccp*, dekyx*, qomm-*）が現れない（第 3 段階完了後）。第 2 段階完了時点では `zkfmi-crypto` のみ許容。
- 4 ゲート（`cargo test --workspace --locked`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo fmt --all -- --check`、`cargo build --workspace --release --locked`）が通る。正式な記録は softbank-l40s の `rust:1.97-bookworm` で取る。
- e2e テストが二つのレールで同じ業務経路（署名済みストリーム → 与信 → 発行 → トークン化 → 回収 → 不履行 → 保証請求）を通る。zkFMI レールは既存のホスト reducer テスト、attested レールは新しい e2e。
- 拒否の基準は維持される: レールが検証しない証跡、方針が求める保証のない発行、期限切れの判断、二重登録、二重反映、権限外の署名。
- 旧 wire・snapshot との互換はない。実運用がなく旧データを捨てる方針（2026-09-05）に従う。

## 6. 変えないもの

- Book の決定性と `validate()` による全再検証。
- 提供者の権限モデル（6 権限、非含意、停止・失効・鍵更新）。
- 金額のコミットメント表現。
- 回収管理と債務ウォレットの、有限で列挙された支払予定という前提（一括・周期の別は表現できる。無期限のストリームは対象外のまま）。
