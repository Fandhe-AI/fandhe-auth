//! 復旧の手段を 3 つに限る分類（`IDLK-16`・`LIFE-20`。TASK-753 3/6）。
//!
//! 手段は復旧コード・残りの passkey・管理者の再招待だけで、外部 Identity は手段ではない。
//! 確認コード（`LIFE-62`）は第 2 の確認で、4 つ目の手段にしない。
//!
//! 限界: 種類の分類だけで、証明の検証も復旧の成立も表さない。検証は各操作の契約と関門が行う。
//! 外部ログインの後の passkey の追加（`IDLK-17`）と最初の登録（`IDLK-22`）は復旧ではなく、この判定を通さない。
//! 本番の呼び出し元はまだ無く、型を置いても `IDLK-16` を満たしたことにはならない（`ACPT-7`）。
//! 名前と置き場は仮称で、人の確認待ち。

/// 復旧の手段の閉じた集合。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryMeans {
    RecoveryCode,
    RemainingPasskey,
    AdminReinvitation,
}

impl RecoveryMeans {
    pub(crate) const ALL: [Self; 3] = [
        Self::RecoveryCode,
        Self::RemainingPasskey,
        Self::AdminReinvitation,
    ];
}

/// 本人が復旧の入口で示しうる証明の種類。値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentedProof {
    RecoveryCode,
    PasskeyAssertion,
    AdminReinvitation,
    /// 外部 IdP 側のアカウントの復旧も同じ扱い。
    ExternalIdentity,
    /// メール・SMS の確認コード。
    DeliveredCode,
    /// 最初の登録の許可。
    FirstPasskeyGrant,
}

/// 証明の種類に対応する復旧の手段を返す。`None` は「復旧の手段ではない」だけを表す。
pub(crate) const fn recovery_means_of(proof: PresentedProof) -> Option<RecoveryMeans> {
    // wildcard の腕を置かない。種類を足したら、ここで扱いを決めるまでコンパイルが通らない。
    match proof {
        PresentedProof::RecoveryCode => Some(RecoveryMeans::RecoveryCode),
        PresentedProof::PasskeyAssertion => Some(RecoveryMeans::RemainingPasskey),
        PresentedProof::AdminReinvitation => Some(RecoveryMeans::AdminReinvitation),
        PresentedProof::ExternalIdentity
        | PresentedProof::DeliveredCode
        | PresentedProof::FirstPasskeyGrant => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // IDLK-16・LIFE-20: `ALL` は今の 3 列挙子を重複なく持つ。列挙子の追加は `position` の match で
    // コンパイルが止まるが、`ALL` への入れ忘れは検出しない（列挙子名は走査 S4 が固定する）。
    #[test]
    fn idlk_16_recovery_means_are_exactly_three() {
        let position = |means| match means {
            RecoveryMeans::RecoveryCode => 0,
            RecoveryMeans::RemainingPasskey => 1,
            RecoveryMeans::AdminReinvitation => 2,
        };
        assert_eq!(RecoveryMeans::ALL.map(position), [0, 1, 2]);
    }

    // IDLK-16: 表に挙げた 6 種類の対応を固定する。外部 Identity・確認コード・許可は手段ではない。
    // 後から足した種類が表に無いことは検出しない（扱いの決定は `recovery_means_of` の match が強いる）。
    #[test]
    fn idlk_16_only_three_proofs_are_recovery_means() {
        let table = [
            (
                PresentedProof::RecoveryCode,
                Some(RecoveryMeans::RecoveryCode),
            ),
            (
                PresentedProof::PasskeyAssertion,
                Some(RecoveryMeans::RemainingPasskey),
            ),
            (
                PresentedProof::AdminReinvitation,
                Some(RecoveryMeans::AdminReinvitation),
            ),
            (PresentedProof::ExternalIdentity, None),
            (PresentedProof::DeliveredCode, None),
            (PresentedProof::FirstPasskeyGrant, None),
        ];
        for (proof, expected) in table {
            assert_eq!(recovery_means_of(proof), expected, "{proof:?}");
        }
    }
}
