//! Recording a settled change of a collection account on its repayment book.
//!
//! `settle` leaves on the ledger what a plain account settlement leaves: each
//! leg's account at its new balance and sequence, and the order's statement
//! under its operation and under its nullifier. The five-validator scenario
//! `a_native_repayment_is_counted_before_the_guarantee_pays` takes the same
//! steps through the ledger's own settlement.

use super::tests::{book, commitment};
use super::*;
use curve25519_dalek::scalar::Scalar;
use defmi::facility::StateLeg;
use defmi_avalanche_vm::state::{AccountRecord, NullifierRecord};

const STREAM: Identifier = [2; 32];
const COLLECTION: Identifier = [5; 32];
const BORROWER: Identifier = [6; 32];
const ASSET: Identifier = [8; 32];

const UNSETTLED: &str = "collection movement lacks a canonical settled order";
const NOT_NEXT: &str = "collection movement is not the next settled account change";
const WRONG_AMOUNT: &str = "amount proof differs from the canonical collection balance";
const UNRECONCILED: &str = "on-chain collection account has unreconciled movements";
const STALE: &str = "repayment state has changed since the shortfall was proven";

/// The book of `tests::book` on a ledger that holds its collection account at
/// the cursor's balance, and a borrower's account of 100.
fn ledger() -> State {
    let book = book();
    let mut state = State::default();
    for (handle, balance) in [
        (COLLECTION, book.cursors[0].balance),
        (BORROWER, commitment(100, 21)),
    ] {
        state.accounts.insert(
            id_key(&handle),
            AccountRecord {
                asset_id: ASSET,
                sequence: 0,
                commitment: balance,
            },
        );
    }
    state.servicing.books.insert(id_key(&STREAM), book);
    state
}

/// An order that takes each named account from where the ledger holds it to
/// the balance given.
fn order(state: &State, seed: u8, after: &[(Identifier, Commitment)]) -> SettlementOrder {
    SettlementOrder {
        operation_id: [seed; 32],
        nullifier: [seed + 1; 32],
        deadline: 1_000,
        payment_instruction_digest: [seed + 2; 32],
        proof_digest: [seed + 3; 32],
        market_statement_digest: [seed + 4; 32],
        legs: after
            .iter()
            .map(|(handle, after)| {
                let account = &state.accounts[&id_key(handle)];
                StateLeg {
                    handle: *handle,
                    asset_id: account.asset_id,
                    before_commitment: account.commitment,
                    after_commitment: *after,
                    before_sequence: account.sequence,
                }
            })
            .collect(),
    }
}

fn settle(state: &mut State, order: &SettlementOrder) {
    let statement = order.statement().unwrap();
    for leg in &order.legs {
        let account = state.accounts.get_mut(&id_key(&leg.handle)).unwrap();
        account.commitment = leg.after_commitment;
        account.sequence += 1;
    }
    state.nullifiers.insert(
        id_key(&order.nullifier),
        NullifierRecord {
            deadline: order.deadline,
            statement,
        },
    );
    state
        .operations
        .insert(id_key(&order.operation_id), statement);
}

/// The movement of `order` on the first installment, with a proof that the
/// collection account moved by `units` in the direction `credit` names;
/// `blinding` opens that difference.
fn movement(
    state: &State,
    order: &SettlementOrder,
    credit: bool,
    units: u64,
    blinding: Scalar,
) -> ServicingAction {
    let terms = state.servicing.books[&id_key(&STREAM)]
        .terms
        .digest()
        .unwrap();
    ServicingAction::Movement {
        stream: STREAM,
        installment: 1,
        order: order.clone(),
        credit,
        proof: prove_amount(
            AmountPurpose::Movement {
                terms,
                installment: 1,
                order: order.statement().unwrap(),
                credit,
            },
            units,
            blinding,
        )
        .unwrap(),
    }
}

fn record(
    state: &mut State,
    order: &SettlementOrder,
    credit: bool,
    units: u64,
    blinding: Scalar,
) -> Result<(), String> {
    let action = movement(state, order, credit, units, blinding);
    apply(state, action, 200)
}

fn cursor(state: &State) -> &CollectionCursor {
    &state.servicing.books[&id_key(&STREAM)].cursors[0]
}

/// Require that the book refuses `attempt` for `reason` and is left as it was.
fn refused(
    state: &mut State,
    attempt: impl FnOnce(&mut State) -> Result<(), String>,
    reason: &str,
) {
    let before = state.servicing.clone();
    assert_eq!(attempt(state).unwrap_err(), reason);
    assert_eq!(state.servicing, before, "a refused action changed the book");
}

/// A borrower's payment of 15 into the collection account, which held 0.
fn pay_15(state: &mut State) -> SettlementOrder {
    let paid = order(
        state,
        0x30,
        &[
            (BORROWER, commitment(85, 20)),
            (COLLECTION, commitment(15, 30)),
        ],
    );
    settle(state, &paid);
    paid
}
/// What opens the collection account's change under `pay_15`: 15 units, and
/// the new blinding less the cursor's.
fn fifteen() -> (u64, Scalar) {
    (15, Scalar::from(30u64 - 9))
}

#[test]
fn a_settled_credit_is_counted_once() {
    let mut state = ledger();
    let (units, blinding) = fifteen();
    // The book follows only what the ledger has settled.
    let unsettled = order(&state, 0x40, &[(COLLECTION, commitment(15, 30))]);
    refused(
        &mut state,
        |state| record(state, &unsettled, true, units, blinding),
        UNSETTLED,
    );

    let paid = pay_15(&mut state);
    let before = cursor(&state).clone();
    record(&mut state, &paid, true, units, blinding).unwrap();
    assert_eq!(
        *cursor(&state),
        CollectionCursor {
            sequence: 1,
            balance: commitment(15, 30),
            // 10 had been paid under blinding 3.
            paid: commitment(25, 24),
            recovered: before.recovered,
        }
    );
    refused(
        &mut state,
        |state| record(state, &paid, true, units, blinding),
        NOT_NEXT,
    );
}

#[test]
fn the_proof_fixes_the_direction_of_a_movement() {
    let mut state = ledger();
    let (units, blinding) = fifteen();
    let paid = pay_15(&mut state);
    // A credit cannot be recorded as a withdrawal: the account's change the
    // other way round is negative, and neither a proof made for a withdrawal
    // of 15 nor the credit's own proof under the other label fits it.
    refused(
        &mut state,
        |state| record(state, &paid, false, units, blinding),
        WRONG_AMOUNT,
    );
    let ServicingAction::Movement { proof, .. } = movement(&state, &paid, true, units, blinding)
    else {
        unreachable!()
    };
    let relabelled = ServicingAction::Movement {
        stream: STREAM,
        installment: 1,
        order: paid.clone(),
        credit: false,
        proof,
    };
    refused(
        &mut state,
        |state| apply(state, relabelled, 200),
        WRONG_AMOUNT,
    );
    record(&mut state, &paid, true, units, blinding).unwrap();

    // The creditor withdraws 4. It moves the cursor on and leaves what was
    // paid as it was; recorded as a credit it is refused.
    let withdrawn = order(
        &state,
        0x50,
        &[
            (COLLECTION, commitment(11, 26)),
            (BORROWER, commitment(89, 24)),
        ],
    );
    settle(&mut state, &withdrawn);
    let four = Scalar::from(30u64 - 26);
    refused(
        &mut state,
        |state| record(state, &withdrawn, true, 4, four),
        WRONG_AMOUNT,
    );
    record(&mut state, &withdrawn, false, 4, four).unwrap();
    assert_eq!(cursor(&state).sequence, 2);
    assert_eq!(cursor(&state).balance, commitment(11, 26));
    assert_eq!(cursor(&state).paid, commitment(25, 24));
}

#[test]
fn movements_are_recorded_in_the_order_they_settled() {
    let mut state = ledger();
    let (units, blinding) = fifteen();
    let first = pay_15(&mut state);
    let second = order(
        &state,
        0x60,
        &[
            (BORROWER, commitment(78, 19)),
            (COLLECTION, commitment(22, 41)),
        ],
    );
    settle(&mut state, &second);
    let seven = Scalar::from(41u64 - 30);
    refused(
        &mut state,
        |state| record(state, &second, true, 7, seven),
        NOT_NEXT,
    );
    record(&mut state, &first, true, units, blinding).unwrap();
    // With the second payment still to record, the first cannot be counted
    // again in its place.
    refused(
        &mut state,
        |state| record(state, &first, true, units, blinding),
        NOT_NEXT,
    );
    record(&mut state, &second, true, 7, seven).unwrap();
    assert_eq!(cursor(&state).sequence, 2);
    assert_eq!(cursor(&state).paid, commitment(32, 35));

    // A settlement between other accounts is no movement of this one.
    let elsewhere = order(&state, 0x70, &[(BORROWER, commitment(70, 18))]);
    settle(&mut state, &elsewhere);
    refused(
        &mut state,
        |state| record(state, &elsewhere, true, 8, Scalar::from(1u64)),
        "settlement did not move the collection account",
    );
}

/// An assessment at `at` with the proof that the first installment (40 due
/// under blinding 17) is short by at least one unit, given `paid` under
/// `paid_blinding`.
fn assessment(state: &State, at: u64, paid: u64, paid_blinding: u64) -> ServicingAction {
    let book = &state.servicing.books[&id_key(&STREAM)];
    ServicingAction::Assess {
        stream: STREAM,
        evaluated_at: at,
        shortfalls: vec![ShortfallProof {
            installment: 1,
            proof: prove_amount(
                AmountPurpose::Shortfall {
                    terms: book.terms.digest().unwrap(),
                    installment: 1,
                    evaluated_at: at,
                    paid: book.cursors[0].paid,
                },
                40 - paid - 1,
                Scalar::from(17u64) - Scalar::from(paid_blinding),
            )
            .unwrap(),
        }],
    }
}

fn assess(state: &mut State, at: u64, paid: u64, paid_blinding: u64) -> Result<(), String> {
    let action = assessment(state, at, paid, paid_blinding);
    apply(state, action, at)
}

#[test]
fn a_shortfall_proven_before_a_payment_settles_stops_being_current() {
    let mut state = ledger();
    let current = |state: &State| {
        state
            .servicing
            .current_assessment(state, STREAM)
            .map(|assessment| assessment.cloned())
    };
    assess(&mut state, 105, 10, 3).unwrap();
    assert_eq!(current(&state).unwrap().unwrap().evaluated_at, 105);

    // The payment settles. Until the book records it, the shortfall can be
    // neither relied on nor proven again.
    let (units, blinding) = fifteen();
    let paid = pay_15(&mut state);
    assert_eq!(current(&state).unwrap_err(), UNRECONCILED);
    refused(&mut state, |state| assess(state, 106, 10, 3), UNRECONCILED);

    // Once recorded, the old assessment is of a state the book has left, and
    // a proof against the old total no longer verifies.
    record(&mut state, &paid, true, units, blinding).unwrap();
    assert_eq!(current(&state).unwrap_err(), STALE);
    let against_old_total = assessment(&ledger(), 106, 10, 3);
    refused(
        &mut state,
        |state| apply(state, against_old_total, 106),
        WRONG_AMOUNT,
    );
    // A proof against the new total is accepted, and the book holds that
    // assessment as current in place of the old one.
    assess(&mut state, 106, 25, 24).unwrap();
    assert_eq!(current(&state).unwrap().unwrap().evaluated_at, 106);
}
