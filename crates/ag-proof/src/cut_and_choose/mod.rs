mod ciphertext_or;
mod common;
mod opening;
mod protocol;

pub use ciphertext_or::{prove_ciphertext_or_relation, verify_ciphertext_or_relation};
pub use opening::{
    prove_opening_hidden_base, prove_opening_hidden_base_batched, verify_opening_hidden_base,
    verify_opening_hidden_base_batched,
};
pub use protocol::{
    begin_rwin_cut_and_choose, finish_rwin_cut_and_choose, finish_rwin_cut_and_choose_batched,
    sample_cut_and_choose_challenge, validate_lambda_win, verify_rwin_cut_and_choose,
    verify_rwin_cut_and_choose_batched, verify_rwin_cut_and_choose_batched_with_challenge,
    verify_rwin_cut_and_choose_commitment_round, verify_rwin_cut_and_choose_with_challenge,
};

#[cfg(test)]
pub use protocol::{prove_rwin_cut_and_choose, prove_rwin_cut_and_choose_batched};

#[cfg(test)]
mod tests;
