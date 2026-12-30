//! Bailiff uses writ to run agents that draft, review and implement plans.
//! You decide which plans to accept after reading the review.
//!
//! Start with [`submit_plan`](bailiff_plan_submit::submit_plan). Use the
//! returned plan ID to request a
//! [review](bailiff_plan_review::submit_review), [record a
//! decision](bailiff_plan_write::write_decision_note) and [run an
//! implementer](bailiff_plan_implement::submit_implement). You can run
//! several implementers on the same accepted plan and [compare their
//! outputs](bailiff_plan_read::read_dossier).
//!
//! Bailiff stores the history of all plans in a Git repository, with a
//! separate [notes ref](bailiff_plan_note::plan_notes_ref) for each plan.
//! Writ signs the agent results. The operator’s decision is an unsigned note.

pub mod bailiff_decision;
pub mod bailiff_plan_implement;
pub mod bailiff_plan_note;
pub mod bailiff_plan_read;
pub mod bailiff_plan_review;
pub mod bailiff_plan_state;
pub mod bailiff_plan_submit;
pub mod bailiff_plan_view;
pub mod bailiff_plan_write;
pub mod bailiff_repo_guard;
pub mod bailiff_stage;
pub mod output;
#[cfg(test)]
mod test_support;
