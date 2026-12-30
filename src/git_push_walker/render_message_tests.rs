//! Check how replay preserves the original commit message and adds trailers,
//! including when the message already ends in a trailer block.

use super::test_support::*;
use super::*;
use crate::git_push_trailers::{TrailerKey, TrailerValue};
use proptest::prelude::*;

/// The trailers that Git finds in a message.
fn git_trailers(git: &Path, dir: &Path, message: &str) -> Vec<String> {
    let file = dir.join("message");
    std::fs::write(&file, message).unwrap();
    let args = [
        "interpret-trailers",
        "--parse",
        "--no-divider",
        file.to_str().unwrap(),
    ];
    git_stdout(git, dir, &args)
        .lines()
        .map(String::from)
        .collect()
}

fn arb_line() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "",
        "",
        " ",
        "\r",
        "subject",
        "Some prose.",
        "feat: a subject",
        "Signed-off-by: A <a@example.invalid>",
        "signed-off-by: A <a@example.invalid>\r",
        "Reviewed-by:\tB",
        "Refs:1",
        "Key : spaced",
        "-dash: x",
        "2nd: x",
        ": no key",
        "two words: x",
        "  an indented line",
        "\tanother",
        "(cherry picked from commit 0123)",
        "# a comment",
        "\u{c}",
        "Conflicts:",
        "\tpath/to/file",
        "  Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>",
        "Co-authored-by: Claude Opus 5.6 <noreply@anthropic.com>",
    ])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// After we add trailers, Git finds every trailer that it found before,
    /// followed by the ones that we added.
    #[test]
    fn git_finds_the_old_trailers_and_the_new_ones(
        lines in prop::collection::vec(arb_line(), 1..10),
        end in prop::sample::select(vec!["", "\n", "\n\n"]),
    ) {
        let (_dir, repo, git) = init_test_repo();
        let message = lines.join("\n") + end;
        prop_assume!(!message.trim_matches('\n').is_empty());
        let credit = "Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>";
        let trailers = [("Co-Authored-By", "Claude Opus 5.6 <noreply@anthropic.com>"), ("Via", "writ")]
            .map(|(key, value)| TrailerSource::Fixed {
                key: TrailerKey::new(key).unwrap(),
                value: TrailerValue::new(value).unwrap(),
            });

        let mut expected = git_trailers(&git, &repo, &message);
        if !expected.iter().any(|have| have.eq_ignore_ascii_case(credit)) {
            expected.push(credit.into());
        }
        expected.push("Via: writ".into());
        let rendered = render_replay_message(&message, &trailers, &sample_object_id('a'));
        prop_assert_eq!(git_trailers(&git, &repo, &rendered), expected, "{:?}", rendered);
    }
}

#[test]
fn render_message_returns_original_when_no_trailers() {
    let bundle = sample_object_id('a');
    let out = render_replay_message("subject\n\nbody\n", &[], &bundle);
    assert_eq!(out, "subject\n\nbody\n");
}

#[test]
fn render_message_appends_fixed_trailer_after_blank_line_when_body_is_prose() {
    let bundle = sample_object_id('a');
    let trailer = TrailerSource::Fixed {
        key: TrailerKey::new("Co-authored-by").unwrap(),
        value: TrailerValue::new("Octocat <octocat@example.invalid>").unwrap(),
    };
    let out = render_replay_message("subject\n\nbody\n", &[trailer], &bundle);
    assert_eq!(
        out,
        "subject\n\nbody\n\nCo-authored-by: Octocat <octocat@example.invalid>\n",
    );
}

#[test]
fn render_message_appends_to_existing_trailer_block_with_single_newline() {
    let bundle = sample_object_id('a');
    let trailer = TrailerSource::Fixed {
        key: TrailerKey::new("Replay-source").unwrap(),
        value: TrailerValue::new("writ-broker").unwrap(),
    };
    let original = "subject\n\nbody\n\nCo-authored-by: Alice <alice@example.invalid>\n";
    let out = render_replay_message(original, &[trailer], &bundle);
    // Single trailer block at the end — no blank line between
    // the existing Co-authored-by and our new Replay-source.
    assert_eq!(
        out,
        "subject\n\nbody\n\nCo-authored-by: Alice <alice@example.invalid>\n\
             Replay-source: writ-broker\n",
    );
}

/// Regression test: a single-line subject that happens to match
/// trailer syntax (e.g. a conventional-commits subject like
/// `feat: foo`) is the subject, not a trailer block. The new
/// trailer must be separated by a blank line so
/// `git interpret-trailers --parse` recognises it.
#[test]
fn render_message_treats_trailer_shaped_subject_as_subject_not_trailer_block() {
    let bundle = sample_object_id('a');
    let trailer = TrailerSource::OriginalCommitSha {
        key: TrailerKey::new("Replay-from").unwrap(),
    };
    let out = render_replay_message("Fix: bug\n", &[trailer], &bundle);
    // Blank line between subject and the appended trailer block:
    // git's parser requires this separation, and our walker has
    // to honour it or replayed commits lose their provenance
    // trailer to the parser.
    assert_eq!(
        out,
        format!("Fix: bug\n\nReplay-from: {}\n", bundle.as_str())
    );
}

#[test]
fn trailer_block_detection_rejects_single_paragraph_message() {
    // Even though the line itself matches trailer syntax, with
    // no blank-line separation there is no trailer block to
    // append to — git treats this as a subject.
    assert!(!message_ends_with_trailer_block("Fix: bug\n"));
}

#[test]
fn render_message_substitutes_bundle_sha_in_dynamic_trailer() {
    let bundle = sample_object_id('c');
    let trailer = TrailerSource::OriginalCommitSha {
        key: TrailerKey::new("Replay-from").unwrap(),
    };
    let out = render_replay_message("msg\n", &[trailer], &bundle);
    assert_eq!(out, format!("msg\n\nReplay-from: {}\n", bundle.as_str()),);
}

#[test]
fn render_message_handles_empty_original() {
    let bundle = sample_object_id('a');
    let trailer = TrailerSource::Fixed {
        key: TrailerKey::new("Replay-source").unwrap(),
        value: TrailerValue::new("writ-broker").unwrap(),
    };
    let out = render_replay_message("", &[trailer], &bundle);
    assert_eq!(out, "Replay-source: writ-broker\n");
}

#[test]
fn render_message_strips_redundant_trailing_newlines() {
    let bundle = sample_object_id('a');
    let trailer = TrailerSource::Fixed {
        key: TrailerKey::new("Replay-source").unwrap(),
        value: TrailerValue::new("writ-broker").unwrap(),
    };
    let out = render_replay_message("subject\n\nbody\n\n\n\n", &[trailer], &bundle);
    // The body retains its single trailing newline; the trailer
    // block sits one blank line below it; the whole message
    // ends with exactly one newline.
    assert_eq!(out, "subject\n\nbody\n\nReplay-source: writ-broker\n",);
}

#[test]
fn trailer_block_detection_recognises_well_formed_block() {
    assert!(message_ends_with_trailer_block(
        "subject\n\nCo-authored-by: Alice <a@x>\nSigned-off-by: Bob <b@x>\n",
    ));
}

#[test]
fn trailer_block_detection_rejects_prose_last_paragraph() {
    assert!(!message_ends_with_trailer_block(
        "subject\n\nthis is prose\n"
    ));
}

#[test]
fn trailer_block_detection_rejects_mixed_paragraph() {
    // The last paragraph has one trailer line followed by a
    // prose line. Strict matching: not a trailer block.
    assert!(!message_ends_with_trailer_block(
        "subject\n\nCo-authored-by: Alice <a@x>\nand some prose here\n",
    ));
}

/// If the agent has already credited itself, don't add the same trailer again,
/// even if it used different capital letters. A similar line in the body of the
/// message isn't a trailer.
#[test]
fn a_trailer_the_message_already_has_is_not_repeated() {
    let trailer = TrailerSource::Fixed {
        key: TrailerKey::new("Co-Authored-By").unwrap(),
        value: TrailerValue::new("Claude Opus 5.6 <noreply@anthropic.com>").unwrap(),
    };
    let sha = sample_object_id('a');
    let render = |message: &str| render_message(message, std::slice::from_ref(&trailer), &sha);

    let credited = "subject\n\nCo-authored-by: Claude Opus 5.6 <noreply@anthropic.com>\n";
    assert_eq!(render(credited), credited);

    let other = "subject\n\nCo-authored-by: Claude Haiku 5.5 <noreply@anthropic.com>\n";
    assert_eq!(
        render(other),
        format!("{other}Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\n"),
    );

    let prose =
        "subject\n\nCo-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\nsays the body\n";
    assert_eq!(
        render(prose),
        format!("{prose}\nCo-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>\n"),
    );
}
