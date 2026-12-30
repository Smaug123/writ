//! Write records as `key=value` lines, with a blank line between records.

use std::io::Write;

use crate::core::RequestId;
use crate::git_push_review::ReviewCode;
use crate::protocol::{AgentVmSessionInfo, StagedPushDetail, StagedPushSummary};
use crate::vm_git::GitObjectId;

/// List proposed pushes. A proposal to create a branch prints
/// `expected_remote_head=<branch_creation>`.
pub fn write_staged_push_summaries(
    out: &mut dyn Write,
    pushes: &[StagedPushSummary],
) -> std::io::Result<()> {
    for (index, push) in pushes.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(out, "push_request_id={}", push.push_request_id)?;
        writeln!(out, "repo={}", push.repo)?;
        writeln!(out, "branch={}", push.branch.as_str())?;
        match &push.expected_remote_head {
            Some(oid) => writeln!(out, "expected_remote_head={}", oid.as_str())?,
            None => writeln!(out, "expected_remote_head=<branch_creation>")?,
        }
        writeln!(out, "new_head={}", push.new_head.as_str())?;
        writeln!(out, "staged_at={}", push.staged_at.as_millis())?;
    }
    Ok(())
}

/// Show a proposal, its bundle size and its audit record. If no outcome has been
/// recorded, this prints `audit_result=<none>`.
pub fn write_staged_push_detail(
    out: &mut dyn Write,
    push: &StagedPushDetail,
) -> std::io::Result<()> {
    write_staged_push_summaries(out, std::slice::from_ref(&push.summary))?;
    writeln!(out, "bundle_bytes={}", push.bundle_bytes)?;
    writeln!(out, "session_id={}", push.audit.session_id)?;
    writeln!(out, "received_at={}", push.audit.received_at.as_millis())?;
    match push.audit.result {
        Some(result) => writeln!(out, "audit_result={}", result.as_str())?,
        None => writeln!(out, "audit_result=<none>")?,
    }
    Ok(())
}

/// Print the commits that a staged push adds to its branch, and the command that
/// approves them.
pub fn write_staged_push_changes(
    out: &mut dyn Write,
    request_id: RequestId,
    log: &[u8],
    already_published: &[GitObjectId],
    code: &ReviewCode,
) -> std::io::Result<()> {
    writeln!(out)?;
    if log.is_empty() {
        writeln!(out, "This push doesn't add any commits.")?;
    } else {
        writeln!(
            out,
            "This push adds these commits to the branch. When you approve it, writ \
             replaces their committer and adds a Co-Authored-By line for each model that \
             worked on them."
        )?;
        writeln!(out)?;
        write_untrusted_text(out, log)?;
    }
    if !already_published.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "WARNING: some of these commits come from another branch on GitHub, and aren't \
             on the default branch. If you approve this push, they stay on GitHub even if \
             somebody deletes the other branch. writ leaves them unchanged if they are \
             still on a branch when you approve. They are:"
        )?;
        for commit in already_published {
            writeln!(out, "  {commit}")?;
        }
    }
    writeln!(out)?;
    writeln!(out, "To approve exactly these commits, run:")?;
    writeln!(out, "  writ promote approve {request_id} --reviewed {code}")
}

/// Print text that a guest wrote, without letting it mislead the reader.
///
/// Some characters control the terminal, are invisible, or change the order in
/// which text is displayed. Print these as codes such as `\u{202e}`, so that a
/// patch can't hide part of itself or overwrite what was printed earlier.
/// Newlines and tabs are printed as normal. Bytes that aren't valid UTF-8 are
/// printed as codes such as `\x{e9}`.
///
/// If the text already contains something that looks like one of these codes,
/// replace its backslash with `\u{5c}`. Different texts then never look the same.
pub fn write_untrusted_text(out: &mut dyn Write, text: &[u8]) -> std::io::Result<()> {
    let mut shown = String::with_capacity(text.len());
    for chunk in text.utf8_chunks() {
        let valid = chunk.valid();
        for (at, c) in valid.char_indices() {
            let looks_like_a_code =
                valid[at..].starts_with("\\u{") || valid[at..].starts_with("\\x{");
            if misleads_a_reader(c) || looks_like_a_code {
                shown.extend(c.escape_unicode());
            } else {
                shown.push(c);
            }
        }
        for byte in chunk.invalid() {
            shown.push_str(&format!("\\x{{{byte:02x}}}"));
        }
    }
    out.write_all(shown.as_bytes())
}

fn misleads_a_reader(c: char) -> bool {
    match c {
        '\n' | '\t' => false,
        // The soft hyphen, characters without any width, characters that change
        // the text direction, and other invisible characters.
        '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}'
        | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{feff}'
        | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}' => true,
        c => c.is_control(),
    }
}

/// List VM sessions, including whether each session still has a runtime attached.
pub fn write_agent_vm_sessions(
    out: &mut dyn Write,
    sessions: &[AgentVmSessionInfo],
) -> std::io::Result<()> {
    for (index, session) in sessions.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(out, "session_id={}", session.session_id)?;
        writeln!(out, "status={}", session.status.as_str())?;
        writeln!(out, "subnet_index={}", session.subnet_index)?;
        writeln!(
            out,
            "runtime={}",
            if session.runtime_attached {
                "attached"
            } else {
                "detached"
            }
        )?;
        writeln!(out, "vm={}", session.vm_name)?;
        writeln!(out, "network={}", session.network_name)?;
        writeln!(out, "network_health={}", session.network_health.as_str())?;
        for broker_url in &session.broker_urls {
            writeln!(out, "broker_url={broker_url}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::agent_vm_lifecycle::{AgentVmSessionStateStatus, NetworkHealth};
    use crate::audit::GitPushOutcomeResult;
    use crate::core::{RequestId, SessionId, UnixMillis};
    use crate::protocol::StagedPushAuditView;

    #[test]
    fn agent_vm_list_output_is_key_value_and_marks_runtime_attachment() {
        let detached_id: SessionId = "51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d".parse().unwrap();
        let attached_id: SessionId = "b7960f37-3888-48a9-b0bb-a4edcaab2194".parse().unwrap();
        let sessions = vec![
            AgentVmSessionInfo {
                session_id: detached_id,
                status: AgentVmSessionStateStatus::Running,
                subnet_index: 252,
                vm_name: format!("writ-agent-vm-{detached_id}"),
                network_name: format!("writ-agent-net-{detached_id}"),
                broker_urls: vec!["http://192.168.252.1:51375/".into()],
                runtime_attached: false,
                network_health: NetworkHealth::Unknown,
            },
            AgentVmSessionInfo {
                session_id: attached_id,
                status: AgentVmSessionStateStatus::Starting,
                subnet_index: 253,
                vm_name: format!("writ-agent-vm-{attached_id}"),
                network_name: format!("writ-agent-net-{attached_id}"),
                broker_urls: vec!["http://192.168.253.1:51376/".into()],
                runtime_attached: true,
                network_health: NetworkHealth::Reachable,
            },
        ];
        let mut out = Vec::new();

        write_agent_vm_sessions(&mut out, &sessions).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "session_id=51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d\n",
                "status=running\n",
                "subnet_index=252\n",
                "runtime=detached\n",
                "vm=writ-agent-vm-51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d\n",
                "network=writ-agent-net-51b8fd0f-6c10-454c-b0e6-7df1d60e2e6d\n",
                "network_health=unknown\n",
                "broker_url=http://192.168.252.1:51375/\n",
                "\n",
                "session_id=b7960f37-3888-48a9-b0bb-a4edcaab2194\n",
                "status=starting\n",
                "subnet_index=253\n",
                "runtime=attached\n",
                "vm=writ-agent-vm-b7960f37-3888-48a9-b0bb-a4edcaab2194\n",
                "network=writ-agent-net-b7960f37-3888-48a9-b0bb-a4edcaab2194\n",
                "network_health=reachable\n",
                "broker_url=http://192.168.253.1:51376/\n",
            )
        );
    }

    fn staged_summary_fixture(
        request_id: RequestId,
        branch: &str,
        expected_remote_head: Option<&str>,
        new_head: &str,
        staged_at_ms: i64,
    ) -> StagedPushSummary {
        StagedPushSummary {
            push_request_id: request_id,
            repo: "owner/repo".parse().unwrap(),
            branch: branch.parse().unwrap(),
            expected_remote_head: expected_remote_head.map(|s| s.parse().unwrap()),
            new_head: new_head.parse().unwrap(),
            staged_at: UnixMillis::from_millis(staged_at_ms),
        }
    }

    #[test]
    fn staged_push_list_output_is_key_value_separated_by_blank_lines() {
        let id_a: RequestId = "11111111-1111-1111-1111-111111111111".parse().unwrap();
        let id_b: RequestId = "22222222-2222-2222-2222-222222222222".parse().unwrap();
        let pushes = vec![
            staged_summary_fixture(
                id_a,
                "feature/x",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                1_700_000_001_000,
            ),
            staged_summary_fixture(
                id_b,
                "feature/y",
                None,
                "cccccccccccccccccccccccccccccccccccccccc",
                1_700_000_002_000,
            ),
        ];
        let mut out = Vec::new();

        write_staged_push_summaries(&mut out, &pushes).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "push_request_id=11111111-1111-1111-1111-111111111111\n",
                "repo=owner/repo\n",
                "branch=feature/x\n",
                "expected_remote_head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
                "new_head=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
                "staged_at=1700000001000\n",
                "\n",
                "push_request_id=22222222-2222-2222-2222-222222222222\n",
                "repo=owner/repo\n",
                "branch=feature/y\n",
                "expected_remote_head=<branch_creation>\n",
                "new_head=cccccccccccccccccccccccccccccccccccccccc\n",
                "staged_at=1700000002000\n",
            )
        );
    }

    #[test]
    fn staged_push_detail_output_appends_bundle_and_audit_fields() {
        let request_id: RequestId = "33333333-3333-3333-3333-333333333333".parse().unwrap();
        let session_id: SessionId = "44444444-4444-4444-4444-444444444444".parse().unwrap();
        let summary = staged_summary_fixture(
            request_id,
            "main",
            Some("dddddddddddddddddddddddddddddddddddddddd"),
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            1_700_000_500_000,
        );
        let detail = StagedPushDetail {
            summary,
            bundle_bytes: 4096,
            audit: StagedPushAuditView {
                session_id,
                received_at: UnixMillis::from_millis(1_700_000_500_250),
                result: Some(GitPushOutcomeResult::Staged),
            },
        };
        let mut out = Vec::new();

        write_staged_push_detail(&mut out, &detail).unwrap();

        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "push_request_id=33333333-3333-3333-3333-333333333333\n",
                "repo=owner/repo\n",
                "branch=main\n",
                "expected_remote_head=dddddddddddddddddddddddddddddddddddddddd\n",
                "new_head=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n",
                "staged_at=1700000500000\n",
                "bundle_bytes=4096\n",
                "session_id=44444444-4444-4444-4444-444444444444\n",
                "received_at=1700000500250\n",
                "audit_result=staged\n",
            )
        );
    }

    /// An audit row that exists without an outcome row prints as
    /// `<none>` rather than being suppressed: an operator triaging a
    /// stuck staged push wants to see the missing outcome explicitly.
    #[test]
    fn staged_push_detail_output_renders_missing_audit_outcome_as_none() {
        let request_id: RequestId = "55555555-5555-5555-5555-555555555555".parse().unwrap();
        let session_id: SessionId = "66666666-6666-6666-6666-666666666666".parse().unwrap();
        let detail = StagedPushDetail {
            summary: staged_summary_fixture(
                request_id,
                "main",
                None,
                "ffffffffffffffffffffffffffffffffffffffff",
                1,
            ),
            bundle_bytes: 0,
            audit: StagedPushAuditView {
                session_id,
                received_at: UnixMillis::from_millis(2),
                result: None,
            },
        };
        let mut out = Vec::new();

        write_staged_push_detail(&mut out, &detail).unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("audit_result=<none>\n"), "{rendered}");
        assert!(
            rendered.contains("expected_remote_head=<branch_creation>\n"),
            "{rendered}",
        );
    }

    use proptest::prelude::*;

    fn shown(text: impl AsRef<[u8]>) -> String {
        let mut out = Vec::new();
        write_untrusted_text(&mut out, text.as_ref()).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Turn the codes back into what they stand for.
    fn restore(mut shown: &str) -> Vec<u8> {
        let mut text = Vec::new();
        while let Some(first) = shown.chars().next() {
            let code = |prefix| {
                let (hex, rest) = shown.strip_prefix(prefix)?.split_once('}')?;
                Some((u32::from_str_radix(hex, 16).ok()?, rest))
            };
            if let Some((c, rest)) = code("\\u{") {
                text.extend(char::from_u32(c).unwrap().to_string().bytes());
                shown = rest;
            } else if let Some((byte, rest)) = code("\\x{") {
                text.push(u8::try_from(byte).unwrap());
                shown = rest;
            } else {
                text.extend(first.to_string().bytes());
                shown = &shown[first.len_utf8()..];
            }
        }
        text
    }

    /// The operator gets a warning exactly when some of the commits come from
    /// another branch. The last line is always the command to run next.
    #[test]
    fn a_push_is_shown_with_the_command_that_approves_it() {
        let push = RequestId::new();
        let commit = GitObjectId::new("c".repeat(40)).unwrap();
        let commits = std::slice::from_ref(&commit);
        for (log, listed, published) in [
            ("", &[][..], &[][..]),
            ("commit c\n", commits, &[]),
            ("commit c\n", commits, commits),
        ] {
            let code = ReviewCode::new(push, listed);
            let mut out = Vec::new();
            write_staged_push_changes(&mut out, push, log.as_bytes(), published, &code).unwrap();
            let out = String::from_utf8(out).unwrap();
            assert!(out.contains(log), "{out}");
            assert_eq!(out.contains("doesn't add any commits"), log.is_empty());
            assert_eq!(out.contains("WARNING"), !published.is_empty(), "{out}");
            assert_eq!(out.contains(commit.as_str()), !published.is_empty());
            let command = format!("\n  writ promote approve {push} --reviewed {code}\n");
            assert!(out.ends_with(&command), "{out}");
        }
    }

    proptest! {
        /// Misleading characters never reach the terminal, and different texts
        /// never look the same.
        #[test]
        fn untrusted_text_is_shown_without_what_misleads(
            parts in prop::collection::vec(
                prop_oneof![
                    4 => "[ -~\n\t]{1,8}".prop_map(String::into_bytes),
                    1 => any::<char>().prop_map(|c| c.to_string().into_bytes()),
                    1 => prop::collection::vec(any::<u8>(), 1..4),
                    2 => prop::sample::select(vec![
                        "\u{1b}", "\r", "\u{8}", "\u{202e}", "\u{200b}",
                        "\\", "\\u{200b}", "\\u{", "\\x{ff}", "u{200b}",
                    ]).prop_map(|text| text.as_bytes().to_vec()),
                ],
                0..12,
            ),
        ) {
            let text: Vec<u8> = parts.concat();
            let shown = shown(&text);
            prop_assert!(!shown.contains(misleads_a_reader), "{shown:?}");
            prop_assert_eq!(restore(&shown), text, "{:?}", shown);
        }
    }

    /// Every character that Unicode says is invisible unless a font supports it
    /// (`Default_Ignorable_Code_Point` in `DerivedCoreProperties.txt`).
    #[test]
    fn every_invisible_character_is_shown_as_a_code() {
        for range in [
            0xad..=0xad,
            0x34f..=0x34f,
            0x61c..=0x61c,
            0x115f..=0x1160,
            0x17b4..=0x17b5,
            0x180b..=0x180f,
            0x200b..=0x200f,
            0x202a..=0x202e,
            0x2060..=0x206f,
            0x3164..=0x3164,
            0xfe00..=0xfe0f,
            0xfeff..=0xfeff,
            0xffa0..=0xffa0,
            0xfff0..=0xfff8,
            0x1bca0..=0x1bca3,
            0x1d173..=0x1d17a,
            0xe0000..=0xe0fff,
        ] {
            for c in range.filter_map(char::from_u32) {
                assert_eq!(shown(c.to_string()), c.escape_unicode().to_string());
            }
        }
    }

    #[test]
    fn untrusted_text_cannot_drive_the_terminal() {
        assert_eq!(shown("+\tok\n"), "+\tok\n");
        assert_eq!(shown("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(shown("safe\rEVIL"), "safe\\u{d}EVIL");
        assert_eq!(shown("if x \u{202e}{"), "if x \\u{202e}{");
        assert_eq!(shown(r"\n \u{200b}"), r"\n \u{5c}u{200b}");
        assert_eq!(shown(b"-caf\xe9\n+caf\xe8\n"), "-caf\\x{e9}\n+caf\\x{e8}\n");
    }
}
