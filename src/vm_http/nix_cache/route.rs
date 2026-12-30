//! Recognise Nix cache requests and decide whether a local miss can go upstream.

use crate::nix_binary_cache::{NixCacheNarFileName, NixStoreHashPart};

use super::super::{VmHttpRequest, VmHttpResponse, VmHttpStatus};

/// Guest cache endpoint that can fetch missing entries from upstream.
pub const VM_NIX_CACHE_PATH_PREFIX: &str = "/v1/nix/cache";
/// Guest endpoint restricted to the broker's local archives. A miss returns 404.
/// Point the development shell here to check that all its packages are already
/// available.
pub const VM_NIX_PREWARM_PATH_PREFIX: &str = "/v1/nix/prewarm";
/// HTTP Basic username for the guest's Nix client. The session token is the
/// password.
pub const VM_NIX_BASIC_LOGIN: &str = "writ-vm";
/// Local reply to `nix-cache-info`. Nix needs `StoreDir` to match the guest's
/// store directory before it will use this cache.
pub(super) const VM_NIX_CACHE_INFO_BODY: &str =
    "StoreDir: /nix/store\nWantMassQuery: 0\nPriority: 40\n";

/// Which cache resource the guest requested.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::vm_http) enum VmNixCacheRoute {
    CacheInfo,
    NarInfo { hash: NixStoreHashPart },
    Nar { file: NixCacheNarFileName },
}

/// What to do if all local archives miss.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(in crate::vm_http) enum VmNixCacheView {
    /// Try the upstream cache after a local miss.
    Proxied,
    /// Return 404 without contacting the upstream cache.
    LocalOnly,
}

/// Is the target at or below either cache prefix? Individual resources still need
/// to be checked.
pub(in crate::vm_http) fn is_nix_cache_target(target: &str) -> bool {
    is_target_under(VM_NIX_CACHE_PATH_PREFIX, target)
        || is_target_under(VM_NIX_PREWARM_PATH_PREFIX, target)
}

fn is_target_under(prefix: &str, target: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// Recognise a cache resource and its lookup policy, rejecting invalid store
/// hashes and archive filenames.
pub(super) fn classify_nix_cache_target(target: &str) -> Option<(VmNixCacheView, VmNixCacheRoute)> {
    if let Some(route) = classify_target_under(VM_NIX_CACHE_PATH_PREFIX, target) {
        return Some((VmNixCacheView::Proxied, route));
    }
    classify_target_under(VM_NIX_PREWARM_PATH_PREFIX, target)
        .map(|route| (VmNixCacheView::LocalOnly, route))
}

fn classify_target_under(prefix: &str, target: &str) -> Option<VmNixCacheRoute> {
    let suffix = target.strip_prefix(prefix)?.strip_prefix('/')?;
    if suffix == "nix-cache-info" {
        return Some(VmNixCacheRoute::CacheInfo);
    }
    if let Some(file) = suffix.strip_prefix("nar/") {
        return NixCacheNarFileName::new(file)
            .ok()
            .map(|file| VmNixCacheRoute::Nar { file });
    }
    let hash = suffix.strip_suffix(".narinfo")?;
    if NixStoreHashPart::validate(hash).is_err() {
        return None;
    }
    let hash = NixStoreHashPart::new(hash).expect("validated Nix store hash should parse");
    Some(VmNixCacheRoute::NarInfo { hash })
}

/// Answer as an empty cache, serving only `nix-cache-info`.
pub(in crate::vm_http) fn route_nix_cache_request_without_upstream(
    request: &VmHttpRequest,
) -> VmHttpResponse {
    // With no upstream service configured the two views coincide: nothing is
    // served but the synthetic cache metadata, and every narinfo/NAR is a miss.
    let Some((_view, route)) = classify_nix_cache_target(&request.target) else {
        return VmHttpResponse::text(VmHttpStatus::NotFound, "not found");
    };
    match (request.method.as_str(), route) {
        ("GET", VmNixCacheRoute::CacheInfo) => {
            VmHttpResponse::text(VmHttpStatus::Ok, VM_NIX_CACHE_INFO_BODY)
        }
        ("HEAD", VmNixCacheRoute::CacheInfo) => VmHttpResponse::text(VmHttpStatus::Ok, ""),
        ("GET" | "HEAD", VmNixCacheRoute::NarInfo { .. } | VmNixCacheRoute::Nar { .. }) => {
            VmHttpResponse::text(VmHttpStatus::NotFound, "not found")
        }
        (
            _,
            VmNixCacheRoute::CacheInfo
            | VmNixCacheRoute::NarInfo { .. }
            | VmNixCacheRoute::Nar { .. },
        ) => VmHttpResponse::text(VmHttpStatus::MethodNotAllowed, "method not allowed"),
    }
}

/// Property-based spec for [`classify_nix_cache_target`]: arbitrary valid
/// store-hash narinfo paths and NAR filenames classify to the matching route
/// under *both* serving prefixes (proxied and pre-warm-only), and arbitrary
/// malformed ones (wrong-length hashes, illegal NAR-name bytes) classify to
/// nothing under either. Example/edge-case path rejections live in
/// `route_tests.rs`.
#[cfg(test)]
mod spec {
    use super::*;
    use proptest::prelude::*;

    fn arb_view_prefix() -> impl Strategy<Value = (VmNixCacheView, &'static str)> {
        prop_oneof![
            Just((VmNixCacheView::Proxied, VM_NIX_CACHE_PATH_PREFIX)),
            Just((VmNixCacheView::LocalOnly, VM_NIX_PREWARM_PATH_PREFIX)),
        ]
    }

    fn arb_nix_hash_part() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop::sample::select(
                b"0123456789abcdfghijklmnpqrsvwxyz"
                    .iter()
                    .copied()
                    .map(char::from)
                    .collect::<Vec<_>>(),
            ),
            32,
        )
        .prop_map(|chars| chars.into_iter().collect())
    }

    fn arb_wrong_length_nix_hash_part() -> impl Strategy<Value = String> {
        prop_oneof![0usize..32, 33usize..64].prop_flat_map(|len| {
            prop::collection::vec(
                prop::sample::select(
                    b"0123456789abcdfghijklmnpqrsvwxyz"
                        .iter()
                        .copied()
                        .map(char::from)
                        .collect::<Vec<_>>(),
                ),
                len,
            )
            .prop_map(|chars| chars.into_iter().collect())
        })
    }

    fn arb_nix_nar_file_char() -> impl Strategy<Value = char> {
        prop::sample::select(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._+"
                .iter()
                .copied()
                .map(char::from)
                .collect::<Vec<_>>(),
        )
    }

    fn arb_nix_nar_file_edge_char() -> impl Strategy<Value = char> {
        prop::sample::select(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+"
                .iter()
                .copied()
                .map(char::from)
                .collect::<Vec<_>>(),
        )
    }

    fn arb_invalid_nix_nar_file_char() -> impl Strategy<Value = char> {
        let invalid_ascii = (0u8..=127)
            .filter(|byte| {
                !((*byte).is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'+'))
            })
            .map(char::from)
            .collect::<Vec<_>>();
        prop_oneof![
            prop::sample::select(invalid_ascii),
            prop::sample::select(vec!['é', 'λ', '\u{80}', '\u{2028}']),
        ]
    }

    fn arb_nix_nar_file() -> impl Strategy<Value = String> {
        prop_oneof![
            arb_nix_nar_file_edge_char().prop_map(|c| c.to_string()),
            (
                arb_nix_nar_file_edge_char(),
                prop::collection::vec(arb_nix_nar_file_char(), 0..=62),
                arb_nix_nar_file_edge_char(),
            )
                .prop_map(|(first, middle, last)| {
                    let mut out = String::with_capacity(middle.len() + 2);
                    out.push(first);
                    out.extend(middle);
                    out.push(last);
                    out
                }),
        ]
    }

    fn arb_nix_nar_file_with_invalid_char() -> impl Strategy<Value = String> {
        (
            arb_nix_nar_file_edge_char(),
            prop::collection::vec(arb_nix_nar_file_char(), 0..=16),
            arb_invalid_nix_nar_file_char(),
            prop::collection::vec(arb_nix_nar_file_char(), 0..=16),
            arb_nix_nar_file_edge_char(),
        )
            .prop_map(|(first, before, invalid, after, last)| {
                let mut out = String::with_capacity(before.len() + after.len() + 3);
                out.push(first);
                out.extend(before);
                out.push(invalid);
                out.extend(after);
                out.push(last);
                out
            })
    }

    proptest! {
        #[test]
        fn valid_nix_store_hash_parts_are_narinfo_routes(
            (view, prefix) in arb_view_prefix(),
            hash in arb_nix_hash_part(),
        ) {
            let target = format!("{prefix}/{hash}.narinfo");
            let parsed_hash = NixStoreHashPart::new(hash).unwrap();
            prop_assert_eq!(
                classify_nix_cache_target(&target),
                Some((view, VmNixCacheRoute::NarInfo { hash: parsed_hash }))
            );
        }

        #[test]
        fn wrong_length_nix_store_hash_parts_are_not_narinfo_routes(
            (_view, prefix) in arb_view_prefix(),
            hash in arb_wrong_length_nix_hash_part(),
        ) {
            let target = format!("{prefix}/{hash}.narinfo");
            prop_assert_eq!(classify_nix_cache_target(&target), None);
        }

        #[test]
        fn valid_nix_cache_nar_filenames_are_nar_routes(
            (view, prefix) in arb_view_prefix(),
            file in arb_nix_nar_file(),
        ) {
            let target = format!("{prefix}/nar/{file}");
            let parsed_file = NixCacheNarFileName::new(file).unwrap();
            prop_assert_eq!(
                classify_nix_cache_target(&target),
                Some((view, VmNixCacheRoute::Nar { file: parsed_file }))
            );
        }

        #[test]
        fn invalid_nix_cache_nar_filename_characters_are_not_nar_routes(
            (_view, prefix) in arb_view_prefix(),
            file in arb_nix_nar_file_with_invalid_char(),
        ) {
            let target = format!("{prefix}/nar/{file}");
            prop_assert_eq!(classify_nix_cache_target(&target), None);
        }
    }
}
