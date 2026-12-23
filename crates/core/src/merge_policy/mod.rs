//! Merge agent-sandbox policy layers with deny-wins semantics.

mod document;
mod io;
mod merge;

pub use document::{parse_policy, validate_policy};
pub use io::{
    LoadedPolicy, POLICY_CACHE_TTL, PolicyStamp, ProjectPolicyContext, atomic_write_policy,
    chown_policy_path, load_policy, load_policy_stamped, load_policy_strict, observe_policy_files,
    policy_changes, policy_json, resolve_policy_write_path, trusted_project_policy_path,
};
pub use merge::merge_layers;
