//! Merge agent-sandbox policy layers with deny-wins semantics.

mod io;
#[cfg(test)]
pub(crate) use io::policy_json;

mod merge;
mod project;

#[cfg(test)]
mod tests;

pub use io::{
    LoadedPolicy, POLICY_CACHE_TTL, PolicyStamp, atomic_write_policy, chown_policy_path,
    load_policy, load_policy_stamped, load_policy_strict, observe_policy_files, parse_policy,
    policy_changes, resolve_policy_write_path,
};
pub use merge::merge_layers;
pub use project::{ProjectPolicyContext, trusted_project_policy_path};
