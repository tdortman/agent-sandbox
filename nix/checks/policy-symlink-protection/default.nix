# Regression guard for ~/.config/agent-sandbox policy-symlink protection.
#
# The dynamic-FS wrapper bind-mounts the host root with `--bind / /`, which
# makes the user's $HOME (including ~/.config/agent-sandbox) fully writable
# inside the sandbox. Rebinding the logical config directory read-only is
# not sufficient: a symlinked policy.json points outside that directory
# (typically into a chezmoi dotfiles repo), and writes through the symlink
# land on the target path. The fix (lib.nix `policyScript` block) also
# rebinds the resolved symlink target and its existing parent read-only.
#
# This check builds a sample dynamic wrapper via `agentSandboxLib.mkWrapPackage`
# with `policyContext = true` and asserts the generated script contains the
# expected symlink-handling anchors. It is a build-time Nix check, not a
# NixOS VM test; no bwrap is run.
{
  lib,
  pkgs,
  ...
}:
let
  agentSandboxLib = import ../../modules/nixos/agent-sandbox/lib.nix {
    inherit lib;
  };

  # `pkgs.hello` is a stand-in for `agent-sandbox-fs-arm`; the script text
  # references the path but the build does not execute it.
  sampleWrapper = agentSandboxLib.mkWrapPackage pkgs {
    package = pkgs.hello;
    fsArmPkg = pkgs.hello;
    packageName = "hello";
    policyContext = true;
    policySocket = "/tmp/policy-symlink-regression.sock";
  };
in
pkgs.runCommand "policy-symlink-regression" { } ''
  fail() { echo "FAIL: $*" >&2; exit 1; }
  has() { grep -F -q -- "$1" wrapper.sh || fail "$2"; }

  # `mkWrapPackage` returns a symlinkJoin; the real script is the symlink
  # target of the wrapped binary.
  SCRIPT=$(readlink -f ${sampleWrapper}/bin/hello)
  [[ -n "$SCRIPT" && -f "$SCRIPT" ]] || fail "wrapped script not found at ${sampleWrapper}/bin/hello"
  cp "$SCRIPT" wrapper.sh

  # 1. Baseline: the logical config directory is ro-bound. The current
  #    implementation binds it via the `_asbx_ro_bind_once` dedup helper
  #    rather than a direct `RUNTIME_ARGS+=(--ro-bind ...)` call. This
  #    alone is insufficient for symlinked policy files (writes through
  #    the symlink land on the target path), so subsequent assertions
  #    cover the new symlink-target protection.
  has '_asbx_user_config="$_agent_sandbox_home/.config/agent-sandbox"' "logical config dir variable is not assigned"
  has '_asbx_ro_bind_once "$_asbx_user_config"' "logical config dir is not ro-bound (insufficient baseline missing)"

  # 2. The new dedup helper is defined.
  has '_asbx_ro_bind_once()' "_asbx_ro_bind_once() helper not defined"

  # 3. The new parent-walk helper is defined.
  has '_asbx_existing_parent()' "_asbx_existing_parent() helper not defined"

  # 4. The new symlink-target-parent resolver is defined.
  has '_asbx_policy_target_parent()' "_asbx_policy_target_parent() resolver not defined"

  # 5. The ro-bind helper appends to RUNTIME_ARGS (the actual mount mechanism).
  has 'RUNTIME_ARGS+=(--ro-bind "$_asbx_path" "$_asbx_path")' "_asbx_ro_bind_once body does not emit RUNTIME_ARGS ro-bind"

  # 6. Policy candidates are resolved via `readlink -f` to chase symlinks.
  has 'readlink -f "$_asbx_policy_candidate"' "readlink -f resolution of policy candidate missing"

  # 7. The resolved real path (the symlink target file itself) is ro-bound.
  has '_asbx_ro_bind_once "$_asbx_policy_real"' "ro-bind of resolved real path (symlink target) missing"

  # 8. The resolved target's existing parent (the symlink target's parent) is
  #    ro-bound. This guards the case where the target's parent is also outside
  #    the protected config tree (e.g. inside a chezmoi dotfiles repo).
  has '_asbx_ro_bind_once "$_asbx_policy_parent"' "ro-bind of resolved target's existing parent missing"

  # 9. The project .agent-sandbox directory is ro-bound when it exists.
  has '_asbx_ro_bind_once "$_asbx_project_agent_sandbox"' "project .agent-sandbox ro-bind missing"

  # 10. The home-extension package policy file is a protection candidate,
  #     with the package name baked in.
  has '_asbx_package_policy_home="$_asbx_user_config/packages/hello.json"' "home-extension package policy candidate missing"
  has '_asbx_policy_candidates+=("$_asbx_package_policy_home")' "home-extension package policy candidate not appended to candidates"

  # 11. The package-specific project policy file is a protection candidate.
  has '_asbx_package_policy_project="$_agent_sandbox_project_root/.agent-sandbox/packages/hello.json"' "package project policy candidate missing"
  has '_asbx_policy_candidates+=("$_asbx_package_policy_project")' "package project policy candidate not appended to candidates"

  # 12. Both package candidates are covered by the candidate loop that
  #     ro-binds the resolved target's existing parent and the resolved
  #     real path (asserted in checks 6-8), so a write through a symlinked
  #     package policy file lands on a read-only bind.
  has '_asbx_policy_candidates[@]' "candidate loop over package policy files missing"

  echo "PASS: policy-symlink protection regression guard satisfied"
  touch $out
''
