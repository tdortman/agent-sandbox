{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/control-plane.nix { inherit inputs lib pkgs; }).mkCheck "boundary" [
  "sockets"
  "foreign-uid"
  "pid"
  "self-grant"
  "forged"
  "symlinked"
  "lookalike"
  "deny-wins"
  "sudo-scopes"
  "line-limit"
]
