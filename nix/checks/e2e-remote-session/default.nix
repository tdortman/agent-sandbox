{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/remote-hosts.nix { inherit inputs lib pkgs; }).mkCheck "session" [
  "prompts"
  "transfer"
  "teardown"
  "names"
  "custodyRequests"
  "policies"
  "quic"
]
