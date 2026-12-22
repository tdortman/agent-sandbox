{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/remote-hosts.nix { inherit inputs lib pkgs; }).mkCheck "destinations" [
  "arguments"
  "keys"
  "hung"
  "aliases"
  "denies"
]
