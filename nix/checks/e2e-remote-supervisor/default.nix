{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/remote-hosts.nix { inherit inputs lib pkgs; }).mkCheck "supervisor" [
  "guards"
  "kernel"
  "blocking"
  "signals"
  "naming"
  "lifetime"
  "descriptors"
]
