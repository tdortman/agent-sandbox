{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/control-plane.nix { inherit inputs lib pkgs; }).mkTrustCheck "trust"
