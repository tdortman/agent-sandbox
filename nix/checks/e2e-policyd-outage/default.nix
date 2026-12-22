{
  lib,
  pkgs,
  inputs,
  ...
}:
import ../e2e/policyd-outage.nix { inherit inputs lib pkgs; }
