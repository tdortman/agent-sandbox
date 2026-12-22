{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/control-plane.nix { inherit inputs lib pkgs; }).mkCheck "grant" [
  "plant"
  "confirm"
]
