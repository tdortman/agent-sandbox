{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/filesystem-mutation.nix { inherit inputs lib pkgs; }).mkCheck "mutation" [
  "ends"
  "aliases"
  "races"
  "mountpoints"
  "descriptors"
  "entries"
  "selves"
  "creates"
  "swap"
]
