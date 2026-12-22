{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/dns-attribution.nix { inherit inputs lib pkgs; }).mkCheck "bounds" [
  "expiry"
  "bypass"
  "wire"
  "outage"
]
