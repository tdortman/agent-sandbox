{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/proxy-http.nix { inherit inputs lib pkgs; }).mkCheck "plain" [
  "conncap"
  "dial"
  "dns-churn"
  "halfclose"
  "leading-crlf"
  "methods"
  "reused-port"
]
