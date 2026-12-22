{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/proxy-http.nix { inherit inputs lib pkgs; }).mkCheck "requests" [
  "authority"
  "garbage"
  "mtls"
  "paths"
  "reuse"
  "tunnels"
  "websocket"
]
