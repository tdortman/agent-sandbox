{
  lib,
  pkgs,
  inputs,
  ...
}:
(import ../e2e/transport-resource.nix { inherit inputs lib pkgs; }).mkCheck "resource" [
  "gates"
  "syscalls"
  "ipc"
  "datagram"
  "aliases"
  "terminals"
  "swap"
  "stderr"
  "stderr-gone"
]
