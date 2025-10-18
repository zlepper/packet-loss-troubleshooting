{
  description = "Cloudflare network packet troubleshooting tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      pkgsStatic = pkgs.pkgsStatic;
    in
    {
      packages.${system}.default = pkgsStatic.rustPlatform.buildRustPackage {
        pname = "cloudflare-troubleshooting";
        version = "0.1.0";

        src = ./.;

        cargoLock = {
          lockFile = ./Cargo.lock;
        };

        meta = {
          description = "Network packet troubleshooting tool for detecting packet loss and corruption";
          license = pkgs.lib.licenses.mit;
        };
      };

      devShells.${system}.default = pkgs.mkShell {
        buildInputs = with pkgs; [
          rustc
          cargo
          rustfmt
          clippy
        ];
      };
    };
}
