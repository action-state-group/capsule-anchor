### Fixed

- **The local witness starts with a certificate Go accepts on macOS.** With `/usr/bin/openssl`
  (LibreSSL), `ci/local-witness/start.sh` wrote explicit curve parameters, which Go clients refuse.
