### Fixed

- **`Location` of `POST /entries` and `GET /entries/{id}` names the scheme the caller used (#209).** Behind a
  TLS-terminating proxy it said `http://`; it now follows `X-Forwarded-Proto` (`http` or `https` only).
