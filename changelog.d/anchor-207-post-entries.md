### Added

- **`POST /entries` gives a History anchor its Receipt (#207).** A SCRAPI client posts a COSE_Sign1 CLL checkpoint
  statement exactly as signed and gets a 201 Receipt whose leaf is SHA-256 of those bytes, the checkpoint's
  anchor, so `capsulectl verify --history` can report `anchor_witnessed` PASS from this witness. The route is
  checkpoint-only and verifies the signature as `POST /checkpoints` does; it moves no checkpoint state, and a
  statement it registered is never answered back by `POST /transparency/register-statement`.
