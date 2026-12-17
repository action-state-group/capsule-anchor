### Added

- **The witness signs Receipts with ML-DSA, so a record can be re-anchored post-quantum (#201).** Ed25519 (-19)
  stays the default. A registration that sends `Receipt-Alg: ML-DSA-65` gets an ML-DSA-65 (-49) Receipt, and
  opting in on a statement already registered returns a new ML-DSA Receipt over the same leaf while the
  Ed25519 one stays readable and verifies. The Receipt of a CNSA 2.0 checkpoint is always ML-DSA-87 (-50) with a
  SHA-384 thumbprint `kid`. Either is refused (501), never downgraded to Ed25519, when its key
  (`CAPSULE_ANCHOR_RECEIPT_MLDSA65_KEY`, `CAPSULE_ANCHOR_RECEIPT_MLDSA87_KEY`) is not configured. The keys are
  served as AKP COSE Keys at `/.well-known/scitt-keys` and listed in the registration policy.

### Upgrading

- Set the ML-DSA-87 key before deploying this together with the CNSA 2.0 checkpoint profile (#164): a CNSA 2.0
  checkpoint is otherwise refused with 501. Steps: `deploy/DEPLOY.md`.
