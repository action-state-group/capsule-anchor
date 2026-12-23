### Changed

- **The consistency-proof policy now defaults to `enforce`.** A native CLL checkpoint without a
  `consistency_proof`, for a log this witness already holds a checkpoint for, is refused with 409,
  `code: consistency_proof_required`. To keep accepting it, set
  `CAPSULE_ANCHOR_REQUIRE_CONSISTENCY_PROOF=warn`. A deployment that already sets the variable is
  unaffected.

### Fixed

- **A checkpoint without a consistency proof never becomes a log's state.** Under `warn` and `off`,
  `GET /checkpoints/{log_id}` returned the log's largest checkpoint, proven or not, so the holder of
  the log's key could move the read to a second history. It now returns the last proven one and
  lists the others under `unproven`. This applies to checkpoints already stored. A proven checkpoint
  also takes a position an unproven one held. Foreign accumulators and the JSON form read as before.
  Where a store already kept only an unproven record at a size later reached with a proof, the read
  holds at the previous proven one until the log's next checkpoint.
