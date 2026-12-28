# SPDX-License-Identifier: Apache-2.0
"""Conformance checking for external (cross-witness) CLL checkpoint submitters.

See ``checker.py`` for the check functions and ``watcher.py`` for the CLI
that runs them against a checkpoint obtained out of band. No public endpoint
lets a third party discover a checkpoint or read its claims by ``log_id``
(``GET /checkpoints/{log_id}`` returns them only to a read signed with the
log's own key), so this tooling must be handed the checkpoint bytes.
"""
