### Added

- **Publishing `capsule-anchor` to PyPI is set up (#213).** `.github/workflows/publish-python.yml` publishes a `v*` tag
  by trusted publishing after building the wheel, installing it in a clean venv and requiring `/health`
  to answer; RELEASING.md describes it. The first release published this way is 0.3.0.
