# Releasing oxirush-nas

## Before the tag

- Give the first section of [`CHANGELOG.md`](CHANGELOG.md) its date. Check its migration
  table.
- Set the version in `Cargo.toml` and in the installation text of the README.
- Wait for a green CI on the commit. It runs the tests, clippy, the lowest versions of the
  dependencies, `no_std` builds and the fuzz targets.
- Run `cargo publish --dry-run`.
