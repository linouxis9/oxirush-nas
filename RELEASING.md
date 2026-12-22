# Releasing oxirush-nas

## Before the tag

- Give the first section of [`CHANGELOG.md`](CHANGELOG.md) its date. Check its migration
  table.
- Set the version in `Cargo.toml` and in the installation text of the README.
- Wait for a green CI on the commit. It runs the tests, clippy, the lowest versions of the
  dependencies, `no_std` builds and the fuzz targets.
- Run `cargo publish --dry-run`.

## Types that can grow

A struct or an enum is `#[non_exhaustive]` if a later release of the specification can add to
it. Examples are an entry of a list, and an octet of flags with spare bits. Its `new(..)` takes
the members of today. A new member gets a default there, so adding one is not a breaking change.

A type is not `#[non_exhaustive]` if its clause leaves no room for more. Examples are the header
of a message, and an identifier with its contents.
