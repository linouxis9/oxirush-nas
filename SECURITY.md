# Security policy

## Reporting a vulnerability

Please report a vulnerability in private: use **Report a vulnerability** on the
[Security tab](https://github.com/linouxis9/oxirush-nas/security) of the repository. Do
not open a public issue.

Include the octets of the message, the function that you called, and the version or the
commit of the crate.

These are vulnerabilities:

- A message makes a decoder panic, loop, or use memory without a limit.
- A `SecurityContext` accepts a message that it must refuse.
- A password or a key is in `Debug`, `Display` or an error.

## Supported versions

Only the latest version receives fixes.
