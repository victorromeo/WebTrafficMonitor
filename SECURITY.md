# Security

## Report a problem

Please do not open a public issue for a security problem. Use **Security, Report a vulnerability** on this repository's GitHub page, which only the maintainer can read. Say which version you use (`wtm version`), what happens, and how to see it happen. Made-up log lines are enough; please leave real visitors' data out.

A way to get past the monitor counts as a security problem too: a request that is a known attack, but raises no alert or is shown as OK.

Only the newest version gets fixes.

## Check a download

Every set of packages comes with a file `SHA256SUMS`. Compare it before you install:

    sha256sum --check --ignore-missing SHA256SUMS                     # Linux
    shasum -a 256 --check --ignore-missing SHA256SUMS                 # macOS
    Get-FileHash wtm-windows-amd64.zip -Algorithm SHA256              # Windows, compare by eye

This shows that a file arrived undamaged. It only shows who made it if you got `SHA256SUMS` from a place you trust. The programs are not signed yet, so Windows and macOS may warn you when you first start them. You can also build the program yourself; it needs Go and nothing else.
