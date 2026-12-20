# Security Policy

## What lootserve is (and is not)

lootserve is a convenience tool for **authorized** security labs, exams and CTFs. It is designed to run for minutes at a time on a network you control or are allowed to test.

It has **no authentication and no TLS**. Do not expose it to the internet or leave it running unattended.

## What to expect

**Downloads**

- Every file in the served directory is available to anyone who can reach the port, including dotfiles (`.git`, `.env`, `.ssh`) and directory listings.
- Symbolic links are followed, so a link inside the served directory can expose files outside it. This is intentional: linking tools into a serving folder is a common workflow. Serve a dedicated folder.
- By default lootserve binds only to the `--iface` address (`tun0`). If that interface does not exist it listens on all interfaces and prints a warning.

**Uploads** (off unless `--upload` is given)

- Anyone who can reach the port can upload.
- Files are confined to the upload directory: path traversal and symlinks pointing outside are refused.
- Existing files are not overwritten unless `--overwrite` is set.
- Requests are limited to `--max-upload-mb` (default 1024 MB).
- The upload directory is not served back, unless you explicitly point `--upload-dir` at the served directory.

**Logs**

- Control characters in request lines are escaped before being written to the terminal or the log file.

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on the [repository page](https://github.com/rzz0/lootserve/security/advisories/new). Include the version (`lootserve -V`), the command line used and steps to reproduce.

Behavior described under "What to expect" is by design and not considered a vulnerability.
