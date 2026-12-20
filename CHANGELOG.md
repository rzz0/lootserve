# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-20

### Changed (behavior you may notice)

- **Uploads go to `./uploads` by default** instead of the served directory, and that folder is never served back. Use `--upload-dir .` to restore the old behavior.
- **Uploads no longer overwrite existing files**: a second `loot.zip` is saved as `loot.1.zip`. Use `--overwrite` to replace.
- **Uploads are limited to 1024 MB by default.** `--max-upload-mb 0` removes the limit (it used to reject everything).
- **The server binds to the `--iface` address** (`tun0`) when that interface exists, instead of always listening on `0.0.0.0`. It still falls back to all interfaces, now with a warning.
- Multipart uploads keep only the base name of each file, and the size limit applies to the whole request.
- `-v` combined with `--logfile` now logs to both stdout and the file, as the banner always claimed.
- Relative `--upload-dir` and `--logfile` paths are resolved from the directory lootserve was launched in, not from `--dir`.
- Minimum supported Python is now 3.9.

### Fixed

- **Python 3.13+ support**: the removed `cgi` module is replaced by a small built-in multipart parser. Still zero dependencies.
- The server no longer crashes on start on Windows (`fcntl` is Linux-only).
- Uploads can no longer escape the upload directory through a symlink.
- Control characters in requests are escaped in the access log, so a client cannot inject terminal escape sequences.
- `GET /upload` with uploads disabled serves a real file of that name instead of returning 405.
- The listing title says `full` when `--full` is used.
- `--no-color` now also removes emojis, and output no longer crashes on consoles that cannot encode them.
- The `Server` HTTP header reports the real version.
- Output is flushed line by line, so the banner and access log appear immediately when piped or redirected.
- The process working directory is no longer changed (`os.chdir`).

### Removed

- The upload form no longer shows the absolute local destination path.

### Added

- `--overwrite` flag.
- Warnings when uploads or the log file end up inside the served directory.
- CI on Python 3.9–3.14 (Linux) and Windows, Ruff lint/format, coverage report.
- `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`.

## [0.1.0] - 2025

- Initial release: static serving, generated download one-liners for Linux and Windows, optional uploads via PUT/POST, `--silent` mode.

[0.2.0]: https://github.com/rzz0/lootserve/compare/v0.1.0...v0.2.0
