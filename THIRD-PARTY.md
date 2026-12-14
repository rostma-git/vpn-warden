# Third-party components

VPN Warden is licensed under the GNU General Public License v3.0 only (see `LICENSE`).

## Bundled in the program

| Component | Use | License |
|---|---|---|
| [Inter](https://rsms.me/inter/) (Regular, Medium, SemiBold, Bold) | font of the GUI | SIL Open Font License 1.1 (`gui/fonts/Inter-LICENSE.txt`, also installed next to the program) |
| [Slint](https://slint.dev/) | GUI toolkit | used under the GNU GPLv3 option of Slint's licenses |
| Icons in `gui/icons/` | GUI icons | drawn for this project; released under the same license as the program (GPL-3.0-only) |

## Rust crates

The executables are statically linked against the crates listed in `Cargo.toml` / `Cargo.lock`
(among them `tokio`, `serde`, `clap`, `ratatui`, `crossterm`, `lettre`, `windows-sys`, `tracing`).
They are available under permissive licenses (MIT and/or Apache-2.0 for the direct dependencies
at the time of writing; the full tree is in `Cargo.lock`). A generated list of every crate with its
license text can be produced with `cargo about` or `cargo license` before a release.

## Tools used to build the installer

The MSI is built with the WiX Toolset v3 (Microsoft Reciprocal License); WiX is not distributed
with this project.
