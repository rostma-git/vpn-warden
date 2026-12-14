@echo off
rem Release build of the four executables (run on the build machine, in the project folder).
rem RUSTFLAGS replaces the flags of .cargo\config.toml, so crt-static is repeated here; the two
rem --remap-path-prefix flags keep the build machine's folders (project, cargo registry) out of the
rem binaries (panic messages would otherwise contain them).
set "CARGO_DIR=%CARGO_HOME%"
if "%CARGO_DIR%"=="" set "CARGO_DIR=%USERPROFILE%\.cargo"
set "RUSTFLAGS=-C target-feature=+crt-static --remap-path-prefix=%CD%=. --remap-path-prefix=%CARGO_DIR%=cargo"
cargo build --release --workspace || exit /b 1
echo BUILD_OK
