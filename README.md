# SpecAbstract

SpecAbstract is the signature engine used by Nauz File Detector (NFD).

## Code layout

- `specabstract.cpp` routes a scan to a format module and appends its results.
  ZIP and IPA share a detector. The binary fallback receives the original file
  type. Sorting is local to each pass. A managed PE and its CLI metadata can
  report the same .NET obfuscator or compressor. Keep the PE record and its
  version details, then add any distinct results from the CLI pass.
- `modules/nfd_binary.cpp` coordinates generic recognition. The ordered
  header rules select the first eligible entry in each category.
- `nfd_binary_records.cpp` owns the signature tables. Their accessors return
  byte counts. `nfd_binary_scan.cpp` performs matching and keeps internal
  matches in input and table order, including duplicates.
- `nfd_binary_results.cpp` handles language inference, result ordering and
  conversion to engine records. `nfd_binary_versions.cpp` parses version strings.
- `nfd_pe.cpp` defines the PE scan sequence. Its tables, compilers, tools,
  installers, protection and cryptor handlers live in `nfd_pe_*.cpp`.
- `nfd_archive.cpp` coordinates container and archive probes. The private
  `nfd_archive_p.h` shares cursor restoration, byte readers and archive record
  creation. Each probe retains its own read limits.

List new sources in both `specabstract.cmake` and `specabstract.pri`.

Archive, transport, disk-image and database detection is described in
[ARCHIVE_DETECTION.md](ARCHIVE_DETECTION.md). Regression checks live in
`tests/archive_detection` and run against a built `nfdc` executable.

## Regression tests

Run these commands from the SpecAbstract directory with Qt 5 on the CMake
prefix path. The default tests use in-memory fixtures for matching, progress
callbacks, result conversion, text recognition and archive probes. To check
PE detections and Rich signatures on the six sample executables, add
`-DSPECABSTRACT_RICH_FILES_DIR=/path/to/binary_examples` when configuring.

```sh
cmake -S tests -B build/tests -G Ninja
cmake --build build/tests
ctest --test-dir build/tests --output-on-failure
```

The same in-memory tests can be built with qmake using
`tests/scan_contracts/scan_contracts.pro`.

Run the generated archive cases against the console executable. Both scripts
also accept `--corpus /path/to/ARC3` for additional samples.

```sh
python3 tests/archive_detection/test_cli.py --exe /path/to/nfdc --output build/archives.json
python3 tests/archive_detection/test_zip.py --exe /path/to/nfdc --output build/zip.json
```

Managed tool detections use evidence from the CLI metadata tables. Declaring
an attribute class does not apply the attribute. An entry-point marker must
identify the method selected by the CLI header. The managed tests generate
small x86 and x64 assemblies with a local .NET SDK, scan them as data, and
check both positive and negative cases. The binaries are never run.

```sh
python3 tests/managed/test_managed.py --exe /path/to/nfdc --output build/managed.json
```
