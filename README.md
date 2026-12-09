# HashCheck

Adds a **Checksums** tab to the Properties dialog in Windows Explorer. It shows the
**CRC-32**, **MD5** and **SHA-256** checksums of the selected files and folders, so you
can check that a download or copy is intact.

![The Checksums tab](docs/screenshot.jpg)

Inspired by the Checksums tab of the original [HashCheck](https://code.kliu.org/hashcheck/) by Kai Liu.

## Install

1. Download the latest zip from the [releases page](https://github.com/T3rm1/hashcheck-rust/releases/latest).
2. Extract it.
3. Double-click `install.cmd`.

No administrator rights are needed. Requires Windows 10 or later, 64-bit.

To update, run `install.cmd` from the new version. To remove HashCheck, run `uninstall.cmd`.

## How to use

Right-click one or more files or folders, choose **Properties**, and open the
**Checksums** tab.

- **Verify a download:** paste the checksum from the website into the *Verify* box.
  It turns green if it matches and red if it doesn't.
- **Copy:** copy single checksums, or all of them, including in `sha256sum` format.
- **Several files or folders:** results are shown in a table that you can sort by
  clicking a column header.

## License

[Apache License 2.0](LICENSE)
