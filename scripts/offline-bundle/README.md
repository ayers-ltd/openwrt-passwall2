# PassWall2 offline packages for iStoreOS 22.03.7 / x86_64

This archive contains the customized LuCI package, Chinese translation, Xray,
sing-box, Shadowsocks Rust client, HAProxy, DNS/geodata utilities, and their
resolved user-space dependencies. It is a package archive, not a firmware image
or an automatic installer.

- LuCI and HAProxy are built with the matching OpenWrt 22.03.7 SDK.
- HAProxy uses the current upstream parameter and is upgraded to the pinned
  release in `manifest.json`; the application has no old-version fallback.
- The core IPKs come from the checksum-pinned official PassWall2 release.
- Additional libraries come from the matching OpenWrt 22.03.7 package feeds.
- Firmware libraries and kernel modules remain prerequisites. In particular,
  the existing `kmod-tun`, `kmod-inet-diag` and `kmod-netlink-diag` must match the
  device kernel. Do not replace them with modules from another firmware.
- New cores and HAProxy are checked using the SDK's musl loader and libraries.
  These checks do not replace router DNS, routing or actual connection tests.
- Every included package records its version, source and SHA256 in the manifest.
  Run `sha256sum -c SHA256SUMS` from the extracted directory to verify the files.

Use the current upstream configuration schema. This customization adds default
egress as a rule preproxy; FakeDNS uses the upstream rule table. It does not
include legacy node, configuration or firewall preference migration.

Building this archive does not install packages or change router configuration.
Review the manifest against installed versions before any later installation;
libraries already newer than the matching firmware feed should be preserved.
