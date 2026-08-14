# wgctrl [![Test Status](https://github.com/WireGuard/wgctrl-go/workflows/Linux%20Test/badge.svg)](https://github.com/WireGuard/wgctrl-go/actions) [![Go Reference](https://pkg.go.dev/badge/golang.zx2c4.com/wireguard/wgctrl.svg)](https://pkg.go.dev/golang.zx2c4.com/wireguard/wgctrl) [![Go Report Card](https://goreportcard.com/badge/golang.zx2c4.com/wireguard/wgctrl)](https://goreportcard.com/report/golang.zx2c4.com/wireguard/wgctrl)


Package `wgctrl` enables control of WireGuard and AmneziaWG v3.0 devices on
multiple platforms.

For more information on WireGuard, please see <https://www.wireguard.com/>.

MIT Licensed.

## Overview

`wgctrl` can control multiple types of WireGuard devices, including:

- Kernel module devices
  - Linux: via generic netlink
  - FreeBSD: via ioctl interface
  - OpenBSD: via ioctl interface (read-only)
  - Windows: via ioctl interface
- Userspace devices via the userspace configuration protocol
- AmneziaWG v3.0 devices
  - Linux kernel module devices via the `amneziawg` generic netlink family
  - Userspace devices via the AmneziaWG configuration protocol

As new operating systems add support for in-kernel WireGuard implementations,
this package should also be extended to support those native implementations.

If you are aware of any efforts on this front, please
[file an issue](https://github.com/WireGuard/wgctrl-go/issues/new).

This package implements WireGuard configuration protocol operations, enabling
the configuration of existing WireGuard devices. Operations such as creating
WireGuard devices, or applying IP addresses to those devices, are out of scope
for this package.

## AmneziaWG v3.0

AmneziaWG device state and incremental configuration are exposed through
`wgtypes.Device.AmneziaWG` and `wgtypes.Config.AmneziaWG`. The
`wgtypes.Uint32Range` type represents AmneziaWG's single values and inclusive
ranges, including v3.0 header, timing, padding, and persistent keepalive
ranges.

Linux kernel and cross-platform userspace AmneziaWG devices are discovered
automatically. As with WireGuard, the device must already exist before it can
be inspected or configured.
