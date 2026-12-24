# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.2.0 - 2026-12-24

### Features

- Opts.DashStdin: with arguments, read standard input only at a "-" ([`98b5fc1`](https://github.com/mslmio/libgo-iputil/commit/98b5fc11b47f51538189301c2403ce78028ee9d0))
- Opts.LooseLists reads a list's commas and quotes; Opts.Skipped counts the rest ([`b4fe130`](https://github.com/mslmio/libgo-iputil/commit/b4fe130cefe6235ce2729c82290eb8dc4ba3d99a))

## 1.1.5 - 2026-11-16

### Fixes

- Hold no address in the zero Range, so Prefixes no longer panics ([`b569745`](https://github.com/mslmio/libgo-iputil/commit/b5697454fa55c646fdc9f838b4d84090cc049cd0))

## 1.1.4 - 2026-11-02

### Fixes

- Take bogon-ip v1.0.1, whose vectors reach every block ([`ace623b`](https://github.com/mslmio/libgo-iputil/commit/ace623b029ae914298a956dd858ff6c6e0bd7dae))

## 1.1.3 - 2026-10-19

### Fixes

- Skip a byte order mark rather than lose the address after it ([`259c765`](https://github.com/mslmio/libgo-iputil/commit/259c765adb9effa480bfea71ac59f6833fd5621a))

## 1.1.2 - 2026-10-06

### Fixes

- Skip a /dev/null stdin rather than prompt on it ([`96e472a`](https://github.com/mslmio/libgo-iputil/commit/96e472ad1e47d74ef4be49e5ac7ac2a823c7775d))

## 1.1.1 - 2026-09-28

### Fixes

- Take the bogon list from github.com/mslmio/bogon-ip v1.0.0 ([`f96bbab`](https://github.com/mslmio/libgo-iputil/commit/f96bbaba35a4d8232280317c29c3a7b679fdec23))

## 1.1.0 - 2026-09-28

### Features

- Treat unallocated IPv6 and more reserved blocks as bogons ([`eec20db`](https://github.com/mslmio/libgo-iputil/commit/eec20db7e989e78b219117f222adf5bd906a3d4d))

## 1.0.0 - 2026-09-13

### Features

- Initial commit ([`cee5c61`](https://github.com/mslmio/libgo-iputil/commit/cee5c61ea8f9e3d8ee45c2dbd7e537f25e755dd3))
