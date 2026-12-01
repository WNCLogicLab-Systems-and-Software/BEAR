# Third-Party Notices and Dependency License Inventory

This file documents the resolved third-party Rust crate dependencies for `bear-runtime` (`bear`) on `x86_64-unknown-linux-gnu` generated deterministically from `Cargo.lock` via `cargo metadata`.

## Repository License Notice

Project-owned B.E.A.R. material is licensed under PolyForm-Noncommercial-1.0.0 (see LICENSE and NOTICE). Third-party dependencies retain their applicable upstream terms; this inventory does not replace them.

## Direct Dependencies (Resolved Graph — 10 crates)

| Crate | Manifest Req | Resolved Version | SPDX License | Repository |
|---|---|---|---|---|
| `ed25519-dalek` | `^3` | `3.0.0` | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| `getrandom` | `^0.4` | `0.4.3` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `landlock` | `=0.4.7` | `0.4.7` | `MIT OR Apache-2.0` | https://github.com/landlock-lsm/rust-landlock |
| `libc` | `=0.2.189` | `0.2.189` | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc |
| `reqwest` | `^0.13.4` | `0.13.4` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/reqwest |
| `serde` | `^1` | `1.0.229` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | `^1` | `1.0.151` | `MIT OR Apache-2.0` | https://github.com/serde-rs/json |
| `sha2` | `^0.10` | `0.10.9` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `zbus` | `=5.19.0` | `5.19.0` | `MIT` | https://github.com/z-galaxy/zbus/ |
| `zeroize` | `^1` | `1.9.0` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |

*(Note: Transitive dependencies may pull a second semver-incompatible version of a crate; for example, direct dependency `sha2` resolves to `0.10.9`, while transitive cryptographic dependencies pull `sha2 0.11.0`.)*

## Linux x86_64 Resolved Third-Party Crate Inventory (151 crates)

The full 169-package lockfile inventory, including 18 packages outside the Linux x86_64 graph, is in `docs/legal/dependencies/dependency-licenses.tsv`. The full preserved upstream notices in `docs/legal/dependencies/third-party-license-texts/` must accompany the distribution. This table is a summary, not the complete lock inventory. See the full inventory for `r-efi` and its alternative license terms.

| Crate | Version | SPDX License | Copyright / Author Summary | Repository |
|---|---|---|---|---|
| `async-broadcast` | `0.7.2` | `MIT OR Apache-2.0` | Copyright (c) 2020 Yoshua Wuyts | https://github.com/smol-rs/async-broadcast |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/async-channel |
| `async-executor` | `1.14.1` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt;, John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/async-executor |
| `async-io` | `2.6.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/async-io |
| `async-lock` | `3.4.2` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/async-lock |
| `async-process` | `2.5.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/async-process |
| `async-recursion` | `1.1.1` | `MIT OR Apache-2.0` | Robert Usher &lt;266585+dcchut@users.noreply.github.com&gt; | https://github.com/dcchut/async-recursion |
| `async-signal` | `0.2.14` | `Apache-2.0 OR MIT` | John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/async-signal |
| `async-task` | `4.7.1` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/async-task |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/async-trait |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/smol-rs/atomic-waker |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | Copyright (c) 2018 Josh Stone | https://github.com/cuviper/autocfg |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | Copyright (c) 2015 Alice Maz | https://github.com/marshallpierce/rust-base64 |
| `bitflags` | `2.13.1` | `MIT OR Apache-2.0` | Copyright (c) 2014 The Rust Project Developers | https://github.com/bitflags/bitflags |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | Copyright (c) 2018-2019 The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `block-buffer` | `0.12.1` | `MIT OR Apache-2.0` | Copyright (c) 2018-2025 The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `blocking` | `1.7.0` | `Apache-2.0 OR MIT` | See upstream repository | https://github.com/smol-rs/blocking |
| `bytes` | `1.12.1` | `MIT` | Copyright (c) 2018 Carl Lerche | https://github.com/tokio-rs/bytes |
| `cfg-if` | `1.0.4` | `MIT OR Apache-2.0` | Copyright (c) 2014 Alex Crichton | https://github.com/rust-lang/cfg-if |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt;, Taiki Endo &lt;te316e89@gmail.com&gt; | https://github.com/smol-rs/concurrent-queue |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | Copyright (c) 2020-2025 The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | Copyright (c) 2020-2026 The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | Copyright (c) 2019 The Crossbeam Project Developers | https://github.com/crossbeam-rs/crossbeam |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | Copyright (c) 2021 RustCrypto Developers | https://github.com/RustCrypto/traits |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | Copyright (c) 2021-2026 RustCrypto Developers | https://github.com/RustCrypto/traits |
| `curve25519-dalek` | `5.0.0` | `BSD-3-Clause` | Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.; Copyright (c) 2016-2021 Henry de Valence. All rig... | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| `curve25519-dalek-derive` | `0.1.1` | `MIT/Apache-2.0` | See upstream repository | https://github.com/dalek-cryptography/curve25519-dalek |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | Copyright (c) 2017 Artyom Pavlov | https://github.com/RustCrypto/traits |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | Copyright (c) 2017-2025 RustCrypto Developers; Copyright (c) 2017 Artyom Pavlov | https://github.com/RustCrypto/traits |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | Jane Lusby &lt;jlusby@yaah.dev&gt; | https://github.com/yaahc/displaydoc |
| `ed25519` | `3.0.0` | `Apache-2.0 OR MIT` | Copyright (c) 2018-2026 RustCrypto Developers | https://github.com/RustCrypto/signatures |
| `ed25519-dalek` | `3.0.0` | `BSD-3-Clause` | Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved. | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| `endi` | `1.1.1` | `MIT` | Zeeshan Ali Khan &lt;zeenix@gmail.com&gt; | https://github.com/zeenix/endi |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | Copyright (c) 2017-2023 Maik Klein, Maja Kądziołka | https://github.com/meithecatte/enumflags2 |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | Copyright (c) 2017 Maik Klein | https://github.com/meithecatte/enumflags2 |
| `equivalent` | `1.0.2` | `Apache-2.0 OR MIT` | Copyright (c) 2016--2023 | https://github.com/indexmap-rs/equivalent |
| `errno` | `0.3.14` | `MIT OR Apache-2.0` | Copyright (c) 2014 Chris Wong | https://github.com/lambda-fairy/rust-errno |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt;, John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/event-listener |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/event-listener-strategy |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt; | https://github.com/smol-rs/fastrand |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | Copyright (c) 2013-2016 The rust-url developers | https://github.com/servo/rust-url |
| `futures-channel` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `futures-core` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `futures-io` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `futures-lite` | `2.6.1` | `Apache-2.0 OR MIT` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/smol-rs/futures-lite |
| `futures-sink` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `futures-util` | `0.3.33` | `MIT OR Apache-2.0` | Copyright (c) 2016 Alex Crichton; Copyright (c) 2017 The Tokio Authors | https://github.com/rust-lang/futures-rs |
| `generic-array` | `0.14.7` | `MIT` | Copyright (c) 2015 Bartłomiej Kamiński | https://github.com/fizyk20/generic-array.git |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | Copyright (c) 2018-2026 The rust-random Project Developers; Copyright (c) 2014 The Rust Project Developers | https://github.com/rust-random/getrandom |
| `hashbrown` | `0.17.1` | `MIT OR Apache-2.0` | Copyright (c) 2016 Amanieu d'Antras | https://github.com/rust-lang/hashbrown |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | Copyright (c) 2013-2014 The Rust Project Developers.; Copyright (c) 2015-2020 The rust-hex Developers | https://github.com/KokaKiwi/rust-hex |
| `http` | `1.5.0` | `MIT OR Apache-2.0` | Copyright (c) 2017 http-rs authors | https://github.com/hyperium/http |
| `http-body` | `1.1.0` | `MIT` | Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.4` | `MIT` | Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors | https://github.com/hyperium/http-body |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | Copyright (c) 2015-2025 Sean McArthur | https://github.com/seanmonstar/httparse |
| `hybrid-array` | `0.4.15` | `MIT OR Apache-2.0` | Copyright (c) 2022-2026 The RustCrypto Project Developers | https://github.com/RustCrypto/hybrid-array |
| `hyper` | `1.11.0` | `MIT` | Copyright (c) 2014-2026 Sean McArthur | https://github.com/hyperium/hyper |
| `hyper-util` | `0.1.20` | `MIT` | Copyright (c) 2023-2025 Sean McArthur | https://github.com/hyperium/hyper-util |
| `icu_collections` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.2.0` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | Copyright (c) 2013-2025 The rust-url developers | https://github.com/servo/rust-url/ |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | Copyright (c) The rust-url developers | https://github.com/hsivonen/idna_adapter |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | Copyright (c) 2016--2017 | https://github.com/indexmap-rs/indexmap |
| `ipnet` | `2.12.1` | `MIT OR Apache-2.0` | Copyright 2017 Juniper Networks, Inc. | https://github.com/krisprice/ipnet |
| `itoa` | `1.0.18` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/itoa |
| `landlock` | `0.4.7` | `MIT OR Apache-2.0` | Copyright 2020 Mickaël Salaün | https://github.com/landlock-lsm/rust-landlock |
| `libc` | `0.2.189` | `MIT OR Apache-2.0` | Copyright (c) The Rust Project Developers | https://github.com/rust-lang/libc |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | Copyrights in the `linux-raw-sys` project are retained by their contributors. | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | `0.8.2` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `log` | `0.4.33` | `MIT OR Apache-2.0` | Copyright (c) 2014 The Rust Project Developers | https://github.com/rust-lang/log |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | Copyright (c) 2015 Andrew Gallant | https://github.com/BurntSushi/memchr |
| `mio` | `1.2.2` | `MIT` | Copyright (c) 2014 Carl Lerche and other MIO contributors | https://github.com/tokio-rs/mio |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | Aleksey Kladov &lt;aleksey.kladov@gmail.com&gt; | https://github.com/matklad/once_cell |
| `ordered-stream` | `0.2.0` | `MIT OR Apache-2.0` | Daniel De Graaf &lt;code@danieldg.net&gt;, Zeeshan Ali Khan &lt;zeeshanak@gnome.org&gt; | https://github.com/danieldg/ordered-stream |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | Copyright 2014-2020 The Rust Project Developers | https://github.com/smol-rs/parking |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | Copyright (c) 2013-2025 The rust-url developers | https://github.com/servo/rust-url/ |
| `pin-project-lite` | `0.2.17` | `Apache-2.0 OR MIT` | See upstream repository | https://github.com/taiki-e/pin-project-lite |
| `piper` | `0.2.5` | `MIT OR Apache-2.0` | Stjepan Glavina &lt;stjepang@gmail.com&gt;, John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/piper |
| `polling` | `3.11.0` | `Apache-2.0 OR MIT` | Stjepan Glavina &lt;stjepang@gmail.com&gt;, John Nunley &lt;dev@notgull.net&gt; | https://github.com/smol-rs/polling |
| `potential_utf` | `0.1.5` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | Bastian Köcher &lt;git@kchr.de&gt; | https://github.com/bkchr/proc-macro-crate |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt;, Alex Crichton &lt;alex@alexcrichton.com&gt; | https://github.com/dtolnay/proc-macro2 |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/quote |
| `reqwest` | `0.13.4` | `MIT OR Apache-2.0` | Copyright (c) 2016-2026 Sean McArthur | https://github.com/seanmonstar/reqwest |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | Copyright (c) 2016 The Rust Project Developers | https://github.com/djc/rustc-version-rs |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | Copyrights in the `rustix` project are retained by their contributors. | https://github.com/bytecodealliance/rustix |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/semver |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | Erick Tryzelaar &lt;erick.tryzelaar@gmail.com&gt;, David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | Erick Tryzelaar &lt;erick.tryzelaar@gmail.com&gt;, David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | Erick Tryzelaar &lt;erick.tryzelaar@gmail.com&gt;, David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.151` | `MIT OR Apache-2.0` | Erick Tryzelaar &lt;erick.tryzelaar@gmail.com&gt;, David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/serde-rs/json |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/serde-repr |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | Copyright (c) 2006-2009 Graydon Hoare; Copyright (c) 2009-2013 Mozilla Foundation | https://github.com/RustCrypto/hashes |
| `sha2` | `0.11.0` | `MIT OR Apache-2.0` | Copyright (c) 2016-2026 The RustCrypto Project Developers; Copyright (c) 2016 Artyom Pavlov | https://github.com/RustCrypto/hashes |
| `signal-hook-registry` | `1.4.8` | `MIT OR Apache-2.0` | Copyright (c) 2017 tokio-jsonrpc developers | https://github.com/vorner/signal-hook |
| `signature` | `3.0.0` | `Apache-2.0 OR MIT` | Copyright (c) 2018-2026 RustCrypto Developers | https://github.com/RustCrypto/traits |
| `slab` | `0.4.12` | `MIT` | Copyright (c) 2019 Carl Lerche | https://github.com/tokio-rs/slab |
| `smallvec` | `1.15.2` | `MIT OR Apache-2.0` | Copyright (c) 2018 The Servo Project Developers | https://github.com/servo/rust-smallvec |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | Copyright (c) 2014 Alex Crichton | https://github.com/rust-lang/socket2 |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | Copyright (c) 2017 Robert Grosse | https://github.com/storyyeller/stable_deref_trait |
| `subtle` | `2.6.1` | `BSD-3-Clause` | Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.; Copyright (c) 2016-2024 Isis Ag... | https://github.com/dalek-cryptography/subtle |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/syn |
| `syn` | `3.0.3` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.2` | `Apache-2.0` | Actyx AG &lt;developer@actyx.io&gt; | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.13.2` | `MIT` | Copyright 2016 Nika Layzell | https://github.com/mystor/synstructure |
| `thiserror` | `2.0.20` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.20` | `MIT OR Apache-2.0` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/thiserror |
| `tinystr` | `0.8.3` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `tokio` | `1.54.1` | `MIT` | Copyright (c) Tokio Contributors | https://github.com/tokio-rs/tokio |
| `toml_datetime` | `1.1.1+spec-1.1.0` | `MIT OR Apache-2.0` | Copyright (c) Individual contributors | https://github.com/toml-rs/toml |
| `toml_edit` | `0.25.15+spec-1.1.0` | `MIT OR Apache-2.0` | Copyright (c) Individual contributors | https://github.com/toml-rs/toml |
| `toml_parser` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | Copyright (c) Individual contributors | https://github.com/toml-rs/toml |
| `tower` | `0.5.3` | `MIT` | Copyright (c) 2019 Tower Contributors | https://github.com/tower-rs/tower |
| `tower-http` | `0.6.11` | `MIT` | Copyright (c) 2019-2021 Tower Contributors | https://github.com/tower-rs/tower-http |
| `tower-layer` | `0.3.3` | `MIT` | Copyright (c) 2019 Tower Contributors | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | Copyright (c) 2019 Tower Contributors | https://github.com/tower-rs/tower |
| `tracing` | `0.1.44` | `MIT` | Copyright (c) 2019 Tokio Contributors | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.31` | `MIT` | Copyright (c) 2019 Tokio Contributors | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.36` | `MIT` | Copyright (c) 2019 Tokio Contributors | https://github.com/tokio-rs/tracing |
| `try-lock` | `0.2.5` | `MIT` | Copyright (c) 2018-2023 Sean McArthur; Copyright (c) 2016 Alex Crichton | https://github.com/seanmonstar/try-lock |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | Copyright (c) 2014 Paho Lurie-Gregg | https://github.com/paholg/typenum |
| `unicode-ident` | `1.0.24` | `(MIT OR Apache-2.0) AND Unicode-3.0` | Copyright © 1991-2023 Unicode, Inc. | https://github.com/dtolnay/unicode-ident |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | Copyright (c) 2013-2025 The rust-url developers | https://github.com/servo/rust-url |
| `utf8_iter` | `1.0.4` | `Apache-2.0 OR MIT` | Copyright Mozilla Foundation | https://github.com/hsivonen/utf8_iter |
| `uuid` | `1.26.1` | `Apache-2.0 OR MIT` | Copyright (c) 2014 The Rust Project Developers; Copyright (c) 2018 Ashley Mannix, Christopher Armstrong, Dylan DPC, H... | https://github.com/uuid-rs/uuid |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | Copyright (c) 2017-2018 Sergio Benitez | https://github.com/SergioBenitez/version_check |
| `want` | `0.3.1` | `MIT` | Copyright (c) 2018-2019 Sean McArthur | https://github.com/seanmonstar/want |
| `winnow` | `1.0.4` | `MIT` | See upstream repository | https://github.com/winnow-rs/winnow |
| `writeable` | `0.6.3` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `yoke` | `0.8.3` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.2` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zbus` | `5.19.0` | `MIT` | Copyright (c) 2024 Zeeshan Ali Khan & zbus contributors | https://github.com/z-galaxy/zbus/ |
| `zbus_macros` | `5.19.0` | `MIT` | Copyright (c) 2024 Zeeshan Ali Khan & zbus contributors | https://github.com/z-galaxy/zbus/ |
| `zbus_names` | `4.3.4` | `MIT` | Copyright (c) 2024 Zeeshan Ali Khan & zbus contributors | https://github.com/z-galaxy/zbus/ |
| `zcheapstr` | `1.1.0` | `MIT` | Copyright (c) 2026 Zeeshan Ali Khan & zcheapstr contributors | https://github.com/z-galaxy/zcheapstr/ |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.7` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.0` | `Apache-2.0 OR MIT` | Copyright (c) 2018-2026 The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.4` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.6` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.3` | `Unicode-3.0` | Copyright © 2020-2024 Unicode, Inc. | https://github.com/unicode-org/icu4x |
| `zmij` | `1.0.23` | `MIT` | David Tolnay &lt;dtolnay@gmail.com&gt; | https://github.com/dtolnay/zmij |
| `zvariant` | `5.15.0` | `MIT` | Copyright (c) 2024 Zeeshan Ali Khan & zbus contributors | https://github.com/z-galaxy/zbus/ |
| `zvariant_derive` | `5.15.0` | `MIT` | Copyright (c) 2024 Zeeshan Ali Khan & zbus contributors | https://github.com/z-galaxy/zbus/ |
| `zvariant_utils` | `4.2.0` | `MIT` | Zeeshan Ali Khan &lt;zeeshanak@gnome.org&gt;, turbocooler &lt;turbocooler@cocaine.ninja&gt; | https://github.com/z-galaxy/zbus/ |

## Remaining lockfile packages outside the Linux x86_64 graph (18)

These are listed for source redistribution transparency, not as linked Linux binary components. Selections are proposed; per-file rights review remains outstanding.

| Crate | Version | Declared license | Proposed selection |
|---|---|---|---|
| `bumpalo` | `3.20.3` | MIT OR Apache-2.0 | Apache-2.0 |
| `fiat-crypto` | `0.3.0` | MIT OR Apache-2.0 OR BSD-1-Clause | Apache-2.0 |
| `hermit-abi` | `0.5.3` | MIT OR Apache-2.0 | Apache-2.0 |
| `js-sys` | `0.3.103` | MIT OR Apache-2.0 | Apache-2.0 |
| `memoffset` | `0.9.1` | MIT | MIT |
| `r-efi` | `6.0.0` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Apache-2.0 |
| `rustversion` | `1.0.23` | MIT OR Apache-2.0 | Apache-2.0 |
| `tempfile` | `3.27.0` | MIT OR Apache-2.0 | Apache-2.0 |
| `uds_windows` | `1.2.1` | MIT | MIT |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Apache-2.0 |
| `wasm-bindgen` | `0.2.126` | MIT OR Apache-2.0 | Apache-2.0 |
| `wasm-bindgen-futures` | `0.4.76` | MIT OR Apache-2.0 | Apache-2.0 |
| `wasm-bindgen-macro` | `0.2.126` | MIT OR Apache-2.0 | Apache-2.0 |
| `wasm-bindgen-macro-support` | `0.2.126` | MIT OR Apache-2.0 | Apache-2.0 |
| `wasm-bindgen-shared` | `0.2.126` | MIT OR Apache-2.0 | Apache-2.0 |
| `web-sys` | `0.3.103` | MIT OR Apache-2.0 | Apache-2.0 |
| `windows-link` | `0.2.1` | MIT OR Apache-2.0 | Apache-2.0 |
| `windows-sys` | `0.61.2` | MIT OR Apache-2.0 | Apache-2.0 |

## Upstream Copyright & Notice Files Preserved for Redistribution

The following copyright notices and attribution files were extracted verbatim from resolved crates carrying explicit `COPYRIGHT`, `NOTICE`, BSD-3-Clause, or Unicode-3.0 notices in the locked Cargo registry:

### curve25519-dalek 5.0.0 (LICENSE)

```text
Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
Copyright (c) 2016-2021 Henry de Valence. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### ed25519-dalek 3.0.0 (LICENSE)

```text
Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### icu_collections 2.2.0 (LICENSE)

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2020-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0

—

Portions of ICU4X may have been adapted from ICU4C and/or ICU4J.
ICU 1.8.1 to ICU 57.1 © 1995-2016 International Business Machines Corporation and others.
```

### landlock 0.4.7 (COPYRIGHT)

```text
Copyright 2020 Mickaël Salaün

Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
<LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
option. All files in the project carrying such notice may not be
copied, modified, or distributed except according to those terms.
```

### linux-raw-sys 0.12.1 (COPYRIGHT)

```text
Short version for non-lawyers:

`linux-raw-sys` is triple-licensed under Apache 2.0 with the LLVM Exception,
Apache 2.0, and MIT terms.


Longer version:

Copyrights in the `linux-raw-sys` project are retained by their contributors.
No copyright assignment is required to contribute to the `linux-raw-sys`
project.

Some files include code derived from Rust's `libstd`; see the comments in
the code for details.

Except as otherwise noted (below and/or in individual files), `linux-raw-sys`
is licensed under:

 - the Apache License, Version 2.0, with the LLVM Exception
   <LICENSE-Apache-2.0_WITH_LLVM-exception> or
   <http://llvm.org/foundation/relicensing/LICENSE.txt>
 - the Apache License, Version 2.0
   <LICENSE-APACHE> or
   <http://www.apache.org/licenses/LICENSE-2.0>,
 - or the MIT license
   <LICENSE-MIT> or
   <http://opensource.org/licenses/MIT>,

at your option.
```

### memchr 2.8.3 (LICENSE-MIT)

```text
The MIT License (MIT)

Copyright (c) 2015 Andrew Gallant

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

### memchr 2.8.3 (COPYING)

```text
This project is dual-licensed under the Unlicense and MIT licenses.

You may use this code under the terms of either license.
```

### rustix 1.1.6 (COPYRIGHT)

```text
Short version for non-lawyers:

`rustix` is triple-licensed under Apache 2.0 with the LLVM Exception,
Apache 2.0, and MIT terms.


Longer version:

Copyrights in the `rustix` project are retained by their contributors.
No copyright assignment is required to contribute to the `rustix`
project.

Some files include code derived from Rust's `libstd`; see the comments in
the code for details.

Except as otherwise noted (below and/or in individual files), `rustix`
is licensed under:

 - the Apache License, Version 2.0, with the LLVM Exception
   <LICENSE-Apache-2.0_WITH_LLVM-exception> or
   <http://llvm.org/foundation/relicensing/LICENSE.txt>
 - the Apache License, Version 2.0
   <LICENSE-APACHE> or
   <http://www.apache.org/licenses/LICENSE-2.0>,
 - or the MIT license
   <LICENSE-MIT> or
   <http://opensource.org/licenses/MIT>,

at your option.
```

### subtle 2.6.1 (LICENSE)

```text
Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.
Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### unicode-ident 1.0.24 (LICENSE-MIT)

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### unicode-ident 1.0.24 (LICENSE-UNICODE)

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2023 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

### utf8_iter 1.0.4 (COPYRIGHT)

```text
Copyright Mozilla Foundation

Licensed under the Apache License (Version 2.0), or the MIT license,
(the "Licenses") at your option. You may not use this file except in
compliance with one of the Licenses. You may obtain copies of the
Licenses at:

   https://www.apache.org/licenses/LICENSE-2.0
   https://opensource.org/licenses/MIT

Unless required by applicable law or agreed to in writing, software
distributed under the Licenses is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the Licenses for the specific language governing permissions and
limitations under the Licenses.

--

Test code is dedicated to the Public Domain when so designated (see
the individual files for PD/CC0-dedicated sections).

--

The implementation for Utf8CharIndices was adapted from the
CharIndices implementation of the Rust standard library at revision
ab32548539ec38a939c1b58599249f3b54130026
(https://github.com/rust-lang/rust/blob/ab32548539ec38a939c1b58599249f3b54130026/library/core/src/str/iter.rs).

Excerpt from https://github.com/rust-lang/rust/blob/ab32548539ec38a939c1b58599249f3b54130026/COPYRIGHT ,
which refers to
https://github.com/rust-lang/rust/blob/ab32548539ec38a939c1b58599249f3b54130026/LICENSE-APACHE
and
https://github.com/rust-lang/rust/blob/ab32548539ec38a939c1b58599249f3b54130026/LICENSE-MIT
:

For full authorship information, see the version control history or
https://thanks.rust-lang.org

Except as otherwise noted (below and/or in individual files), Rust is
licensed under the Apache License, Version 2.0 <LICENSE-APACHE> or
<http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
<LICENSE-MIT> or <http://opensource.org/licenses/MIT>, at your option.
```

## Canonical Upstream License Texts

### Apache License 2.0 (`Apache-2.0`)

```text
Apache License
                        Version 2.0, January 2004
                     http://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

1. Definitions.

   "License" shall mean the terms and conditions for use, reproduction,
   and distribution as defined by Sections 1 through 9 of this document.

   "Licensor" shall mean the copyright owner or entity authorized by
   the copyright owner that is granting the License.

   "Legal Entity" shall mean the union of the acting entity and all
   other entities that control, are controlled by, or are under common
   control with that entity. For the purposes of this definition,
   "control" means (i) the power, direct or indirect, to cause the
   direction or management of such entity, whether by contract or
   otherwise, or (ii) ownership of fifty percent (50%) or more of the
   outstanding shares, or (iii) beneficial ownership of such entity.

   "You" (or "Your") shall mean an individual or Legal Entity
   exercising permissions granted by this License.

   "Source" form shall mean the preferred form for making modifications,
   including but not limited to software source code, documentation
   source, and configuration files.

   "Object" form shall mean any form resulting from mechanical
   transformation or translation of a Source form, including but
   not limited to compiled object code, generated documentation,
   and conversions to other media types.

   "Work" shall mean the work of authorship, whether in Source or
   Object form, made available under the License, as indicated by a
   copyright notice that is included in or attached to the work
   (an example is provided in the Appendix below).

   "Derivative Works" shall mean any work, whether in Source or Object
   form, that is based on (or derived from) the Work and for which the
   editorial revisions, annotations, elaborations, or other modifications
   represent, as a whole, an original work of authorship. For the purposes
   of this License, Derivative Works shall not include works that remain
   separable from, or merely link (or bind by name) to the interfaces of,
   the Work and Derivative Works thereof.

   "Contribution" shall mean any work of authorship, including
   the original version of the Work and any modifications or additions
   to that Work or Derivative Works thereof, that is intentionally
   submitted to Licensor for inclusion in the Work by the copyright owner
   or by an individual or Legal Entity authorized to submit on behalf of
   the copyright owner. For the purposes of this definition, "submitted"
   means any form of electronic, verbal, or written communication sent
   to the Licensor or its representatives, including but not limited to
   communication on electronic mailing lists, source code control systems,
   and issue tracking systems that are managed by, or on behalf of, the
   Licensor for the purpose of discussing and improving the Work, but
   excluding communication that is conspicuously marked or otherwise
   designated in writing by the copyright owner as "Not a Contribution."

   "Contributor" shall mean Licensor and any individual or Legal Entity
   on behalf of whom a Contribution has been received by Licensor and
   subsequently incorporated within the Work.

2. Grant of Copyright License. Subject to the terms and conditions of
   this License, each Contributor hereby grants to You a perpetual,
   worldwide, non-exclusive, no-charge, royalty-free, irrevocable
   copyright license to reproduce, prepare Derivative Works of,
   publicly display, publicly perform, sublicense, and distribute the
   Work and such Derivative Works in Source or Object form.

3. Grant of Patent License. Subject to the terms and conditions of
   this License, each Contributor hereby grants to You a perpetual,
   worldwide, non-exclusive, no-charge, royalty-free, irrevocable
   (except as stated in this section) patent license to make, have made,
   use, offer to sell, sell, import, and otherwise transfer the Work,
   where such license applies only to those patent claims licensable
   by such Contributor that are necessarily infringed by their
   Contribution(s) alone or by combination of their Contribution(s)
   with the Work to which such Contribution(s) was submitted. If You
   institute patent litigation against any entity (including a
   cross-claim or counterclaim in a lawsuit) alleging that the Work
   or a Contribution incorporated within the Work constitutes direct
   or contributory patent infringement, then any patent licenses
   granted to You under this License for that Work shall terminate
   as of the date such litigation is filed.

4. Redistribution. You may reproduce and distribute copies of the
   Work or Derivative Works thereof in any medium, with or without
   modifications, and in Source or Object form, provided that You
   meet the following conditions:

   (a) You must give any other recipients of the Work or
       Derivative Works a copy of this License; and

   (b) You must cause any modified files to carry prominent notices
       stating that You changed the files; and

   (c) You must retain, in the Source form of any Derivative Works
       that You distribute, all copyright, patent, trademark, and
       attribution notices from the Source form of the Work,
       excluding those notices that do not pertain to any part of
       the Derivative Works; and

   (d) If the Work includes a "NOTICE" text file as part of its
       distribution, then any Derivative Works that You distribute must
       include a readable copy of the attribution notices contained
       within such NOTICE file, excluding those notices that do not
       pertain to any part of the Derivative Works, in at least one
       of the following places: within a NOTICE text file distributed
       as part of the Derivative Works; within the Source form or
       documentation, if provided along with the Derivative Works; or,
       within a display generated by the Derivative Works, if and
       wherever such third-party notices normally appear. The contents
       of the NOTICE file are for informational purposes only and
       do not modify the License. You may add Your own attribution
       notices within Derivative Works that You distribute, alongside
       or as an addendum to the NOTICE text from the Work, provided
       that such additional attribution notices cannot be construed
       as modifying the License.

   You may add Your own copyright statement to Your modifications and
   may provide additional or different license terms and conditions
   for use, reproduction, or distribution of Your modifications, or
   for any such Derivative Works as a whole, provided Your use,
   reproduction, and distribution of the Work otherwise complies with
   the conditions stated in this License.

5. Submission of Contributions. Unless You explicitly state otherwise,
   any Contribution intentionally submitted for inclusion in the Work
   by You to the Licensor shall be under the terms and conditions of
   this License, without any additional terms or conditions.
   Notwithstanding the above, nothing herein shall supersede or modify
   the terms of any separate license agreement you may have executed
   with Licensor regarding such Contributions.

6. Trademarks. This License does not grant permission to use the trade
   names, trademarks, service marks, or product names of the Licensor,
   except as required for reasonable and customary use in describing the
   origin of the Work and reproducing the content of the NOTICE file.

7. Disclaimer of Warranty. Unless required by applicable law or
   agreed to in writing, Licensor provides the Work (and each
   Contributor provides its Contributions) on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
   implied, including, without limitation, any warranties or conditions
   of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
   PARTICULAR PURPOSE. You are solely responsible for determining the
   appropriateness of using or redistributing the Work and assume any
   risks associated with Your exercise of permissions under this License.

8. Limitation of Liability. In no event and under no legal theory,
   whether in tort (including negligence), contract, or otherwise,
   unless required by applicable law (such as deliberate and grossly
   negligent acts) or agreed to in writing, shall any Contributor be
   liable to You for damages, including any direct, indirect, special,
   incidental, or consequential damages of any character arising as a
   result of this License or out of the use or inability to use the
   Work (including but not limited to damages for loss of goodwill,
   work stoppage, computer failure or malfunction, or any and all
   other commercial damages or losses), even if such Contributor
   has been advised of the possibility of such damages.

9. Accepting Warranty or Additional Liability. While redistributing
   the Work or Derivative Works thereof, You may choose to offer,
   and charge a fee for, acceptance of support, warranty, indemnity,
   or other liability obligations and/or rights consistent with this
   License. However, in accepting such obligations, You may act only
   on Your own behalf and on Your sole responsibility, not on behalf
   of any other Contributor, and only if You agree to indemnify,
   defend, and hold each Contributor harmless for any liability
   incurred by, or claims asserted against, such Contributor by reason
   of your accepting any such warranty or additional liability.

END OF TERMS AND CONDITIONS
```

### MIT License (`MIT`)

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### BSD 3-Clause License (`BSD-3-Clause`)

```text
Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Unicode License v3 (`Unicode-3.0`)

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2020-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0

—

Portions of ICU4X may have been adapted from ICU4C and/or ICU4J.
ICU 1.8.1 to ICU 57.1 © 1995-2016 International Business Machines Corporation and others.
```

### Apache License 2.0 with LLVM Exception (`Apache-2.0 WITH LLVM-exception`)

```text
Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.


--- LLVM Exceptions to the Apache 2.0 License ----

As an exception, if, as a result of your compiling your source code, portions
of this Software are embedded into an Object form of such source code, you
may redistribute such embedded portions in such Object form without complying
with the conditions of Sections 4(a), 4(b) and 4(d) of the License.

In addition, if you combine or link compiled forms of this Software with
software that is licensed under the GPLv2 ("Combined Software") and if a
court of competent jurisdiction determines that the patent provision (Section
3), the indemnity provision (Section 9) or other Section of the License
conflicts with the conditions of the GPLv2, you may retroactively and
prospectively choose to deem waived or otherwise exclude such Section(s) of
the License, but only in their entirety and only with respect to the Combined
Software.
```

### The Unlicense (`Unlicense`)

```text
This is free and unencumbered software released into the public domain.

Anyone is free to copy, modify, publish, use, compile, sell, or
distribute this software, either in source code form or as a compiled
binary, for any purpose, commercial or non-commercial, and by any
means.

In jurisdictions that recognize copyright laws, the author or authors
of this software dedicate any and all copyright interest in the
software to the public domain. We make this dedication for the benefit
of the public at large and to the detriment of our heirs and
successors. We intend this dedication to be an overt act of
relinquishment in perpetuity of all present and future rights to this
software under copyright law.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

For more information, please refer to <http://unlicense.org/>
```

## Supplemental Full-Lock Upstream Notices

Preserve these complete upstream terms; this is not legal clearance.

### curve25519-dalek 5.0.0 (ACKNOWLEDGEMENTS.md)

```text
# Go ed25519

Portions of curve25519-dalek were originally derived from Adam Langley's
Go ed25519 implementation, found at <https://github.com/agl/ed25519/>,
under the following licence:

```
Copyright (c) 2012 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER
OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

# Lizard

The `src/lizard` directory was copied from [Signal's curve25519-dalek repo]( https://github.com/signalapp/curve25519-dalek/tree/7c6d34756355a3566a704da84dce7b1c039a6572). Its license is copied below

```
MIT License

Copyright (c) 2019 Bas Westerbaan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
```

### r-efi 6.0.0 (AUTHORS)

```text
LICENSE:
        This project is triple-licensed under the MIT License, the Apache
        License, Version 2.0, and the GNU Lesser General Public License,
        Version 2.1+.

AUTHORS-MIT:
        Permission is hereby granted, free of charge, to any person obtaining a
        copy of this software and associated documentation files (the
        "Software"), to deal in the Software without restriction, including
        without limitation the rights to use, copy, modify, merge, publish,
        distribute, sublicense, and/or sell copies of the Software, and to
        permit persons to whom the Software is furnished to do so, subject to
        the following conditions:

        The above copyright notice and this permission notice shall be included
        in all copies or substantial portions of the Software.

        THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
        OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
        MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
        IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
        CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
        TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
        SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

AUTHORS-ASL:
        Licensed under the Apache License, Version 2.0 (the "License");
        you may not use this file except in compliance with the License.
        You may obtain a copy of the License at

                http://www.apache.org/licenses/LICENSE-2.0

        Unless required by applicable law or agreed to in writing, software
        distributed under the License is distributed on an "AS IS" BASIS,
        WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
        See the License for the specific language governing permissions and
        limitations under the License.

AUTHORS-LGPL:
        This program is free software; you can redistribute it and/or modify it
        under the terms of the GNU Lesser General Public License as published
        by the Free Software Foundation; either version 2.1 of the License, or
        (at your option) any later version.

        This program is distributed in the hope that it will be useful, but
        WITHOUT ANY WARRANTY; without even the implied warranty of
        MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
        Lesser General Public License for more details.

        You should have received a copy of the GNU Lesser General Public License
        along with this program; If not, see <http://www.gnu.org/licenses/>.

COPYRIGHT: (ordered alphabetically)
        Copyright (C) 2017-2023 Red Hat, Inc.
        Copyright (C) 2019-2023 Microsoft Corporation
        Copyright (C) 2022-2023 David Rheinsberg

AUTHORS: (ordered alphabetically)
        Alan Egerton <eggyal@gmail.com>
        Alex James <theracermaster@gmail.com>
        Ayush Singh <ayushsingh1325@gmail.com>
        Boris-Chengbiao Zhou <bobo1239@web.de>
        Bret Barkelew <bret@corthon.com>
        Christopher Zurcher <christopher.zurcher@microsoft.com>
        David Rheinsberg <david@readahead.eu>
        Dmitry Mostovenko <trueberserker@gmail.com>
        Hiroki Tokunaga <tokusan441@gmail.com>
        Joe Richey <joerichey@google.com>
        John Schock <joschock@microsoft.com>
        Michael Kubacki <michael.kubacki@microsoft.com>
        Oliver Smith-Denny <osde@microsoft.com>
        Richard Wiedenhöft <richard@wiedenhoeft.xyz>
        Rob Bradford <robert.bradford@intel.com>, <rbradford@rivosinc.com>
        Tom Gundersen <teg@jklm.no>
        Trevor Gross <tmgross@umich.edu>
```

### r-efi 6.0.0 (README.md)

```text
r-efi
=====

UEFI Reference Specification Protocol Constants and Definitions

The r-efi project provides the protocol constants and definitions of the
UEFI Reference Specification as native rust code. The scope of this project is
limited to those protocol definitions. The protocols are not actually
implemented. As such, this project serves as base for any UEFI application that
needs to interact with UEFI, or implement (parts of) the UEFI specification.

### Project

 * **Website**: <https://github.com/r-efi/r-efi/wiki>
 * **Bug Tracker**: <https://github.com/r-efi/r-efi/issues>

### Requirements

The requirements for this project are:

 * `rustc >= 1.68.0`

### Build

To build this project, run:

```sh
cargo build
```

Available configuration options are:

 * **native**: This feature-selector enables compilation of modules and
               examples that require native UEFI targets. Those will not
               compile on foreign targets and thus are guarded by this flag.

##### Build via: official toolchains

Starting with rust-version 1.68, rustup distributes pre-compiled toolchains for
many UEFI targets. You can enumerate and install them via `rustup`. This
example shows how to enumerate all available targets for your stable toolchain
and then install the UEFI target for the `x86_64` architecture:

```sh
rustup target list --toolchain=stable
rustup target add --toolchain=stable x86_64-unknown-uefi
```

This project can then be compiled directly for the selected target:

```sh
cargo +stable build \
    --examples \
    --features native \
    --lib \
    --target x86_64-unknown-uefi
```

##### Build via: cargo/rustc nightly with -Zbuild-std

If no pre-compiled toolchains are available for your selected target, you can
compile the project and the required parts of the standard library via the
experimental `-Zbuild-std` feature of rustc. This requires a nightly compiler:

```sh
cargo +nightly build \
    -Zbuild-std=core,compiler_builtins,alloc \
    -Zbuild-std-features=compiler-builtins-mem \
    --examples \
    --features native \
    --lib \
    --target x86_64-unknown-uefi
```

##### Build via: foreign target

The project can be built for non-UEFI targets via the standard rust toolchains.
This allows non-UEFI targets to interact with UEFI systems or otherwise host
UEFI operations. Furthermore, this allows running the foreign test-suite of
this project as long as the target supports the full standard library:

```sh
cargo +stable build --all-targets
cargo +stable test --all-targets
```

Note that the `native` feature must not be enabled for foreign targets as it
will not compile on non-UEFI systems.

### Repository:

 - **web**:   <https://github.com/r-efi/r-efi>
 - **https**: `https://github.com/r-efi/r-efi.git`
 - **ssh**:   `git@github.com:r-efi/r-efi.git`

### License:

 - **MIT** OR **Apache-2.0** OR **LGPL-2.1-or-later**
 - See AUTHORS file for details.
```

### uds_windows 1.2.1 (THIRDPARTYNOTICES)

```text
Third Party Notices

***

rust
Copyright 2016 The Rust Project Developers
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:
The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.

***

mio
Copyright (c) 2014 Carl Lerche and other MIO contributors
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

***

miow
Copyright (c) 2014 Alex Crichton
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:
The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```
