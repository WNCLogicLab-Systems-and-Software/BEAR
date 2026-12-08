# Qualification scope for this source preview

The implementation checkpoint preceding this documentation/artwork omission
completed nine canonical gates using Rust 1.93.1: formatting, checking, testing,
Clippy and five Python groups. Its logs recorded 1,271 passing Rust executions,
zero failures, 18 ignored tests, and 131 passing Python tests. Its matching
formatter/Clippy continuation closed initially missing-tool failures; newer
Rust 1.97.1 supplemental results did not substitute for required gates.

Those figures were first recorded on the preceding implementation checkpoint
(intermediate tree `329da169`, which completed all nine gates in one run). The
exact proposed public tree (`70928c08`) has since been verified by its own
final-tree canonical run at private test commit `d36862a5`: eight gates passed,
the Rust-test gate failed on one local HTTP fixture, and the unchanged exact
test and a subsequent unchanged full Rust-test gate passed. The initial
final-tree script exited 1; no uninterrupted nine-gate final-tree run is
claimed. The retained evidence (03J-F review evidence, SHA-256 `00aa6ef2…`) is
held in the private product management record; it is not distributed in this
source-only artifact. A prior package or disposable-VM result never qualifies
newly built executable bytes. Private raw evidence,
workstation transcripts and development history are not distributed here.

The ignored tests exercise privileged containment or real/live-host integration.
They require explicit authorized host setup and remain NOT_RUN for this preview.
Their assertions and ignore annotations are preserved; no ignored result is PASS.
Worker execution stays disabled by a compile-time gate: worker task proposal and
execution return a permission denial unconditionally, and the preserved worker
implementations exist only as test-only code. The containment subsystem is
implemented but unreachable from any production path in this preview — no
capsule is ever launched. Do not install policies or enable them merely
to make a checklist green. Clippy/compiler warnings remain visible.

Future executable qualification must bind source, lock, toolchain, package hashes
and actual bytes to a separately authorized clean-host test. It includes direct
lifecycle, stale/replacement sockets, real systemd activation, reboot, crash
recovery and identity-checked removal where those features are distributed.
Inherited-fd fixtures are not native systemd acceptance. Native systemd start
limits can reject immediate retries after rapid repeated crashes: preserve the
failure and configured interval/burst, wait for the native window, then retry;
do not weaken limits, reset failure state or bypass SAFE_MODE to obtain a pass.

This source-only preview makes no production security, universal portability or
live-inference certification claim. Publication and executable release authority
remain distinct from technical test success.
