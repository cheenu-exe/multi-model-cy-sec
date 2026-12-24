# Optional Rust extensions

The Python implementation is the complete supported runtime. No Rust binary is required or built during installation.

The original PARS archive containing any prior native components was not supplied, so no existing Rust implementation could be migrated or verified. Keep future native parsers behind the Python interfaces in `app/tools/`; only add Rust after profiling demonstrates a material bottleneck. Any extension must preserve the same bounded-input, deterministic-output and evidence-provenance contracts.
