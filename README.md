# HXMail

HXMail is a Rust terminal email client with local SQLite storage, a separate JMAP sync component, and an isolated MIME processing worker.

This source-only snapshot is based on commit `a0d1b49269710662a7bf01190b9a1bf8d7c3c0ab`. It contains the four Cargo workspace crates, and the lockfile. It omits development history, deployment configuration, operational notes, real mailbox data, test harnesses and corpora, the host-specific build profile, and uncommitted local changes.

Build with `cargo build --locked --workspace`. The Cargo workspace declares MIT. No live mail account is needed to build the source.
