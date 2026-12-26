# Known gaps

- **VPS (`vmi3115148`) OS/glibc unverified**: Required before producing release binaries for remote agent deployment (check via SSH when ready to deploy Milestone 5).
- **Tauri Linux & Android build prerequisites unverified**: Native `webkit2gtk`, Android NDK, and `aarch64-linux-android` targets have not been checked yet; verify before Milestone 5 Tauri packaging.
- **Local vs remote default branch naming**: Local repo originally started on `master`, while `origin/HEAD` tracks `origin/main` (`8270ee8`). Always branch feature work off `origin/main`.
