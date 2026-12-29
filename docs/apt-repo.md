# Signed apt repository

The rolling `.deb` downloads on the `master` GitHub release stay as they are. This repository is an additional way for an agent host to install and upgrade `spm-agent` with apt. It tracks the rolling master build, not version tags.

Publishing runs in the existing release workflow, on pushes to `master`, and only when the signing secret is set. The public files are committed to the branch `apt-repo`. This repository does not turn on GitHub Pages.

## What to configure

Create a dedicated signing key on a machine you control. Do not use a personal key, and do not commit the private key.

```
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key 'spm archive <spm-archive@example.com>' ed25519 sign never
gpg --armor --export-secret-keys 'spm archive' > spm-archive.asc
```

An empty passphrase matches the workflow. If you set a passphrase, also store it as the secret `SPM_APT_SIGNING_PASSPHRASE`.

In the GitHub repository settings, add an Actions secret named `SPM_APT_SIGNING_KEY` whose value is the contents of `spm-archive.asc`. Delete that file when you are done. The next push to `master` publishes the branch.

The agent host then uses the commands in the README. The base URL is `https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo`. To serve that same tree from GitHub Pages instead, point Pages at the `apt-repo` branch yourself. The workflow will not do that.

The public key in the published tree is `spm-archive.gpg`. Hosts install it with `Signed-By: /etc/apt/keyrings/spm-archive.gpg` in `/etc/apt/sources.list.d/spm.sources`.

A distro release upgrade (e.g. `do-release-upgrade`) disables third-party apt sources; to re-enable this one, rewrite the `spm.sources` file as shown in the [README](../README.md#install-and-enroll), remove any old `/etc/apt/sources.list.d/spm.list`, and run `sudo apt update && sudo apt install --only-upgrade spm-agent` (hosts still using `spm.list` should switch to `spm.sources` the same way).
