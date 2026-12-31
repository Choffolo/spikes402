# spikes402.dev origin

Static files for the public demo at [spikes402.dev](https://spikes402.dev/).
The home page is free; `/extension/` explains how to install the wallet;
`/privacy/` is the wallet privacy policy (also free);
`/premium/` is the path protected by Spikes402.

Publish by copying the files into the existing `/opt/spikes402/site`
directory on the current VPS, after a backup. The VPS does not have
`rsync`. Unpack a tar of `site/` into a temporary folder, copy those
files into `/opt/spikes402/site/` with `cp -a`, and remove any leftover
files that were not in the tar.

Never replace the directory itself: it is a Docker bind mount, and moving
or renaming it breaks the origin. This folder is the source of truth in
git; it is not deployed automatically.
