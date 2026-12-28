# Soft Dreams update feed

Files the Soft Dreams app downloads to update itself. Application files only:
no shop data, no backups, no customer records live here.

Layout (all at the repository root, branch `main`):

- `manifest.json` - the update manifest: version code, version name, the bundle
  file name, its sha256, and a one-line Arabic changelog.
- `bundle-<versionCode>.js` - the app's JavaScript bundle for that version.

The app reads the manifest from:

    https://raw.githubusercontent.com/ahlamnaema03-bit/softdreams-updates/main/manifest.json

and the bundle from the file name the manifest names, in the same folder.
