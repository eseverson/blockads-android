# The Go tunnel (`tunnel.aar`)

`tunnel/` is a Go module built for Android with [gomobile](https://github.com/sagernet/gomobile). The result, `tunnel.aar`, is a ~19MB fat AAR carrying `libgojni.so` for all four ABIs.

It used to be committed to `app/libs/tunnel.aar` and `blockadstv/libs/tunnel.aar`. It no longer is. A new revision landed on nearly every change to `tunnel/`, and because an AAR is an already-compressed zip, git could not delta them — 76 revisions came to roughly 1.1GB, which every clone paid for in full. It is now built from source by every build and never committed.

## How the build gets it

`:app` and `:blockadstv` depend on `build/tunnel/tunnel.aar`. The root project's `:buildGoTunnel` task produces it with gomobile and runs before `preBuild`; it is up to date (and skipped) until something under `tunnel/` changes.

This needs Go, gomobile (`go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.12 && gomobile init`) and Android NDK 26.1.10909125. `scripts/build_tunnel.sh` does the gomobile invocation on its own if you want the AAR without running a Gradle build.

## `tunnel.source`

| value | source of the aar |
|---|---|
| unset or `local` | built from `tunnel/` by `:buildGoTunnel` |
| `prebuilt` | `build/tunnel/tunnel.aar`, exactly as the caller left it |

`-Ptunnel.source=prebuilt` is for when you have already produced `build/tunnel/tunnel.aar` yourself (for example with `scripts/build_tunnel.sh`, or in an environment where gomobile is not on the Gradle process's `PATH`) and want Gradle to consume it as-is without rebuilding.
