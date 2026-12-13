// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}

// The Go tunnel is built from tunnel/ with gomobile by :buildGoTunnel, which runs
// before every app build. -Ptunnel.source=prebuilt consumes an aar the caller
// already put at build/tunnel/tunnel.aar without rebuilding it.
//
// :app and :blockadstv pick their tunnel dependency the same way; keep the two
// in step.

val tunnelAarOutput: Provider<RegularFile> = layout.buildDirectory.file("tunnel/tunnel.aar")

tasks.register<Exec>("buildGoTunnel") {
    description = "Builds tunnel.aar from tunnel/ with gomobile. Requires Go and the Android NDK."
    group = "build"

    val tunnelDir = layout.projectDirectory.dir("tunnel")
    val aar = tunnelAarOutput.get().asFile

    // Only rebuild when the tunnel source changes (or the aar is missing).
    inputs.dir(tunnelDir).withPropertyName("tunnelSource")
    outputs.file(tunnelAarOutput).withPropertyName("tunnelAar")

    workingDir = tunnelDir.asFile

    // gomobile is usually on PATH only via the user's profile, so go through bash
    // to pick up GOPATH/bin.
    // Paths go in as positional arguments rather than interpolated into the
    // script, so a checkout directory containing spaces still builds.
    commandLine(
        "bash", "-c",
        "mkdir -p \"\$1\" && " +
            "export GOFLAGS=\"-buildvcs=false\" && " +
            "export PATH=\"\$PATH:\$GOPATH/bin:\$HOME/go/bin:/usr/local/go/bin\" && " +
            "gomobile bind -target=android -androidapi 24 -trimpath " +
            "-ldflags=\"-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384\" " +
            "-o \"\$2\" github.com/nqmgaming/blockads-tunnel",
        "buildGoTunnel",
        aar.parentFile.absolutePath,
        aar.absolutePath
    )
}
