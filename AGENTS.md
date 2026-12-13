# Agent guide

BlockAds is an Android ad blocker. `app/` is the Kotlin app (Compose, Koin, Room, DataStore, WorkManager); `tunnel/` is the Go engine, bound with gomobile into `tunnel.aar`; `blockadstv/` is the TV app (not under active work). How the pieces fit: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), root mode: [docs/ROOT_PROXY.md](docs/ROOT_PROXY.md), the tunnel build: [docs/TUNNEL.md](docs/TUNNEL.md).

## Build and test

```bash
./gradlew :app:assembleDebug        # also builds the Go tunnel from source
./gradlew :app:testDebugUnitTest    # Robolectric + MockK unit tests
./gradlew lint
cd tunnel && go test ./...
```

CI (`.forgejo/workflows/forgejo-ci.yml`) runs all four and must stay green. Every fix or feature ships with tests.

## Conventions

- Commits follow Conventional Commits: `type(scope): summary`.
- Features are removed by deleting them, not by hiding them behind flags or product flavors. The app is English only.
- New screens follow the existing contract pattern: a `*Contract.kt` with an immutable `UiState`, a sealed `UiIntent` and a sealed `UiEffect`; a ViewModel exposing `StateFlow<UiState>` with a single intent entry point (`onIntent`); a stateless `*Screen.kt`.
- Inject dispatchers and anything that touches the network or the clock, so unit tests never do real I/O.
- Comments explain why, not what.

## Go tunnel

- Exported API in package `tunnel` crosses JNI through gomobile, which only carries signed integers, `float32`/`float64`, `string`, `bool`, `[]byte`, exported structs, and interfaces built from those. Pass lists and maps as JSON strings; take callbacks as single-method interfaces.
- Keep `-extldflags=-Wl,-z,max-page-size=16384` in the tunnel build: Android 15 devices with 16KB pages need it.
- The DNS path runs per query on many goroutines: no per-query allocations you can avoid, and guard shared state with atomics or locks.
- Root mode redirects port 53 with iptables. Any path that stops the engine must tear those rules down, or the device loses DNS.
