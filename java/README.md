# Semiotic Probe for Java

Use Java 17. Build the add-on from GitHub source. Gradle gets
[the Java SDK](https://github.com/haltstate-ai/sdk-java) at
`e6958e59d2d83811f6bfec8a83d89e1710af5422` (`0.3.0-dev.3`) through
JitPack. This SDK version and the add-on are not on Maven Central yet.

```bash
git clone https://github.com/haltstate-ai/semiotic-probe.git
cd semiotic-probe/java
./gradlew --no-daemon build
```

To use the resulting probe JAR in an application, add it to the application
classpath along with its dependencies. Use the same JitPack SDK coordinate and
the dependency versions declared in the probe's `build.gradle.kts`.

## Usage

```java
import ai.haltstate.SemioticProbeConnection;

// Inside a method with an SDK client and an isolatedModel implementation:
try (var probe = new SemioticProbeConnection(
        client.getConfig(), "your-provider", "your-model",
        (raw, limit) -> isolatedModel(raw, limit))) {
    probe.pollOnce();
}
```

Use `SemioticProbeConnection.connectSemioticProbe` to start background polling
during construction.

Patent pending.

Licensed under AGPL-3.0-only (see LICENSE).
