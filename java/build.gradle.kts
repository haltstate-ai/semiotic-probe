plugins {
    `java-library`
    `maven-publish`
}

group = "ai.haltstate"
version = "0.1.0-dev.0"

repositories {
    mavenCentral()
    maven {
        url = uri("https://jitpack.io")
        content { includeModule("com.github.haltstate-ai", "sdk-java") }
    }
}

dependencies {
    api("com.github.haltstate-ai:sdk-java:e6958e59d2d83811f6bfec8a83d89e1710af5422")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.22.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.83")
    testImplementation(platform("org.junit:junit-bom:5.9.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
}

java {
    withSourcesJar()
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            pom {
                licenses {
                    license {
                        name.set("AGPL-3.0-only")
                        url.set("https://www.gnu.org/licenses/agpl-3.0.html")
                    }
                }
            }
        }
    }
}

tasks.test {
    useJUnitPlatform()
}
