package com.sshteam.lib.hsm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sshteam.lib.DeviceCredentials;

class SshTeamDeviceStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void encryptsTokensAndDpopKeyAtRest() throws Exception {
    	SshTeamsDeviceStore store = SshTeamsDeviceStore.forPath(tempDir);
        String server = "https://sshteam.example.test";

        store.initServer(server);
        store.saveDpopPrivateKey(server, "{\"kty\":\"EC\"}");
        store.saveCredentials(new DeviceCredentials(server, "access-token", "refresh-token", 2000000000L, "kid-1"));

        String serverKey = "sshteam.example.test";
        String dpopRaw = Files.readString(tempDir.resolve(serverKey).resolve("dpop-key.enc"));
        String credsRaw = Files.readString(tempDir.resolve(serverKey).resolve("config.json"));

        assertFalse(dpopRaw.contains("\"kty\""));
        assertTrue(credsRaw.contains("enc::"));
        assertFalse(credsRaw.contains("access-token"));
        assertFalse(credsRaw.contains("refresh-token"));

        assertEquals("{\"kty\":\"EC\"}", store.loadDpopPrivateKey(server));
        DeviceCredentials loaded = store.loadCredentials(server).orElseThrow();
        assertEquals("access-token", loaded.accessToken());
        assertEquals("refresh-token", loaded.refreshToken());
        assertEquals("kid-1", loaded.keyId());

        store.setDefaultServer(server);
        var reopened = SshTeamsDeviceStore.forPath(tempDir);
        assertEquals(server, reopened.getDefaultServer().orElseThrow());
        assertEquals(java.util.List.of(server), reopened.listServers());
        assertEquals("refresh-token", reopened.loadCredentials(server).orElseThrow().refreshToken());
    }

    @Test
    void packagesDeviceJsonBindings() throws Exception {
        try (var input = getClass().getResourceAsStream(
                "/META-INF/native-image/com.sshtools/sshteam-lib-hsm/reachability-metadata.json")) {
            org.junit.jupiter.api.Assertions.assertNotNull(input);
            var entries = new tools.jackson.databind.ObjectMapper().readTree(input).path("reflection");
            for (var type : AbstractDeviceStore.class.getDeclaredClasses()) {
                var required = new java.util.HashSet<String>();
                for (var field : type.getDeclaredFields()) {
                    if (field.isAnnotationPresent(com.fasterxml.jackson.annotation.JsonProperty.class))
                        required.add(field.getName());
                }
                if (required.isEmpty()) continue;
                boolean constructor = false;
                for (var entry : entries) {
                    if (!type.getName().equals(entry.path("type").asString())) continue;
                    for (var field : entry.path("fields")) required.remove(field.path("name").asString());
                    for (var method : entry.path("methods")) {
                        if ("<init>".equals(method.path("name").asString())
                                && method.path("parameterTypes").isArray()
                                && method.path("parameterTypes").isEmpty()) constructor = true;
                    }
                }
                assertTrue(constructor && required.isEmpty(), type.getName());
            }
        }
    }


}