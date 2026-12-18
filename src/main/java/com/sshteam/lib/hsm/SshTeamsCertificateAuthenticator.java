package com.sshteam.lib.hsm;

import java.io.IOException;
import java.util.function.Consumer;

import com.sshteam.lib.SshteamHttpClient.SshteamApiException;
import com.sshtools.client.PublicKeyAuthenticator;
import com.sshtools.common.publickey.SshKeyPairGenerator;
import com.sshtools.common.publickey.SshKeyUtils;
import com.sshtools.common.ssh.SshException;
import com.sshtools.common.ssh.components.SshKeyPair;
import com.sshtools.common.ssh.components.SshPublicKey;
import com.sshtools.synergy.ssh.Connection;

public final class SshTeamsCertificateAuthenticator extends PublicKeyAuthenticator {

    private final SshTeamsService sshTeamService;
    private final String preferredServerUrl;
    private final boolean ignoreSslTrust;
    private final String certificateType;
    private final String timezone;
    private final Consumer<SshPublicKey> attemptedKey;

    private SshKeyPair keyPair;
    private SshPublicKey certificatePublicKey;

    public SshTeamsCertificateAuthenticator(SshTeamsService sshTeamService, String preferredServerUrl, boolean ignoreSslTrust,
            String certificateType, String timezone) {
        this(sshTeamService, preferredServerUrl, ignoreSslTrust, certificateType, timezone, null);
    }

    public SshTeamsCertificateAuthenticator(SshTeamsService sshTeamService, String preferredServerUrl, boolean ignoreSslTrust,
            String certificateType, String timezone, Consumer<SshPublicKey> attemptedKey) {
        this.sshTeamService = sshTeamService;
        this.preferredServerUrl = preferredServerUrl;
        this.ignoreSslTrust = ignoreSslTrust;
        this.certificateType = certificateType;
        this.timezone = timezone;
        this.attemptedKey = attemptedKey;
    }

    @Override
    protected void onStartAuthentication(Connection<com.sshtools.client.SshClientContext> con) throws IOException, SshException {
        certificatePublicKey = null;
        keyPair = null;
        try {
            String effectiveType = normalizeCertificateType(certificateType);
            SshKeyPair kp = "RSA".equals(effectiveType)
                    ? SshKeyPairGenerator.generateKeyPair(SshKeyPairGenerator.SSH2_RSA, 3072)
                    : SshKeyPairGenerator.generateKeyPair(SshKeyPairGenerator.ED25519);
            String publicKey = SshKeyUtils.getOpenSSHFormattedKey(kp.getPublicKey()).trim();
            String serverFingerprint = resolveServerFingerprint(con.getHostKey());
            String certificate = sshTeamService.requestCertificate(
                    preferredServerUrl,
                    ignoreSslTrust,
                    con.getUsername(),
                    serverFingerprint,
                    publicKey,
                    effectiveType,
                    timezone);
            certificatePublicKey = SshKeyUtils.getPublicKey(certificate);
            keyPair = kp;
        }
        catch(SshteamApiException e) {
        	// Rejected
        }
        catch (SshException | IOException e) {
            throw e;
        }
        catch (Exception e) {
            throw new IOException("Failed to obtain SSH certificate", e);
        }
    }

    @Override
    protected SshPublicKey getNextKey() throws IOException {
        SshPublicKey certificate = certificatePublicKey;
        certificatePublicKey = null;
        if (certificate != null && attemptedKey != null) {
            SshPublicKey publicKey = keyPair.getPublicKey();
            try {
                attemptedKey.accept(publicKey);
            }
            catch (RuntimeException ignored) {
                // Authentication must not be affected by an observer failure.
            }
        }
        return certificate;
    }

    @Override
    protected SshKeyPair getAuthenticatingKey() throws IOException {
        return keyPair;
    }

    @Override
    protected boolean hasCredentialsRemaining() {
        return certificatePublicKey != null;
    }

    private static String normalizeCertificateType(String value) {
        if (value == null || value.isBlank()) {
            return "ED25519";
        }
        String normalized = value.trim().toUpperCase();
        if (!"ED25519".equals(normalized) && !"RSA".equals(normalized)) {
            throw new IllegalArgumentException("sshTeamCertificateType must be ED25519 or RSA");
        }
        return normalized;
    }

    private static String resolveServerFingerprint(SshPublicKey hostKey) throws IOException, SshException {
        if (hostKey == null) {
            throw new IllegalStateException("No remote host key available from SSH transport.");
        }
        return SshKeyUtils.getFingerprint(hostKey);
    }
}