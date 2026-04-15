import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.x500.X500Principal;

public class Interceptor {

    private static final String KEY_EXCHANGE_PREFIX = "KEYEX:";
    private static final String MESSAGE_PREFIX = "MSG:";

    private static final String CURVE_NAME = "secp256r1";
    private static final String SYMMETRIC_CIPHER = "AES/GCM/NoPadding";

    private static final int AES_KEY_SIZE_BYTES = 16;
    private static final int GCM_NONCE_SIZE_BYTES = 12;
    private static final int GCM_TAG_SIZE_BITS = 128;

    private final String clientId;
    private final SecureRandom secureRandom;

    private PrivateKey signingPrivateKey;
    private X509Certificate myCertificate;
    private X509Certificate caCertificate;

    private SecretKeySpec sessionKey;

    // Identité du pair après handshake
    private String peerIdentity;

    // Protection anti-rejeu / ordre pour les messages DU PAIR
    private long sendSequence = 0;
    private long lastReceivedSequence = -1;

    public Interceptor(String clientId) {
        try {
            this.clientId = clientId.toLowerCase();
            this.secureRandom = new SecureRandom();
            loadIdentityMaterial();
        } catch (Exception e) {
            throw new RuntimeException("Failed to initialize Interceptor", e);
        }
    }

    public void onHandshake(BufferedReader input, PrintWriter output) throws IOException {
        try {
            System.out.println("[Interceptor] Starting authenticated ECDH handshake with certificates...");

            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec(CURVE_NAME));
            KeyPair myEphemeralKeyPair = keyPairGenerator.generateKeyPair();

            byte[] myEphemeralPublicKeyEncoded = myEphemeralKeyPair.getPublic().getEncoded();
            String myEphemeralPublicKeyB64 = Base64.getEncoder().encodeToString(myEphemeralPublicKeyEncoded);

            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(signingPrivateKey);
            signer.update(myEphemeralPublicKeyEncoded);
            byte[] signatureBytes = signer.sign();
            String signatureB64 = Base64.getEncoder().encodeToString(signatureBytes);

            String myCertB64 = Base64.getEncoder().encodeToString(myCertificate.getEncoded());
            output.println(KEY_EXCHANGE_PREFIX + myEphemeralPublicKeyB64 + ":" + signatureB64 + ":" + myCertB64);
            System.out.println("[Interceptor] Sent signed ephemeral key and certificate");

            String receivedLine = input.readLine();
            if (receivedLine == null || !receivedLine.startsWith(KEY_EXCHANGE_PREFIX)) {
                throw new IOException("Invalid handshake message: " + receivedLine);
            }

            String payload = receivedLine.substring(KEY_EXCHANGE_PREFIX.length());
            String[] parts = payload.split(":", 3);
            if (parts.length != 3) {
                throw new IOException("Invalid handshake format");
            }

            String peerEphemeralPublicKeyB64 = parts[0];
            String peerSignatureB64 = parts[1];
            String peerCertB64 = parts[2];

            byte[] peerEphemeralPublicKeyEncoded = Base64.getDecoder().decode(peerEphemeralPublicKeyB64);
            byte[] peerSignatureBytes = Base64.getDecoder().decode(peerSignatureB64);
            byte[] peerCertBytes = Base64.getDecoder().decode(peerCertB64);

            X509Certificate peerCertificate = parseCertificate(peerCertBytes);
            validatePeerCertificate(peerCertificate);

            this.peerIdentity = extractCommonName(peerCertificate).toLowerCase();
            System.out.println("[CERT] Verified peer certificate: " + peerIdentity);

            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(peerCertificate.getPublicKey());
            verifier.update(peerEphemeralPublicKeyEncoded);

            if (!verifier.verify(peerSignatureBytes)) {
                throw new SecurityException("Signature invalid - possible MITM attack");
            }

            System.out.println("[Interceptor] Peer signature verified successfully");

            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(peerEphemeralPublicKeyEncoded);
            PublicKey peerEphemeralPublicKey = keyFactory.generatePublic(keySpec);

            KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
            keyAgreement.init(myEphemeralKeyPair.getPrivate());
            keyAgreement.doPhase(peerEphemeralPublicKey, true);
            byte[] sharedSecret = keyAgreement.generateSecret();

            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] keyMaterial = sha256.digest(sharedSecret);
            byte[] aesKeyBytes = Arrays.copyOf(keyMaterial, AES_KEY_SIZE_BYTES);
            this.sessionKey = new SecretKeySpec(aesKeyBytes, "AES");

            this.sendSequence = 0;
            this.lastReceivedSequence = -1;

            System.out.println("[Interceptor] Session key derived successfully");
            System.out.println("[Interceptor] Secure session established with " + peerIdentity);

        } catch (Exception e) {
            throw new IOException("Handshake failed", e);
        }
    }

    public synchronized String beforeSend(String plainText) {
        try {
            ensureSessionKey();

            long currentSequence = sendSequence++;
            String protectedPayload = clientId + "|" + currentSequence + "|" + plainText;

            byte[] nonce = new byte[GCM_NONCE_SIZE_BYTES];
            secureRandom.nextBytes(nonce);

            Cipher cipher = Cipher.getInstance(SYMMETRIC_CIPHER);
            cipher.init(Cipher.ENCRYPT_MODE, sessionKey, new GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce));

            byte[] cipherText = cipher.doFinal(protectedPayload.getBytes(StandardCharsets.UTF_8));

            byte[] combined = new byte[nonce.length + cipherText.length];
            System.arraycopy(nonce, 0, combined, 0, nonce.length);
            System.arraycopy(cipherText, 0, combined, nonce.length, cipherText.length);

            return MESSAGE_PREFIX + Base64.getEncoder().encodeToString(combined);

        } catch (Exception e) {
            throw new RuntimeException("Encryption failed", e);
        }
    }

    public synchronized String afterReceive(String receivedText) {
        try {
            ensureSessionKey();

            if (!receivedText.startsWith(MESSAGE_PREFIX)) {
                return "[Unexpected message format]";
            }

            String payloadB64 = receivedText.substring(MESSAGE_PREFIX.length());
            byte[] combined = Base64.getDecoder().decode(payloadB64);

            if (combined.length < GCM_NONCE_SIZE_BYTES) {
                throw new IllegalArgumentException("Ciphertext too short");
            }

            byte[] nonce = Arrays.copyOfRange(combined, 0, GCM_NONCE_SIZE_BYTES);
            byte[] cipherText = Arrays.copyOfRange(combined, GCM_NONCE_SIZE_BYTES, combined.length);

            Cipher cipher = Cipher.getInstance(SYMMETRIC_CIPHER);
            cipher.init(Cipher.DECRYPT_MODE, sessionKey, new GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce));

            byte[] plainBytes = cipher.doFinal(cipherText);
            String protectedPayload = new String(plainBytes, StandardCharsets.UTF_8);

            String[] parts = protectedPayload.split("\\|", 3);
            if (parts.length != 3) {
                throw new IllegalArgumentException("Invalid protected payload format");
            }

            String senderId = parts[0].toLowerCase();
            long receivedSequence = Long.parseLong(parts[1]);
            String plainText = parts[2];

            // Protection contre le rejeu croisé / mauvais émetteur
            if (peerIdentity == null) {
                throw new IllegalStateException("Peer identity not established");
            }

            if (!senderId.equals(peerIdentity)) {
                return "[SECURITY ERROR: sender identity mismatch, possible replay/cross-delivery attack]";
            }

            if (receivedSequence <= lastReceivedSequence) {
                return "[SECURITY ERROR: replayed or out-of-order message rejected (seq=" + receivedSequence + ")]";
            }

            // Cas 1 : on n'a encore rien reçu, donc on attend forcément seq = 0
            if (lastReceivedSequence == -1 && receivedSequence != 0) {
                lastReceivedSequence = receivedSequence;
                return "[WARNING: possible dropped initial message(s). Expected seq 0 but received "
                        + receivedSequence + "] " + plainText;
            }

            // Cas 2 : on a déjà reçu des messages, donc on détecte un trou normal
            if (lastReceivedSequence != -1 && receivedSequence > lastReceivedSequence + 1) {
                long expected = lastReceivedSequence + 1;
                lastReceivedSequence = receivedSequence;
                return "[WARNING: possible dropped message(s). Expected seq " + expected
                        + " but received " + receivedSequence + "] " + plainText;
            }

            lastReceivedSequence = receivedSequence;
            return plainText;

        } catch (Exception e) {
            return "[SECURITY ERROR: message altered, replayed or unreadable]";
        }
    }

    private void ensureSessionKey() {
        if (sessionKey == null) {
            throw new IllegalStateException("Session key not established");
        }
    }

    private void loadIdentityMaterial() throws Exception {
        String privateKeyPath;
        String certificatePath;

        if ("alice".equals(clientId)) {
            privateKeyPath = "pki/alice.key";
            certificatePath = "pki/alice.crt";
        } else if ("bob".equals(clientId)) {
            privateKeyPath = "pki/bob.key";
            certificatePath = "pki/bob.crt";
        } else {
            throw new IllegalArgumentException("Unknown clientId: " + clientId);
        }

        this.signingPrivateKey = loadEcPrivateKeyPkcs8(privateKeyPath);
        this.myCertificate = loadCertificate(certificatePath);
        this.caCertificate = loadCertificate("pki/ca.crt");

        System.out.println("[Interceptor] Loaded certificate and private key for " + clientId);
    }

    private PrivateKey loadEcPrivateKeyPkcs8(String path) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);

        pem = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                 .replace("-----END PRIVATE KEY-----", "")
                 .replaceAll("\\s", "");

        byte[] keyBytes = Base64.getDecoder().decode(pem);

        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePrivate(spec);
    }

    private X509Certificate loadCertificate(String path) throws Exception {
        try (InputStream in = new FileInputStream(path)) {
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) certificateFactory.generateCertificate(in);
        }
    }

    private X509Certificate parseCertificate(byte[] certBytes) throws Exception {
        try (InputStream in = new ByteArrayInputStream(certBytes)) {
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            return (X509Certificate) certificateFactory.generateCertificate(in);
        }
    }

    private void validatePeerCertificate(X509Certificate peerCertificate) throws Exception {
        peerCertificate.checkValidity();
        peerCertificate.verify(caCertificate.getPublicKey());

        String myIdentity = extractCommonName(myCertificate);
        String peerIdentity = extractCommonName(peerCertificate);

        if (myIdentity.equalsIgnoreCase(peerIdentity)) {
            throw new SecurityException("Received certificate with same identity as local client");
        }
    }

    private String extractCommonName(X509Certificate certificate) {
        String dn = certificate.getSubjectX500Principal().getName(X500Principal.RFC2253);
        String[] parts = dn.split(",");

        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.startsWith("CN=")) {
                return trimmed.substring(3);
            }
        }

        return dn;
    }
	
	 /**
     * ROT13 encoding/decoding (Caesar cipher with shift of 13)
     * This is NOT secure and is only for initial demonstration.
     * You will replace this with proper cryptographic algorithms.
     *
     * @param text The text to encode/decode
     * @return The ROT13 transformed text
     *
    private String rot13(String text) {
        StringBuilder result = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                result.append((char) ((c - 'a' + 13) % 26 + 'a'));
            } else if (c >= 'A' && c <= 'Z') {
                result.append((char) ((c - 'A' + 13) % 26 + 'A'));
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }
    */
}
