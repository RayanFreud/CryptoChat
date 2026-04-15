import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class ServerInterceptorMITMECDH {

    private static final String KEY_EXCHANGE_PREFIX = "KEYEX:";
    private static final String MESSAGE_PREFIX = "MSG:";
    private static final String CURVE_NAME = "secp256r1";
    private static final String SYMMETRIC_CIPHER = "AES/GCM/NoPadding";

    private static final int AES_KEY_SIZE_BYTES = 16;     // 128 bits
    private static final int GCM_NONCE_SIZE_BYTES = 12;
    private static final int GCM_TAG_SIZE_BITS = 128;

    // Une paire MITM par client
    private final Map<Integer, KeyPair> attackerKeyPairsForClients = new HashMap<>();

    // Une clé de session MITM <-> client, indexée par clientId
    private final Map<Integer, SecretKeySpec> sessionKeysWithClients = new HashMap<>();

    private final SecureRandom secureRandom = new SecureRandom();

    public ServerInterceptorMITMECDH () {
        System.out.println("[Server] MITM ECDH attack mode enabled");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        try {
            if (message.startsWith(KEY_EXCHANGE_PREFIX)) {
                return handleKeyExchange(message, fromClient, toClient);
            }

            if (message.startsWith(MESSAGE_PREFIX)) {
                return handleEncryptedMessage(message, fromClient, toClient);
            }

            return message;

        } catch (Exception e) {
            System.out.println("[MITM] Error while intercepting: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            return null;
        }
    }

    private String handleKeyExchange(String message, int fromClient, int toClient) throws Exception {
        System.out.println("[MITM] Intercepted public key from Client " + fromClient + " intended for Client " + toClient);

        String clientPublicKeyB64 = message.substring(KEY_EXCHANGE_PREFIX.length());
        byte[] clientPublicKeyEncoded = Base64.getDecoder().decode(clientPublicKeyB64);

        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PublicKey clientPublicKey = keyFactory.generatePublic(new X509EncodedKeySpec(clientPublicKeyEncoded));

        // 1) La paire MITM associée au client source :
        // elle servira à établir la clé de session avec CE client
        KeyPair attackerPairForFromClient = getOrCreateAttackerKeyPair(fromClient);

        KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
        keyAgreement.init(attackerPairForFromClient.getPrivate());
        keyAgreement.doPhase(clientPublicKey, true);
        byte[] sharedSecret = keyAgreement.generateSecret();

        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] keyMaterial = sha256.digest(sharedSecret);
        SecretKeySpec sessionKey = new SecretKeySpec(Arrays.copyOf(keyMaterial, AES_KEY_SIZE_BYTES), "AES");
        sessionKeysWithClients.put(fromClient, sessionKey);

        System.out.println("[MITM] Established session key with Client " + fromClient);

        // 2) La paire MITM associée au client destinataire :
        // c'est SA clé publique qu'on lui envoie
        KeyPair attackerPairForToClient = getOrCreateAttackerKeyPair(toClient);
        String attackerPublicKeyForToClientB64 =
                Base64.getEncoder().encodeToString(attackerPairForToClient.getPublic().getEncoded());

        System.out.println("[MITM] Replaced public key sent to Client " + toClient);
        return KEY_EXCHANGE_PREFIX + attackerPublicKeyForToClientB64;
    }

    private String handleEncryptedMessage(String message, int fromClient, int toClient) throws Exception {
        SecretKeySpec senderKey = sessionKeysWithClients.get(fromClient);
        SecretKeySpec receiverKey = sessionKeysWithClients.get(toClient);

        if (senderKey == null || receiverKey == null) {
            System.out.println("[MITM] Missing session keys, dropping message");
            return null;
        }

        String payloadB64 = message.substring(MESSAGE_PREFIX.length());
        byte[] combined = Base64.getDecoder().decode(payloadB64);

        if (combined.length < GCM_NONCE_SIZE_BYTES) {
            throw new IllegalArgumentException("Ciphertext too short");
        }

        byte[] nonce = Arrays.copyOfRange(combined, 0, GCM_NONCE_SIZE_BYTES);
        byte[] cipherText = Arrays.copyOfRange(combined, GCM_NONCE_SIZE_BYTES, combined.length);

        // Déchiffrement avec la clé MITM <-> expéditeur
        Cipher decryptCipher = Cipher.getInstance(SYMMETRIC_CIPHER);
        decryptCipher.init(Cipher.DECRYPT_MODE, senderKey, new GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce));
        byte[] plainBytes = decryptCipher.doFinal(cipherText);

        String plainText = new String(plainBytes, StandardCharsets.UTF_8);
        System.out.println("[MITM] Read clear message from Client " + fromClient + " : " + plainText);

        // Rechiffrement avec la clé MITM <-> destinataire
        byte[] newNonce = new byte[GCM_NONCE_SIZE_BYTES];
        secureRandom.nextBytes(newNonce);

        Cipher encryptCipher = Cipher.getInstance(SYMMETRIC_CIPHER);
        encryptCipher.init(Cipher.ENCRYPT_MODE, receiverKey, new GCMParameterSpec(GCM_TAG_SIZE_BITS, newNonce));
        byte[] newCipherText = encryptCipher.doFinal(plainBytes);

        byte[] newCombined = new byte[newNonce.length + newCipherText.length];
        System.arraycopy(newNonce, 0, newCombined, 0, newNonce.length);
        System.arraycopy(newCipherText, 0, newCombined, newNonce.length, newCipherText.length);

        String relayedPayloadB64 = Base64.getEncoder().encodeToString(newCombined);

        System.out.println("[MITM] Re-encrypted message for Client " + toClient);
        return MESSAGE_PREFIX + relayedPayloadB64;
    }

    private KeyPair getOrCreateAttackerKeyPair(int clientId) throws Exception {
        KeyPair keyPair = attackerKeyPairsForClients.get(clientId);

        if (keyPair == null) {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec(CURVE_NAME));
            keyPair = keyPairGenerator.generateKeyPair();
            attackerKeyPairsForClients.put(clientId, keyPair);

            System.out.println("[MITM] Generated attacker ECDH key pair for Client " + clientId);
        }

        return keyPair;
    }
}